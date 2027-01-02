//! Many small files at a time, by way of the [`lanes`].
//!
//! Here is what only depends on a file, and not on what the service holds: reading it, and
//! what becomes of it with the answer. Anything out of the ordinary goes the usual way, as do
//! files that the service says something else about than that all is well. So nothing here
//! decides what an error means.
use super::*;
use crate::rooted::HeldParent;
use crate::s3::{
    lanes::{
        self, Answer, Answers, Caller, Ending, Kind, Lanes, Lost, Order, Own, Prepared, Request,
        Requests, Setup, Stamp, Template, Verdict, Work, Writing,
    },
    outage::Outage,
    retry, stall,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize},
        Mutex, RwLock,
    },
    time::{Instant, SystemTime},
};

mod downloads;
mod uploads;
pub(super) use uploads::{Finding, Places};

/// The largest file that goes this way.
const SMALL: u64 = 128 << 10;
/// With fewer files, there is little to gain. Tests have every file go this way.
fn few() -> usize {
    match lanes_asked_for() {
        Some(Asked::All(_)) => 1,
        _ => 64,
    }
}
/// The most connections to begin with, and that there ever are.
const FIRST: usize = 4 << 10;
const MOST: usize = 16 << 10;

/// Memory for requests and answers on their way: an eighth of what there is, within bounds. The
/// most is enough for 25 Gbit/s over a sixth of a second.
fn memory_for_lanes() -> u64 {
    (crate::s3::tuning::initial_memory() / 8).clamp(64 << 20, 512 << 20)
}

/// When to ask the SDK for other credentials, if these still work for the time that is `left`.
fn until_others_are_due(left: Duration) -> Duration {
    // Some providers have others five minutes before. The SDK itself keeps those that it has
    // until ten seconds before.
    const EARLY: Duration = Duration::from_secs(5 * 60);
    const LATE: Duration = Duration::from_secs(10);
    const AGAIN: Duration = Duration::from_secs(20);
    if left > EARLY {
        left - EARLY
    } else if left > LATE {
        (left - LATE + Duration::from_millis(100)).min(AGAIN)
    } else {
        Duration::from_secs(1)
    }
}

/// While this way is new, it is only taken if `SYQ_S3_LANES` is `1`, for as many files as it is
/// good for. In debug builds, tests have any number go this way with `all`, and with `all:3` over
/// at most so many connections, which then have several requests on their way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Many,
    All(usize),
}
fn lanes_asked_for() -> Option<Asked> {
    static ASKED: OnceLock<Option<Asked>> = OnceLock::new();
    *ASKED.get_or_init(|| {
        let asked = std::env::var("SYQ_S3_LANES").ok()?;
        match asked.strip_prefix("all") {
            None => (asked == "1").then_some(Asked::Many),
            _ if !cfg!(debug_assertions) => None,
            Some("") => Some(Asked::All(MOST)),
            Some(most) => most.strip_prefix(':')?.parse().ok().map(Asked::All),
        }
    })
}

/// Tests that have few connections want several requests on each at the same time.
fn together() -> usize {
    match lanes_asked_for() {
        Some(Asked::All(most)) if most < MOST => 3,
        _ => 1,
    }
}

/// An upload or a download, and how often it was tried in vain.
///
/// There can be millions of them, and many threads deal with each. So that takes no memory of
/// its own, which those threads would have to give back one after another. It is one of a
/// `group` that came together, and the last one to go takes the group with it.
struct Job<T, S> {
    group: Arc<[T]>,
    index: u32,
    tries: u32,
    /// As long as it is tried again, a copy that gets nothing else done stands still.
    again: Option<stall::Again>,
    /// How often nobody has even looked at its request.
    unread: u32,
    /// The service has confirmed it with the checksum of something else. So it is not there before
    /// another answer shows that.
    damaged: bool,
    /// An answer may have been for another one, so the next has to be for this one beyond doubt.
    alone: bool,
    /// An earlier request may have stored it, although it has failed or nobody has heard of it again.
    maybe_stored: bool,
    /// The template of its last request, when that was signed, and what else is to know of it. The
    /// machine can have slept since.
    template: u32,
    signed: Option<SystemTime>,
    sent: S,
}
impl<T, S> Job<T, S> {
    fn what(&self) -> &T {
        &self.group[self.index as usize]
    }
}

/// What can have gone wrong for an upload or a download, besides what happens to requests.
trait Bulk: Work<Job = Job<Self::What, Self::Sent>> {
    type What: Clone + Send + Sync;
    type Sent: Default + Send;
    fn jobs(&self) -> &Jobs<Self::What, Self::Sent>;
    fn template(&self) -> &RwLock<Arc<Template>>;
    fn key(what: &Self::What) -> &str;
    /// The error that the SDK would have given if it had sent the last request.
    async fn error(&self, what: &Self::What, ending: Ending) -> anyhow::Error;
    /// It has failed for good.
    fn failed(&self, what: &Self::What, error: anyhow::Error);
    /// The same because something has its name, which may be from an earlier request for it.
    fn failed_as_taken(&self, what: &Self::What, error: anyhow::Error, _maybe_own: bool) {
        self.failed(what, error);
    }

    /// Deal with an answer that is no success, or with none. Returns whether the service has
    /// at least responded.
    fn went_wrong(&self, answer: Answer<Self::Job>, bytes: &[u8]) -> bool {
        // Nobody can have looked at one that often without something odd.
        const UNREAD: u32 = 100;
        // Services refuse signatures after a quarter of an hour.
        const OLD: Duration = Duration::from_secs(5 * 60);
        let is_old = |signed: SystemTime| signed.elapsed().is_ok_and(|age| age > OLD);
        let (jobs, ending) = (self.jobs(), Ending::of(&answer, bytes));
        let mut job = answer.job;
        // Nothing is lost if something is read twice. But a service can have stored a file before
        // the connection ended, and then sending it again is another attempt.
        let free = match &answer.result {
            Err(Lost::Unread) => true,
            Err(Lost::Behind(_)) => Self::READS,
            // An error that may be meant for another one is believed if this one is tried again in
            // any case. Then it counts as a try, and waits for as long as the service wants.
            Ok(reply) => reply.in_doubt && !matches!(ending.verdict(), Verdict::Again { .. }),
            _ => false,
        };
        if free && job.unread < UNREAD {
            job.unread += 1;
            jobs.put_back(job, None);
            return false;
        }
        if let Err(Lost::Cut(_)) = answer.result {
            jobs.try_again(job, ending, false, None);
            return true;
        }
        if let Err(Lost::Behind(_)) = answer.result {
            // That one connection has ended counts once.
            jobs.try_again_among_others(job, ending);
            return false;
        }
        match ending.verdict() {
            Verdict::Again { throttled, wait } => {
                self.try_again(job, ending, throttled, wait);
                return false;
            }
            // It waited here for long, or on a slow line. The next one states the time again.
            Verdict::Disputed if job.signed.is_some_and(is_old) => {
                jobs.try_again(job, ending, false, None);
            }
            Verdict::Disputed => jobs.dispute(job, ending),
            Verdict::TheUsualWay => jobs.does_not_suit(job),
            Verdict::Taken | Verdict::Final => jobs.fail(job, ending),
        }
        true
    }

    /// As [`Jobs::try_again`], and tell the user if contents were damaged.
    fn try_again(&self, job: Self::Job, ending: Ending, throttled: bool, wait: Option<Duration>) {
        let jobs = self.jobs();
        if let Some(code) = ending.says_damaged().filter(|_| job.tries < jobs.retries) {
            crate::output::diagnostic!(
                "syq: warning: {}: the destination received corrupted data ({code}); retrying",
                Self::key(job.what())
            );
        }
        jobs.try_again(job, ending, throttled, wait);
    }
}

/// Uploads or downloads, wherever they are at the time: waiting here for their turn, or with a
/// thread or a lane, which then have to say what has come of them.
struct Jobs<T, S> {
    waiting: Mutex<Waiting<T, S>>,
    /// How many wait, and how many others may come.
    count: AtomicUsize,
    expected: AtomicUsize,
    /// Of how many nothing has come yet, wherever they are. Nobody has to look in two places for
    /// those that go back and forth.
    unfinished: AtomicUsize,
    /// Some have come, and no others do.
    begun: AtomicBool,
    complete: AtomicBool,
    /// How often requests are sent again.
    retries: u32,
    outage: Arc<Outage>,
    /// Those that have to go the usual way, those of them that may be stored already, and those that
    /// failed for good or whose requests may have to look different.
    left: Mutex<Vec<T>>,
    maybe_stored: Mutex<Vec<T>>,
    failed: Mutex<Vec<(Job<T, S>, Ending)>>,
    disputed: Mutex<Vec<(Job<T, S>, Ending)>>,
    /// Requests by this template to which the service said this fail for good.
    settled: Mutex<Option<(u32, Option<String>)>>,
    /// Somebody should look at the last two.
    failures: tokio::sync::Notify,
    /// So many answers called for the usual way. After a few, everything new takes that.
    unsuited: AtomicUsize,
    /// What takes the usual way from now on, whatever comes of it: nothing, [`NEW`] or [`ALL`].
    gave_up: AtomicU8,
}
/// Jobs that were not tried yet. The others have only so many tries left, and may have to wait for
/// a time that the service asked for. Nobody else knows that.
const NEW: u8 = 1;
/// All, as nothing goes this way any more.
const ALL: u8 = 2;

/// Work that lanes have begun with, or are about to.
struct UnderWay<W: Work> {
    work: Arc<W>,
    lanes: Caller<Arc<W>>,
    /// Goes on until the lanes are done with everything, and sees to what they leave to others
    /// ([`Engine::until_done`]). Then there is a result.
    done: Pin<Box<dyn Future<Output = Result<()>> + Send>>,
    result: Option<Result<()>>,
}

impl<W: Bulk> UnderWay<W> {
    /// Wait for something else, without leaving alone what comes up here.
    async fn meanwhile<T>(&mut self, other: impl Future<Output = T>) -> T {
        let mut other = pin!(other);
        loop {
            tokio::select! {
                biased;
                result = &mut other => return result,
                result = &mut self.done, if self.result.is_none() => self.result = Some(result),
            }
        }
    }

    /// Wait until everything is done, after the last jobs have been added. Returns those that
    /// have to go the usual way.
    async fn end(mut self) -> Result<Vec<W::What>> {
        self.work.jobs().complete();
        self.lanes.arrived();
        match self.result.take() {
            Some(result) => result?,
            None => self.done.await?,
        }
        Ok(std::mem::take(&mut *self.work.jobs().left.lock().unwrap()))
    }
}

struct Waiting<T, S> {
    /// Groups, and the next of the first one.
    groups: VecDeque<Arc<[T]>>,
    next: usize,
    /// Those that were taken before: to go at once, or after a time.
    again: Vec<Job<T, S>>,
    later: Vec<Later<T, S>>,
}
struct Later<T, S> {
    at: Instant,
    /// The service has asked not to hear of it before.
    told: Option<Instant>,
    job: Job<T, S>,
}

impl<T: Clone, S: Default> Jobs<T, S> {
    fn new(retries: u32, outage: &Arc<Outage>, expected: usize) -> Self {
        Self {
            waiting: Mutex::new(Waiting {
                groups: VecDeque::new(),
                next: 0,
                again: Vec::new(),
                later: Vec::new(),
            }),
            count: AtomicUsize::new(0),
            expected: AtomicUsize::new(expected),
            unfinished: AtomicUsize::new(0),
            begun: AtomicBool::new(false),
            complete: AtomicBool::new(false),
            retries,
            outage: outage.clone(),
            left: Mutex::default(),
            maybe_stored: Mutex::default(),
            failed: Mutex::default(),
            disputed: Mutex::default(),
            settled: Mutex::default(),
            failures: tokio::sync::Notify::new(),
            unsuited: AtomicUsize::new(0),
            gave_up: AtomicU8::new(0),
        }
    }

    fn add(&self, jobs: Vec<T>) {
        /// Few threads at a time deal with jobs of one group.
        const GROUP: usize = 256;
        let count = jobs.len();
        self.begun.store(true, Relaxed);
        self.expected.store(0, Relaxed);
        if self.gave_up.load(Relaxed) != 0 {
            return self.left.lock().unwrap().extend(jobs);
        }
        let mut jobs = jobs.into_iter();
        let groups = (0..count.div_ceil(GROUP)).map(|_| jobs.by_ref().take(GROUP).collect());
        let groups: Vec<Arc<[T]>> = groups.collect();
        self.unfinished.fetch_add(count, Relaxed);
        let mut waiting = self.waiting.lock().unwrap();
        self.count.fetch_add(count, Relaxed);
        waiting.groups.extend(groups);
        drop(waiting);
        if self.gave_up.load(Relaxed) != 0 {
            // That came in between, and has not seen these.
            self.give_up(NEW);
        }
    }

    /// Whether any have been added.
    fn has_begun(&self) -> bool {
        self.begun.load(Relaxed)
    }

    /// There will be about so many, for which connections can be opened by now.
    fn expect(&self, jobs: usize) {
        self.expected.store(jobs, Relaxed);
    }

    /// The last one has been added.
    fn complete(&self) {
        self.expected.store(0, Relaxed);
        self.complete.store(true, Release);
    }

    /// Whether everything has come of all jobs, and no others come.
    fn is_over(&self) -> bool {
        self.complete.load(Acquire) && self.unfinished.load(Acquire) == 0
    }

    /// Take the next jobs, `most` of them, and tell whether there are others.
    fn take(&self, most: usize) -> (Vec<Job<T, S>>, Prepared) {
        let mut jobs = Vec::with_capacity(most);
        let mut waiting = self.waiting.lock().unwrap();
        let waiting = &mut *waiting;
        if !waiting.later.is_empty() {
            let now = Instant::now();
            let due = |later: &mut Later<_, _>| later.at <= now;
            let due = waiting.later.extract_if(.., due).take(most);
            jobs.extend(due.map(|later| later.job));
        }
        let again = waiting.again.len().min(most - jobs.len());
        jobs.extend(waiting.again.drain(waiting.again.len() - again..));
        while jobs.len() < most {
            let Some(group) = waiting.groups.front() else {
                break;
            };
            let end = group.len().min(waiting.next + most - jobs.len());
            jobs.extend((waiting.next..end).map(|index| Job {
                group: group.clone(),
                index: index as u32,
                tries: 0,
                again: None,
                unread: 0,
                damaged: false,
                alone: false,
                maybe_stored: false,
                template: 0,
                signed: None,
                sent: S::default(),
            }));
            waiting.next = end;
            if end == group.len() {
                waiting.groups.pop_front();
                waiting.next = 0;
            }
        }
        let prepared = match waiting.groups.is_empty() && waiting.again.is_empty() {
            true => Prepared::None(waiting.later.iter().map(|later| later.at).min()),
            false => Prepared::Some,
        };
        self.count.fetch_sub(jobs.len(), Relaxed);
        (jobs, prepared)
    }

    /// Something has come of so many jobs that were taken.
    fn done(&self, jobs: usize) {
        self.unfinished.fetch_sub(jobs, Release);
    }

    fn put_back(&self, job: Job<T, S>, after: Option<Duration>) {
        self.put_back_until(job, after, None);
    }

    /// As [`Self::put_back`], where the service has `told` how long to wait at least.
    fn put_back_until(&self, job: Job<T, S>, after: Option<Duration>, told: Option<Duration>) {
        let mut waiting = self.waiting.lock().unwrap();
        if self.has_to_leave(&job) {
            drop(waiting);
            return self.leave(job);
        }
        match after {
            Some(after) => {
                let now = Instant::now();
                let (at, told) = (now + after, told.map(|told| now + told));
                waiting.later.push(Later { at, told, job });
            }
            None => waiting.again.push(job),
        }
        self.count.fetch_add(1, Relaxed);
    }

    /// The service has answered, and not only to refuse something.
    fn responded(&self) {
        /// If it has only refused requests for so long, each of them waits for about as long again.
        /// That is no use once others are accepted. They still have as many tries as before, and
        /// this does not come so often that these would soon be used up.
        const LONG: Duration = Duration::from_secs(5);
        let refused_for = self.outage.refused_for();
        self.outage.responded();
        stall::progress();
        if refused_for.is_some_and(|time| time >= LONG) {
            self.go_on();
        }
    }

    /// Have those go on that wait, if the service has not asked for a later time. The lanes see to it
    /// that not too many are on their way at once.
    fn go_on(&self) {
        let now = Instant::now();
        for later in &mut self.waiting.lock().unwrap().later {
            later.at = later.at.min(later.told.unwrap_or(now));
        }
    }

    fn has_to_leave(&self, job: &Job<T, S>) -> bool {
        match self.gave_up.load(Relaxed) {
            0 => false,
            NEW => job.tries == 0 && !job.alone,
            _ => true,
        }
    }

    /// The usual way sees to this one.
    fn leave(&self, job: Job<T, S>) {
        if job.damaged {
            // It would not look at checksums, and say that all is well.
            return self.fail(job, Ending::OtherContents);
        }
        if job.maybe_stored {
            self.maybe_stored.lock().unwrap().push(job.what().clone());
        }
        self.left.lock().unwrap().push(job.what().clone());
        self.done(1);
    }

    /// Have what waits go the usual way, or as much of it as is [`NEW`].
    fn give_up(&self, what: u8) {
        self.gave_up.fetch_max(what, Relaxed);
        let mut waiting = self.waiting.lock().unwrap();
        let groups = std::mem::take(&mut waiting.groups);
        let next = std::mem::take(&mut waiting.next);
        let new = groups.iter().flat_map(|group| group.iter()).skip(next);
        let new: Vec<T> = new.cloned().collect();
        let again = waiting.again.extract_if(.., |job| self.has_to_leave(job));
        let mut old: Vec<_> = again.collect();
        let leaves = |later: &mut Later<_, _>| self.has_to_leave(&later.job);
        let later = waiting.later.extract_if(.., leaves);
        old.extend(later.map(|later| later.job));
        drop(waiting);
        self.count.fetch_sub(new.len() + old.len(), Relaxed);
        let count = new.len();
        self.left.lock().unwrap().extend(new);
        self.done(count);
        old.into_iter().for_each(|job| self.leave(job));
    }

    /// Send the request for `job` again, unless that was done often enough. Then it failed for
    /// good, with this `ending`.
    fn try_again(
        &self,
        mut job: Job<T, S>,
        ending: Ending,
        throttled: bool,
        wait: Option<Duration>,
    ) {
        if throttled {
            self.outage.refused();
        }
        stall::failed(ending.failure());
        if job.tries >= self.retries {
            self.outage.exhausted();
            return self.fail(job, ending);
        }
        // If the service refuses too many, fewer go there altogether ([`lanes`]). So one of them can
        // go again as soon as after any other failure. The others may be done by then.
        let usual = retry::delay(job.tries, false);
        job.tries += 1;
        job.maybe_stored |= ending.may_be_stored();
        job.again.get_or_insert_with(stall::again);
        let after = wait.unwrap_or_default().max(usual);
        self.put_back_until(job, Some(after), wait);
    }

    /// The same for one that was lost with others, which says no more about the service than that
    /// the first of them was.
    fn try_again_among_others(&self, mut job: Job<T, S>, ending: Ending) {
        if job.tries >= self.retries {
            return self.fail(job, ending);
        }
        let usual = retry::delay(job.tries, false);
        job.tries += 1;
        job.maybe_stored |= ending.may_be_stored();
        self.put_back(job, Some(usual));
    }

    /// The usual way has to find out what is the matter with this one.
    fn does_not_suit(&self, job: Job<T, S>) {
        self.leave(job);
        self.is_odd();
    }

    /// Something was the matter with one of them. If that is not for a reason of its own, it would
    /// happen to all.
    fn is_odd(&self) {
        const MANY: usize = 8;
        if self.unsuited.fetch_add(1, Relaxed) + 1 >= MANY {
            self.give_up(NEW);
        }
    }

    fn fail(&self, job: Job<T, S>, ending: Ending) {
        self.failed.lock().unwrap().push((job, ending));
        self.failures.notify_one();
    }

    /// The service may want the request to look different.
    fn dispute(&self, job: Job<T, S>, ending: Ending) {
        self.disputed.lock().unwrap().push((job, ending));
        self.failures.notify_one();
    }
}

/// What makes somebody else than the lanes do something.
enum Event {
    Finished,
    /// Some failed, or are disputed.
    Failed,
    Expires,
}

impl Engine {
    /// Take note of the service's time. Answers that are handed on together came at about the
    /// same time, so one of them is enough.
    fn note_time<J>(&self, answers: &Answers<J>) {
        let replies = answers.each.iter().rev();
        let mut heads = replies.filter_map(|answer| answer.result.as_ref().ok());
        let head = heads.next().map(|reply| &answers.bytes[reply.head.clone()]);
        if let Some(time) = head.and_then(lanes::time) {
            self.tuning.told_time(time);
        }
    }

    /// Whether copies of many small files can go by way of the lanes, and are to.
    fn suits_lanes(&self) -> bool {
        let fixed = self.request_limits() != (None, None);
        let asked = match lanes_asked_for() {
            Some(Asked::All(_)) => true,
            Some(Asked::Many) => !fixed && self.options.automatic_concurrency,
            None => false,
        };
        asked && self.allows_lanes()
    }

    /// What a user has fixed or what someone else signs for goes the usual way.
    fn allows_lanes(&self) -> bool {
        // Requests of syq's own say that they are from syq.
        let names_another = || {
            let methods = ["GET", "PUT"];
            let mut headers = methods
                .iter()
                .flat_map(|it| self.options.headers_for(it, []));
            headers.any(|header| {
                let is = |name: &str| header.0.eq_ignore_ascii_case(name);
                is("user-agent") || is("x-amz-user-agent")
            })
        };
        !names_another()
            && self.object_limit().is_none()
            && matches!(self.options.route, Route::Upload | Route::Download)
            && self.authorization.is_none()
            && self.source.is_none()
            && self.options.gateway.is_none()
            && self.options.source_version.is_none()
            && self.bandwidth.is_none()
            && !self.paced_link()
            && !self.args.dry_run
            && !self.short_of_memory()
    }

    /// Whether anybody has asked for lanes. Otherwise nothing has to be kept for them.
    pub(in crate::s3) fn may_need_lanes() -> bool {
        lanes_asked_for().is_some()
    }

    /// Whether it is certain by now where the bucket is.
    pub(super) fn knows_region(&self) -> bool {
        self.discovered_region.is_none()
    }

    /// Learn what requests look like, if they can be made here.
    async fn template(&self, kind: Kind) -> Option<Template> {
        let credentials = || self.options.signed_with.last();
        let learned = Template::learn(&self.client, &self.options.bucket, kind, credentials).await;
        if let Err(error) = &learned {
            crate::s3::diagnostics::record(serde_json::json!({
                "phase": "no_lanes",
                "reason": format!("{error:#}"),
            }));
        }
        learned.ok()
    }

    /// Wait until the `lanes` are done with all of `work`, and see to what they leave to others.
    /// Then they end.
    async fn until_done<W: Bulk>(&self, work: &W, mut lanes: Lanes<Arc<W>>) -> Result<()> {
        let worked = self.see_to(work, &mut lanes).await;
        // Once all files are done, nobody has to wait for threads that have nothing left to do. But if
        // there were none, others need the descriptors of the connections.
        let wait = worked.is_err() || !work.jobs().has_begun();
        lanes.end(wait).await;
        worked?;
        self.check_cancelled()
    }

    async fn see_to<W: Bulk>(&self, work: &W, lanes: &mut Lanes<Arc<W>>) -> Result<()> {
        let (jobs, template, caller) = (work.jobs(), work.template(), lanes.caller());
        loop {
            let (expires, kind) = {
                let template = template.read().unwrap();
                (template.expires, template.kind)
            };
            let event = self.watch(lanes, jobs, expires).await?;
            let failed = std::mem::take(&mut *jobs.failed.lock().unwrap());
            for (job, ending) in failed {
                let is_taken = ending.verdict() == Verdict::Taken;
                let error = work.error(job.what(), ending).await;
                match is_taken {
                    true => work.failed_as_taken(job.what(), error, job.maybe_stored),
                    false => work.failed(job.what(), error),
                }
                jobs.done(1);
                // That may have been the last one.
                caller.arrived();
            }
            let disputed = std::mem::take(&mut *jobs.disputed.lock().unwrap());
            for (job, ending) in disputed {
                self.settle_dispute(work, job, ending).await;
                caller.arrived();
            }
            match event {
                Event::Finished => return Ok(()),
                Event::Failed => {}
                Event::Expires => match self.template(kind).await {
                    Some(new) => *template.write().unwrap() = Arc::new(new),
                    None => {
                        jobs.give_up(ALL);
                        caller.arrived();
                    }
                },
            }
        }
    }

    /// The service disputes the time that the request for `job` states, or wants a checksum.
    /// Send another if the SDK would now make a different one.
    async fn settle_dispute<W: Bulk>(&self, work: &W, job: W::Job, ending: Ending) {
        let (jobs, current) = (work.jobs(), work.template().read().unwrap().clone());
        let settled = (current.number, ending.code().map(str::to_owned));
        if jobs.settled.lock().unwrap().as_ref() == Some(&settled) {
            // The same was the matter with another one, and nothing could be done.
            work.failed(job.what(), work.error(job.what(), ending).await);
            return jobs.done(1);
        }
        let wants_checksum = ending.wants_checksum();
        // Otherwise, another job has led to a new form since.
        if job.template == current.number {
            // By this, the SDK learns what the service says, such as its time.
            let error = work.error(job.what(), ending.clone()).await;
            let kind = match current.kind {
                Kind::Put { must_be_new, .. } if wants_checksum => {
                    self.content_md5.store(true, Relaxed);
                    Kind::Put {
                        must_be_new,
                        md5: true,
                    }
                }
                kind => kind,
            };
            match self.template(kind).await {
                Some(new) if kind != current.kind || new.differs_in_time(&current) => {
                    *work.template().write().unwrap() = Arc::new(new);
                }
                _ => {
                    *jobs.settled.lock().unwrap() = Some(settled);
                    work.failed(job.what(), error);
                    return jobs.done(1);
                }
            }
        }
        match wants_checksum {
            true => jobs.put_back(job, None),
            false => jobs.try_again(job, ending, false, None),
        }
    }

    /// Wait until `lanes` have to do with something else than files: they have finished, some
    /// of the `jobs` failed, or the credentials are about to expire.
    async fn watch<T, S, W: lanes::Work>(
        &self,
        lanes: &mut Lanes<W>,
        jobs: &Jobs<T, S>,
        expires: Option<std::time::SystemTime>,
    ) -> Result<Event> {
        let expiring = async {
            let Some(at) = expires else {
                return std::future::pending().await;
            };
            let left = at.duration_since(std::time::SystemTime::now());
            tokio::time::sleep(until_others_are_due(left.unwrap_or_default())).await;
        };
        let event = async {
            Ok(tokio::select! {
                finished = lanes.finished() => {
                    finished?;
                    Event::Finished
                }
                () = jobs.failures.notified() => Event::Failed,
                () = expiring => Event::Expires,
            })
        };
        self.unless_cancelled(event).await?
    }

    /// The most connections that there is room for.
    fn room_for_lanes(&self) -> usize {
        let most = match lanes_asked_for() {
            Some(Asked::All(most)) => most.max(1),
            _ => MOST,
        };
        // What a connection takes, which must be little of what there is.
        const EACH: u64 = 48 << 10;
        const SHARE: u64 = 8;
        // Files and directories, of which each thread has a few open.
        const FILES: usize = 256;
        let memory = crate::s3::tuning::initial_memory();
        let room = crate::s3::tuning::connection_room(FILES, 1);
        room.min((memory / SHARE / EACH) as usize).clamp(1, most)
    }
}

#[cfg(test)]
mod tests;
