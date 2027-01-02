//! Where the threads that deal with files meet those that deal with connections.
//!
//! The former make requests and finish what the answers are for, in batches. So each of the
//! two kinds can wait, for a disk or for the network, without the other. A job belongs to
//! whoever has it at the time: its request takes it along, and the answer brings it back.
use crate::s3::stuck::at_work;
use std::{
    collections::VecDeque,
    io,
    ops::Range,
    sync::{
        atomic::{
            AtomicBool, AtomicU64, AtomicUsize,
            Ordering::{Relaxed, SeqCst},
        },
        Arc, Condvar, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

/// A request for a job, somewhere in the `bytes` of its batch.
pub(in crate::s3) struct Request<J> {
    pub job: J,
    pub head: Range<usize>,
    pub body: Range<usize>,
    /// Nothing else is on its way on its connection until it has an answer. So that is surely for
    /// this one.
    pub alone: bool,
    /// How often there was no good answer to it.
    pub tries: u32,
}

/// Requests that are ready to be sent.
pub(in crate::s3) struct Requests<J> {
    pub bytes: Vec<u8>,
    pub each: VecDeque<Request<J>>,
}
impl<J> Default for Requests<J> {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            each: VecDeque::new(),
        }
    }
}

/// What the service said, somewhere in the `bytes` of a batch.
#[derive(Debug)]
pub(in crate::s3) struct Reply {
    pub status: u16,
    pub head: Range<usize>,
    pub body: Range<usize>,
    /// It is an error, and may be meant for another request ([`Order::Doubtful`]).
    pub in_doubt: bool,
}

/// Why there is no answer.
#[derive(Debug)]
pub(in crate::s3) enum Lost {
    /// It had not left in full when the connection ended, or the service said that it takes no
    /// more. So nobody has done what it asks for.
    Unread,
    /// The connection ended for this reason. The service may have done what it was asked.
    Unknown(Arc<io::Error>),
    /// The same for one that was behind another. Most services do not get to these before they have
    /// answered the others, but the answers can have been lost on their way.
    Behind(Arc<io::Error>),
    /// The connection ended before all of this had arrived.
    Cut(Reply),
}

pub(in crate::s3) struct Answer<J> {
    pub job: J,
    pub result: Result<Reply, Lost>,
}

pub(in crate::s3) struct Answers<J> {
    pub bytes: Vec<u8>,
    pub each: Vec<Answer<J>>,
}
impl<J> Default for Answers<J> {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            each: Vec::new(),
        }
    }
}

/// What came of asking for requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum Prepared {
    /// There may be more right away.
    Some,
    /// There are none before this time, if any, or before [`Exchange::arrived`].
    None(Option<Instant>),
}

/// What an answer says about those that come after it on its connection. Only their order tells which
/// request each is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum Order {
    /// Nothing speaks against it.
    Kept,
    /// It may not be kept. So the connection gets no other requests. What is on its way still has its
    /// answers, and each success shows for itself whether it can be believed. Errors do not
    /// ([`Reply::in_doubt`]).
    Doubtful,
    /// This one was for another request.
    Broken,
}

/// What is to be done with files.
pub(in crate::s3) trait Work: Send + Sync + 'static {
    type Job: Send + 'static;
    /// Requests only read something. The service has to begin with its answer in time, while it can
    /// take as long as it wants to store something.
    const READS: bool;
    /// How many bytes the contents of the answer to a request will have, if it is known.
    fn expects(&self, job: &Self::Job) -> usize;
    /// Make requests for the next jobs, about `most` of them.
    fn prepare(&self, most: usize, requests: &mut Requests<Self::Job>) -> Prepared;
    /// Look at the `head` of an answer to a job.
    fn look_at(&self, job: &mut Self::Job, status: u16, head: &[u8]) -> Order;
    /// Do what is left to do for jobs once their answers are there.
    fn finish(&self, answers: &mut Answers<Self::Job>);
    /// How many jobs have yet to be prepared, as far as that is known.
    fn waiting(&self) -> usize;
    /// How many may come besides those, for which connections should be there by then.
    fn expected(&self) -> usize;
    /// Whether all jobs are finished, and no others come.
    fn is_over(&self) -> bool;
    /// No connection can be opened, for this reason, so jobs that wait have to go another way.
    fn unreachable(&self, error: io::Error);
}

impl<W: Work> Work for Arc<W> {
    type Job = W::Job;
    const READS: bool = W::READS;
    fn expects(&self, job: &Self::Job) -> usize {
        (**self).expects(job)
    }
    fn prepare(&self, most: usize, requests: &mut Requests<Self::Job>) -> Prepared {
        (**self).prepare(most, requests)
    }
    fn look_at(&self, job: &mut Self::Job, status: u16, head: &[u8]) -> Order {
        (**self).look_at(job, status, head)
    }
    fn finish(&self, answers: &mut Answers<Self::Job>) {
        (**self).finish(answers);
    }
    fn waiting(&self) -> usize {
        (**self).waiting()
    }
    fn expected(&self) -> usize {
        (**self).expected()
    }
    fn is_over(&self) -> bool {
        (**self).is_over()
    }
    fn unreachable(&self, error: io::Error) {
        (**self).unreachable(error);
    }
}

/// Dealing with a batch of files that are in memory takes fewer waits than that.
const WAITS: u64 = 8;

/// How often this thread has had to wait for something, and was not just interrupted.
fn waits() -> u64 {
    #[cfg(target_os = "linux")]
    let who = libc::RUSAGE_THREAD;
    // That of all threads says as much, if little else is going on.
    #[cfg(not(target_os = "linux"))]
    let who = libc::RUSAGE_SELF;
    // SAFETY: an all-zero rusage is valid, and the call fills it in or leaves it.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(who, &mut usage);
        usage
    };
    usage.ru_nvcsw as u64
}

/// What this process has spent on processors.
pub(super) fn processor_time() -> Duration {
    // SAFETY: an all-zero timespec is valid, and the call fills it in or leaves it.
    let time = unsafe {
        let mut time: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time);
        time
    };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// Requests and answers go from one side to the other about this many at a time, or this many
/// bytes.
pub(super) const BATCH: usize = 32;
pub(super) const BATCH_BYTES: usize = 1 << 20;
/// The contents that may wait for the threads that deal with files. While there are more,
/// nothing else is asked for.
const ANSWERS: usize = 64 << 20;
/// The same for requests that are ready to be sent.
const REQUESTS: usize = 32 << 20;

struct State<J> {
    requests: VecDeque<Requests<J>>,
    answers: VecDeque<Answers<J>>,
    /// When there can be more to prepare, if there is nothing now.
    later: Option<Instant>,
    /// Threads that deal with files, and those of them that wait for something to do.
    threads: usize,
    idle: usize,
}

pub(super) struct Exchange<W: Work> {
    pub work: W,
    state: Mutex<State<W::Job>>,
    /// Tells threads that deal with files that there is something to do.
    changed: Condvar,
    /// The other threads, and those of them that could send more than there is.
    lanes: Box<[(Notify, AtomicBool)]>,
    /// How many requests have been made and not sent yet, how many batches and bytes of them
    /// wait for lanes to take them, and how many bytes wait in answers.
    ready: AtomicUsize,
    batches: AtomicUsize,
    request_bytes: AtomicUsize,
    answer_bytes: AtomicUsize,
    /// How many requests the lanes can send at a time, and how large they are on average.
    wanted: AtomicUsize,
    usual: AtomicUsize,
    /// Memory of batches that are done, for the next ones. To give it back to the system each
    /// time and get it again would take longer than the work on a batch.
    buffers: Mutex<Vec<Vec<u8>>>,
    most_threads: usize,
    /// Files are in memory, so that nobody waits for them. Then lanes deal with them, too. What
    /// one of them reads is in its processor's cache when it is sent, and no other thread has
    /// to hear of it.
    quick: AtomicBool,
    /// Batches that were dealt with lately, and how often somebody had to wait for something
    /// meanwhile, such as a disk.
    worked: AtomicU64,
    waited: AtomicU64,
    over: AtomicBool,
    ended: Notify,
}

impl<J> State<J> {
    /// Whether there can be something to prepare.
    fn is_due(&self, now: Instant) -> bool {
        self.later.is_none_or(|at| at <= now)
    }
}

impl<W: Work> Exchange<W> {
    pub fn new(work: W, lanes: usize, most_threads: usize) -> Self {
        Self {
            work,
            state: Mutex::new(State {
                requests: VecDeque::new(),
                answers: VecDeque::new(),
                later: None,
                threads: 0,
                idle: 0,
            }),
            changed: Condvar::new(),
            lanes: (0..lanes).map(|_| Default::default()).collect(),
            ready: AtomicUsize::new(0),
            batches: AtomicUsize::new(0),
            request_bytes: AtomicUsize::new(0),
            answer_bytes: AtomicUsize::new(0),
            wanted: AtomicUsize::new(BATCH),
            usual: AtomicUsize::new(0),
            buffers: Mutex::default(),
            most_threads,
            quick: AtomicBool::new(false),
            worked: AtomicU64::new(0),
            waited: AtomicU64::new(0),
            over: AtomicBool::new(false),
            ended: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State<W::Job>> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Whether there is nothing more to do, for either side.
    pub fn is_over(&self) -> bool {
        self.over.load(Relaxed)
    }

    /// There are new jobs, or there will be none.
    pub fn arrived(&self) {
        self.state().later = None;
        self.changed.notify_all();
        if self.is_quick() && self.work.waiting() > 0 {
            // Lanes make their requests themselves.
            while self.tell_a_lane() {}
        }
        self.end_if_over();
    }

    /// A lane waits for requests.
    pub fn is_hungry(&self, lane: usize) {
        self.lanes[lane].1.store(true, SeqCst);
    }

    /// Requests that have yet to be sent, whether or not they are made.
    pub fn left(&self) -> usize {
        self.ready.load(Relaxed) + self.work.waiting()
    }

    /// The lanes could have this many requests on their way.
    pub fn wants(&self, requests: usize) {
        self.wanted.store(requests.max(BATCH), Relaxed);
    }

    /// Memory for a batch.
    pub fn buffer(&self) -> Vec<u8> {
        self.buffers.lock().unwrap().pop().unwrap_or_default()
    }

    /// The batch that was in this `buffer` is done.
    pub fn reuse(&self, mut buffer: Vec<u8>) {
        // Few files are larger than usual, and nobody needs so many buffers at a time.
        const LARGEST: usize = 512 << 10;
        const MOST: usize = 128;
        if buffer.capacity() == 0 || buffer.capacity() > LARGEST {
            return;
        }
        buffer.clear();
        let mut buffers = self.buffers.lock().unwrap();
        if buffers.len() < MOST {
            buffers.push(buffer);
        }
    }

    /// What waits here, for the log.
    pub fn stock(&self) -> serde_json::Value {
        let [requests, answers] =
            [&self.request_bytes, &self.answer_bytes].map(|count| count.load(Relaxed));
        let state = self.state();
        serde_json::json!({
            "requests": self.ready.load(Relaxed), "request_bytes": requests,
            "answers": state.answers.len(), "answer_bytes": answers,
            "threads": state.threads, "idle": state.idle,
        })
    }

    /// Whether the answers that are there should be dealt with before others are asked for.
    pub fn is_full(&self) -> bool {
        self.answer_bytes.load(Relaxed) > ANSWERS
    }

    /// The next requests for a lane. If there are none, it makes some, or is told once there
    /// are.
    pub fn take(&self, lane: usize) -> Option<Requests<W::Job>> {
        let helps = || self.is_quick() && self.work.waiting() > 0;
        if self.batches.load(Relaxed) == 0 && !helps() {
            // Somebody may have brought some just now, and have found nobody to tell.
            self.lanes[lane].1.store(true, SeqCst);
            if self.batches.load(SeqCst) == 0 {
                return None;
            }
        }
        let mut state = self.state();
        let Some(requests) = state.requests.pop_front() else {
            if helps() && state.is_due(Instant::now()) {
                state.later = None;
                drop(state);
                if let Some(requests) = self.make() {
                    return Some(requests);
                }
            }
            self.lanes[lane].1.store(true, SeqCst);
            return None;
        };
        self.batches.fetch_sub(1, Relaxed);
        let has_idle = state.idle > 0;
        drop(state);
        self.request_bytes.fetch_sub(requests.bytes.len(), Relaxed);
        if has_idle {
            self.changed.notify_one();
        }
        Some(requests)
    }

    /// Whether there are requests that no lane has taken.
    pub fn has_batches(&self) -> bool {
        self.batches.load(Relaxed) > 0
    }

    /// So many requests that a lane had taken are on their way.
    pub fn sent(&self, requests: usize) {
        self.ready.fetch_sub(requests, Relaxed);
    }

    /// A lane has no use for these after all.
    pub fn put_back(&self, requests: Requests<W::Job>) {
        if requests.each.is_empty() {
            return;
        }
        self.request_bytes.fetch_add(requests.bytes.len(), Relaxed);
        self.state().requests.push_front(requests);
        self.batches.fetch_add(1, SeqCst);
        self.tell_a_lane();
    }

    /// No connection can be opened, for this reason. So requests that wait for one, if only here,
    /// are not sent this way.
    pub fn unreachable(&self, error: io::Error) {
        let requests = std::mem::take(&mut self.state().requests);
        for Requests { bytes, each } in requests {
            self.batches.fetch_sub(1, Relaxed);
            self.request_bytes.fetch_sub(bytes.len(), Relaxed);
            self.ready.fetch_sub(each.len(), Relaxed);
            let unread = |request: Request<W::Job>| Answer {
                job: request.job,
                result: Err(Lost::Unread),
            };
            let each = each.into_iter().map(unread).collect();
            self.finish(Answers { bytes, each });
        }
        self.work.unreachable(error);
        self.arrived();
    }

    /// Have a lane take requests, if one waits for some. Returns whether that is so.
    fn tell_a_lane(&self) -> bool {
        let hungry =
            |(_, hungry): &&(Notify, AtomicBool)| hungry.load(SeqCst) && hungry.swap(false, SeqCst);
        let lane = self.lanes.iter().find(hungry);
        if let Some((lane, _)) = lane {
            lane.notify_one();
        }
        lane.is_some()
    }

    /// Have `answers` dealt with.
    pub fn give(&self, answers: Answers<W::Job>) {
        if self.is_quick() {
            return self.finish(answers);
        }
        let mut state = self.state();
        self.answer_bytes.fetch_add(answers.bytes.len(), Relaxed);
        state.answers.push_back(answers);
        let has_idle = state.idle > 0;
        drop(state);
        if has_idle {
            self.changed.notify_one();
        }
    }

    /// Waits until a lane may have something to do that it had not before.
    pub async fn told(&self, lane: usize) {
        self.lanes[lane].0.notified().await;
    }

    /// Nobody waits for the rest.
    pub fn give_up(&self) {
        self.over.store(true, Relaxed);
        self.tell_all();
    }

    fn end_if_over(&self) {
        if self.work.is_over() && !self.over.swap(true, Relaxed) {
            self.tell_all();
        }
    }

    /// Waits until everything is over.
    pub async fn ended(&self) {
        self.ended.notified().await;
    }

    /// Wake everybody.
    pub fn tell_all(&self) {
        self.ended.notify_one();
        // Whoever is about to wait has looked at what has changed, or holds this.
        drop(self.state());
        self.changed.notify_all();
        for (lane, _) in &self.lanes {
            lane.notify_one();
        }
    }

    /// How many more threads for files would find something to do that the others do not get
    /// to. Where files are in memory, more than `few` only get in each other's way. But most
    /// threads that read from a disk or a server do nothing but wait for it.
    pub fn lacks_threads(&self, few: usize) -> usize {
        let starving = || {
            let hungry = self.lanes.iter().any(|(_, hungry)| hungry.load(Relaxed));
            hungry && self.work.waiting() > 0
        };
        // The last ones count most.
        let halve = |count: &AtomicU64| {
            let now = count.load(Relaxed);
            count.fetch_sub(now / 2, Relaxed);
            now
        };
        let (worked, waited) = (halve(&self.worked), halve(&self.waited));
        let waits = waited > worked * WAITS;
        // A few tell enough to begin with, and none speaks against going on.
        let quick = !waits && (worked >= 4 || self.is_quick());
        if self.quick.swap(quick, Relaxed) && !quick {
            self.changed.notify_all();
        }
        let most = match waits {
            true => self.most_threads,
            false => few.min(self.most_threads),
        };
        let state = self.state();
        let behind = state.idle == 0
            && (state.answers.len() > state.threads || state.requests.is_empty() && starving());
        match behind {
            true => (state.threads / 4 + 1).min(most.saturating_sub(state.threads)),
            false => 0,
        }
    }

    /// Deal with files until everything is over.
    pub fn deal_with_files(&self) {
        self.state().threads += 1;
        loop {
            let mut state = self.state();
            if self.is_over() {
                state.threads -= 1;
                return;
            }
            // What is there already goes before what is asked for next.
            if let Some(answers) = state.answers.pop_front() {
                drop(state);
                self.answer_bytes.fetch_sub(answers.bytes.len(), Relaxed);
                self.finish(answers);
                continue;
            }
            let now = Instant::now();
            let room = !self.is_quick()
                && self.ready.load(Relaxed) < self.wanted.load(Relaxed)
                && self.request_bytes.load(Relaxed) < REQUESTS;
            if state.is_due(now) && room {
                state.later = None;
                drop(state);
                self.prepare();
                continue;
            }
            // Waking up now and then costs little, and nothing can go wrong for long.
            let wait = match state.later {
                Some(at) if room => at.saturating_duration_since(now),
                _ => Duration::from_millis(50),
            };
            state.idle += 1;
            let wait = wait.clamp(Duration::from_micros(100), Duration::from_millis(50));
            let woken = self.changed.wait_timeout(state, wait);
            let (mut state, _) = woken.unwrap_or_else(|error| error.into_inner());
            state.idle -= 1;
        }
    }

    /// How many answers make a batch. They come from many directories at a time, each of which
    /// has to be opened for those that are in it. But threads that wait for a disk should share
    /// what there is to do.
    pub fn enough(&self) -> usize {
        match self.is_quick() {
            true => 4 * BATCH,
            false => BATCH,
        }
    }

    fn is_quick(&self) -> bool {
        self.quick.load(Relaxed)
    }

    /// Do some `work` with files, and take note of how it goes.
    fn work<T>(&self, work: impl FnOnce() -> T) -> T {
        let before = waits();
        let at_work = at_work();
        let result = work();
        drop(at_work);
        let waited = waits().saturating_sub(before);
        self.worked.fetch_add(1, Relaxed);
        if waited > 0 {
            self.waited.fetch_add(waited, Relaxed);
        }
        result
    }

    fn finish(&self, mut answers: Answers<W::Job>) {
        let before = self.work.waiting();
        self.work(|| self.work.finish(&mut answers));
        self.reuse(answers.bytes);
        if self.work.waiting() > before {
            // Some have to go again, and maybe sooner than what is there already.
            self.state().later = None;
            self.changed.notify_one();
        }
        self.end_if_over();
    }

    /// Make a batch of requests, if there is anything to make them for.
    fn make(&self) -> Option<Requests<W::Job>> {
        // Few jobs are spread over all lanes.
        let fair = self.left().div_ceil(4 * self.lanes.len());
        let mut requests = Requests {
            bytes: self.buffer(),
            each: VecDeque::with_capacity(BATCH),
        };
        let fit = BATCH_BYTES / self.usual.load(Relaxed).max(1);
        let most = fair.min(fit).clamp(1, BATCH);
        let prepared = self.work(|| self.work.prepare(most, &mut requests));
        let count = requests.each.len();
        if count > 0 {
            let (old, new) = (self.usual.load(Relaxed), requests.bytes.len() / count);
            self.usual.store((old * 3 + new) / 4, Relaxed);
        }
        self.ready.fetch_add(count, Relaxed);
        if let Prepared::None(until) = prepared {
            // Jobs can have arrived since. Whoever brought them woke one of these threads,
            // or this one looks again soon.
            let soon = Instant::now() + Duration::from_millis(50);
            self.state().later = Some(until.map_or(soon, |until| until.min(soon)));
        }
        self.end_if_over();
        if count > 0 {
            return Some(requests);
        }
        self.reuse(requests.bytes);
        None
    }

    fn prepare(&self) {
        if let Some(requests) = self.make() {
            self.request_bytes.fetch_add(requests.bytes.len(), Relaxed);
            self.state().requests.push_back(requests);
            self.batches.fetch_add(1, SeqCst);
            self.tell_a_lane();
        }
    }
}
