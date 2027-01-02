//! A thread with connections, each of which has several requests on its way.
//!
//! The service takes the requests of a connection one after another. It works on the next
//! while the answer to the last is on its way here, so a connection is worth as many as fit
//! into a round trip. How many that are follows from what is measured on it.
//!
//! Only their order tells which request each answer is for. HTTP/1.1 demands that they come in the
//! order of the requests (RFC 9112, section 9.3.2), and nothing here can show that a service does
//! something else. So whoever gets an answer compares it with what it should be about: a download
//! with what was listed, and an upload with what was sent ([`super::Receipts`]).
use super::{
    connection::Connection,
    exchange::{
        processor_time, Answer, Answers, Exchange, Lost, Order, Reply, Request, Requests, Work,
        BATCH, BATCH_BYTES,
    },
    flow::Seen,
    http1::{self, Body},
    line::{GoesOn, Line},
    pace::{self, Observed, Pace, Tally, OLD_ROUNDS, ROUNDS},
    template::Service,
};
use crate::s3::{
    client::{connect_directly, is_shortage, CONNECT_TIMEOUT, HEADER_TIMEOUT},
    dns::CoalescingDns,
    stall::{self, on_a_lane, unanswered, waits_on_purpose, InFlight, Unanswered},
    surprises::{accepted_early, names_what_is_stored},
};
use rustls::{pki_types::ServerName, ClientConfig};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io::{self, IoSlice},
    os::fd::RawFd,
    rc::Rc,
    sync::{
        atomic::{
            AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{Relaxed, SeqCst},
        },
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// The most requests on their way on a connection. More would take longer to come back to
/// than they save, and all wait behind one that takes long.
pub(super) const DEEPEST: usize = 16;
/// The same until it is known how long the service works on one, and how many seconds that is until then.
/// Fast services could do with more, and with slow ones, as many wait for others that have taken their
/// place.
const FIRST_DEPTH: usize = 5;
const FIRST_SERVES: f64 = 0.02;
/// More files than this share connections, if they have to. To open one takes about as long as
/// two others do.
const APART: usize = 512;
const SHARE: usize = 3;
/// Connections that are opened at once.
const EARLY: usize = 64;
/// With a service this near, few connections are as good as many, and it soon shows if more
/// would help. Each costs a small server as much as several files. Further away, a file that has a
/// connection of its own saves the time that the service works on others.
const NEAR: Duration = Duration::from_millis(2);
const BESIDE: usize = 32;
/// Seconds from one handshake to the next with a service that is more than a few machines.
const CHEAP: f64 = 1e-3;
/// But if it takes this long to answer, it makes no difference how near it is. Some are near
/// everywhere, and have to ask another machine that is far away.
const SLOW: Duration = Duration::from_millis(5);
/// A small machine has the first of several answers sooner than this. Those of large services take two or
/// three times as long.
const SOONER: Duration = Duration::from_millis(8);
/// Connections to begin with in other cases, and how long a service has to take for that not to be
/// enough.
const USUAL: usize = 2 << 10;
const SLOWER: Duration = Duration::from_millis(90);
/// Connections that are opened in a millisecond at least, and so many that can be under way at any
/// time. Those to a service that is near are soon there, and then others follow.
const OPENINGS: f64 = 3.0;
const UNDER_WAY: f64 = 128.0;
/// A connection takes this much at a time. Small files are less than that altogether.
const SOME: usize = 256 << 10;
/// So many answers tell how long a service takes.
const A_FEW: usize = 16;
/// The most that an answer to anything but a successful read has to say.
const EXPLANATION: usize = 256 << 10;
/// What connections read into, one after another.
const BUFFER: usize = 256 << 10;
/// A download should have its answer after so many times as long as is usual, and has this long in
/// any case. Otherwise the service, or something in front of it, may have lost the request. So it goes
/// again, and has twice as long each time, as some objects just take their time. The last time, it has
/// as long as any other request.
///
/// An upload has all the time. If it were sent again, and the service got to the first one after
/// that, it could replace something that is newer than both.
const LATE: u32 = 10;
const SOONEST: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 3 });
/// Services close connections that have had nothing to do for some seconds. If they do that sooner,
/// there is no use in opening others right away.
const SHORT: Duration = Duration::from_secs(1);
/// How often opening a connection may fail in a row as long as none has brought an answer.
const UNKNOWN: u32 = 2;
/// How often lanes look at things that nobody tells them.
const TICK: Duration = Duration::from_millis(10);
/// How often at the packets that were lost.
const OFTEN: Duration = Duration::from_millis(50);
/// And how often at connections on which nothing has come for that long.
const LOOK: Duration = Duration::from_secs(1);

/// So many threads can deal with files that are in memory as fast as the other processors can
/// send them.
pub(super) fn few_file_threads(processors: usize) -> usize {
    processors.div_ceil(2)
}

/// What a request with so many bytes counts for on a slow line. Until it has heard back, a new
/// connection sends ten packets.
fn on_line(bytes: usize) -> usize {
    bytes.min(28 << 10)
}

/// How long the service has for an answer that `usual`ly takes so long, where that was tried in vain so
/// often before, of so many times after the first. Giving up the last one is final, so it has as long as
/// anything else.
pub(super) fn patience(usual: Duration, tries: u32, retries: u32) -> Duration {
    if tries >= retries {
        return HEADER_TIMEOUT;
    }
    let first = (usual * LATE).max(SOONEST);
    (first * (1 << tries.min(6))).min(HEADER_TIMEOUT)
}

/// How many requests a connection is worth if the service works on each for so many seconds: as
/// many as arrive there during a round trip, and a few that wait for their turn.
fn depth(round: Duration, serves: f64) -> usize {
    let fit = round.as_secs_f64() / serves.max(1e-4);
    if fit < 0.5 {
        // Hardly any time passes between two of them, and another would wait for one that may take long.
        return 1;
    }
    // There is one that it works on, and as many as it does meanwhile wait for their turn, or two.
    (1.0 + fit + fit.min(1.0)).ceil().min(DEEPEST as f64) as usize
}

/// How many connections are enough to begin with, however many files there are. The service is so
/// far `away`, and `serves` a request in that time, or in none as long as that is not known. Before
/// there are any jobs, their number is a `guess`.
///
/// A service that is near can be a small machine. It is none if it does handshakes soon after each
/// other ([`Line::handshakes`]), and still takes its time for a request. That shows by the first ones
/// for files, of which the `quickest` took so long. Others say less. They may have waited for all the
/// handshakes.
fn enough_at_first(
    away: Duration,
    serves: Duration,
    quickest: Option<Duration>,
    guess: bool,
    each: Option<f64>,
) -> usize {
    let handshakes = Duration::from_secs_f64(CHEAP * 2.0 * BESIDE as f64);
    let is_small = |each: f64| {
        each > CHEAP || serves < SLOW + handshakes && quickest.is_none_or(|time| time < SOONER)
    };
    if away < NEAR && each.is_none_or(is_small) {
        BESIDE
    } else if serves >= SLOWER {
        usize::MAX
    } else if guess {
        // Others can be there in little more than a round trip, once they are needed.
        EARLY.max((away.as_secs_f64() * 1e3 * OPENINGS) as usize)
    } else {
        USUAL
    }
}

/// How long the service worked on each of `answered` requests. Their answers came together by
/// `now`, after others did at `last`. The `first` of these requests was sent then, and the way
/// there and back takes a `round`.
fn worked(
    answered: usize,
    now: Instant,
    first: Instant,
    last: Instant,
    round: Duration,
) -> Duration {
    // The service did not begin with these before it was done with those others, nor before they
    // had arrived there. As it goes from each to the next, the later of the two is when it did.
    let since_first = (now - first).saturating_sub(round);
    since_first.min(now - last) / answered as u32
}

/// What is known before the first connection is opened.
pub(super) struct Bounds {
    /// The largest contents that an answer may have.
    pub largest: usize,
    /// The most requests on their way on a connection, and so many if there are enough.
    pub deepest: usize,
    pub together: usize,
    /// About how many bytes of requests and answers can be on their way on all of them, and how
    /// many of those can wait here until their connection takes them.
    pub on_the_way: usize,
    pub unsent: usize,
    /// The service closes connections after so many requests, if that is known.
    pub most_requests: Option<usize>,
    /// How often in a row opening a connection may fail while there is no other, once there was one.
    pub patience: u32,
    pub processors: usize,
    /// Handshakes that can be under way at a time at first.
    pub at_once: usize,
    /// Nothing is known of the jobs yet, which may be few.
    pub guess: bool,
}

/// What the lanes know about the service, and have in common otherwise.
pub(super) struct Shared<W: Work> {
    pub exchange: Exchange<W>,
    pub service: Service,
    pub tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    pub names: CoalescingDns,
    bounds: Bounds,
    /// If it is not known how many requests the service takes on a connection, some that it closed
    /// after the same number tell: the number, how many in a row, and when the last one was closed.
    most_requests: AtomicUsize,
    closed_after: Mutex<(usize, u32, Option<Instant>)>,
    /// As in [`Bounds`], but one if the service does not go on to the next request that is there.
    /// It does if it has answered one that was sent while others were on their way.
    deepest: AtomicUsize,
    goes_on: AtomicBool,
    pace: Mutex<(Pace, Instant, Counted)>,
    /// How many connections to begin with unless the service is near, and the shortest time in
    /// microseconds that it took to reach it.
    first: AtomicUsize,
    nearest: AtomicU64,
    /// As in [`Bounds`], until there are jobs.
    guess: AtomicBool,
    /// There were enough answers to know how long the service takes, and until then how long it
    /// took for something else, in microseconds, or 0.
    has_answered: AtomicBool,
    answers: AtomicU64,
    openings: Mutex<Openings>,
    line: Line,
    /// How many requests are answered in a millisecond.
    speed: AtomicUsize,
    pub threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// How many connections may carry requests, how many are to be open, and how many requests may
    /// be on their way.
    allowed: AtomicUsize,
    to_open: AtomicUsize,
    most_sent: AtomicUsize,
    /// Connections that are open or being opened, those that are ready for requests, those that
    /// carry some, and the requests on their way.
    open: AtomicUsize,
    ready: AtomicUsize,
    busy: AtomicUsize,
    /// Those of them that could carry more if there were any.
    idle: AtomicUsize,
    sent: AtomicUsize,
    /// About how many bytes those are, with what is expected in return, and how many are still here.
    bytes: AtomicUsize,
    unsent: AtomicUsize,
    /// So many requests are enough on a slow line.
    at_once: AtomicUsize,
    /// The same where none counts more than a new connection can send at once, and how many of those
    /// have got through. How many microseconds the quickest answer took since the last turn, and how
    /// many packets were lost, and how many there were.
    on_line: AtomicUsize,
    bytes_done: AtomicU64,
    quickest: AtomicU64,
    packets_lost: AtomicU64,
    packets: AtomicU64,
    /// Those that have carried requests for some round trips.
    warm: AtomicUsize,
    warm_answered: AtomicU64,
    /// Answers, by the rounds of their requests as [`Pace`] counts them, and which one this is.
    rounds: [Came; ROUNDS + 1],
    this_round: AtomicUsize,
    /// Means in microseconds, or 0 if nothing is known yet.
    opening: Mean,
    round: Mean,
    answering: Mean,
    serving: Mean,
    /// How long the service took for each of the first ones, in microseconds, and how many those are.
    first_times: [AtomicU64; A_FEW],
    timed: AtomicUsize,
    /// Connections could not be opened, or got requests and gave no answer. As long as there was none
    /// since, whoever watches the copy knows that it tries again. And others were closed soon without
    /// having got any.
    failed: InVain,
    again: Mutex<Option<stall::Again>>,
    unused: InVain,
    /// A thread has, so that its jobs are lost.
    pub panicked: AtomicBool,
    /// For the log.
    opened: AtomicU64,
    lost: AtomicU64,
    most_open: AtomicUsize,
}

/// Ends everything if the thread that has it panics. Nobody else would say that its jobs are lost.
pub(super) struct Alarm<W: Work>(pub Arc<Shared<W>>);
impl<W: Work> Drop for Alarm<W> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.panicked.store(true, Relaxed);
            self.0.exchange.give_up();
        }
    }
}

/// Something that connections were no use for, and how often in a row. Several that were under way at
/// the same time count once. Until one is of use, they are tried one at a time and less and less often.
#[derive(Default)]
struct InVain {
    times: AtomicU32,
    /// When to try again, and as of when it counts once more. And when somebody did so.
    next: Mutex<(Option<Instant>, Option<Instant>)>,
}
impl InVain {
    /// How long to wait before the next try.
    fn pause(times: u32) -> Duration {
        const SOON: Duration = Duration::from_millis(100);
        const LATEST: Duration = Duration::from_secs(5);
        (SOON * (1 << times.min(6))).min(LATEST)
    }

    /// One more that was `started` then. Returns how often that was by now.
    fn add(&self, started: Instant) -> u32 {
        let mut next = self.next.lock().unwrap();
        if next.0.is_some_and(|next| started < next) {
            return self.times.load(Relaxed);
        }
        let times = self.times.load(Relaxed) + 1;
        self.times.store(times, Relaxed);
        *next = (Some(Instant::now() + Self::pause(times)), None);
        times
    }

    fn is_there(&self) -> bool {
        self.times.load(Relaxed) > 0
    }

    /// Whether whoever asks may try again. Others may not for a while then.
    fn may_try(&self) -> bool {
        let times = self.times.load(Relaxed);
        if times == 0 {
            return true;
        }
        let (now, mut next) = (Instant::now(), self.next.lock().unwrap());
        let (next, tried) = &mut *next;
        let waits = tried.map(|tried| tried + Self::pause(times)).max(*next);
        let may = waits.is_none_or(|until| now >= until);
        if may {
            *tried = Some(now);
        }
        may
    }

    /// One was of use. Returns whether that is news.
    fn is_over(&self) -> bool {
        // Nobody writes this while all goes well.
        let news = self.is_there();
        if news {
            *self.next.lock().unwrap() = (None, None);
            self.times.store(0, Relaxed);
        }
        news
    }
}

/// How many connections are opened at a time, and how fast they follow each other.
///
/// The answers to many handshakes come at about the same time, and are more than an ordinary line
/// can take in at once. Services also only take so many from one client, and hold back the others
/// or lose them. It takes longer to find out about that than to open them one after the other.
struct Openings {
    /// So many may begin by now, as of this time.
    credit: f64,
    at: Instant,
    /// Those that have begun, and the most of them. That grows with each that does not take
    /// longer than the `fastest`, and becomes less if one does.
    under_way: usize,
    most: f64,
    fastest: Duration,
    reduced: Instant,
}

impl Openings {
    fn new(most: usize) -> Self {
        let now = Instant::now();
        Self {
            credit: EARLY as f64,
            at: now,
            under_way: 0,
            most: most as f64,
            fastest: Duration::MAX,
            reduced: now,
        }
    }

    /// How many of `wanted` connections may begin now, at a `rate` a millisecond.
    fn begin(&mut self, wanted: usize, rate: f64) -> usize {
        let more = self.at.elapsed().as_secs_f64() * 1e3 * rate;
        self.at = Instant::now();
        let most = rate * 4.0 * TICK.as_millis() as f64;
        self.credit = (self.credit + more).min(most.max(EARLY as f64));
        let room = (self.most as usize).saturating_sub(self.under_way);
        let may = (self.credit as usize).min(wanted).min(room);
        self.credit -= may as f64;
        self.under_way += may;
        may
    }

    fn end(&mut self, took: Option<Duration>) {
        // Something that was lost is sent again after a fifth of a second at the soonest.
        const LATE: Duration = Duration::from_millis(150);
        self.under_way = self.under_way.saturating_sub(1);
        let Some(took) = took else {
            return;
        };
        self.fastest = self.fastest.min(took);
        if took < self.fastest * 3 / 2 + LATE {
            self.most += 1.0;
        } else if self.reduced.elapsed() > took {
            // Others that are late now had begun before.
            self.reduced = Instant::now();
            self.most = (self.most * 0.7).max(EARLY as f64);
        }
    }
}

/// The requests of a round, without those that were lost, and what came of them.
#[derive(Default)]
struct Came {
    sent: AtomicU64,
    answered: AtomicU64,
    refused: AtomicU64,
}

/// What was counted at the last turn.
pub(super) struct Counted {
    answered: u64,
    warm_answered: u64,
    /// Bytes that had got through.
    carried: u64,
    /// The processor time of all threads, and about how much of the processors that is.
    computed: Duration,
    computes: f64,
}

#[derive(Default)]
struct Mean(AtomicU64);
impl Mean {
    fn add(&self, sample: Duration) {
        let (old, new) = (self.0.load(Relaxed), sample.as_micros() as u64);
        let next = if old == 0 { new } else { (old * 31 + new) / 32 };
        self.0.store(next.max(1), Relaxed);
    }
    fn get(&self) -> Option<Duration> {
        match self.0.load(Relaxed) {
            0 => None,
            micros => Some(Duration::from_micros(micros)),
        }
    }
}

impl<W: Work> Shared<W> {
    pub fn new(
        exchange: Exchange<W>,
        service: Service,
        tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
        pace: Pace,
        bounds: Bounds,
    ) -> Self {
        Self {
            exchange,
            service,
            tls,
            names: CoalescingDns::default(),
            most_requests: bounds.most_requests.unwrap_or(usize::MAX).into(),
            closed_after: Mutex::default(),
            deepest: bounds.deepest.into(),
            goes_on: AtomicBool::new(false),
            allowed: pace.allowed().into(),
            to_open: pace.open().into(),
            most_sent: pace.requests().into(),
            this_round: pace.round().into(),
            rounds: Default::default(),
            pace: Mutex::new((
                pace,
                Instant::now(),
                Counted {
                    answered: 0,
                    warm_answered: 0,
                    carried: 0,
                    computed: processor_time(),
                    computes: 0.0,
                },
            )),
            first: AtomicUsize::new(0),
            nearest: AtomicU64::new(u64::MAX),
            guess: bounds.guess.into(),
            has_answered: AtomicBool::new(false),
            answers: AtomicU64::new(0),
            openings: Mutex::new(Openings::new(bounds.at_once)),
            line: Line::new(!W::READS),
            speed: AtomicUsize::new(0),
            bounds,
            threads: Mutex::default(),
            open: AtomicUsize::new(0),
            ready: AtomicUsize::new(0),
            busy: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
            sent: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            unsent: AtomicUsize::new(0),
            at_once: AtomicUsize::new(usize::MAX),
            on_line: AtomicUsize::new(0),
            bytes_done: AtomicU64::new(0),
            quickest: AtomicU64::new(u64::MAX),
            packets_lost: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            panicked: AtomicBool::new(false),
            warm: AtomicUsize::new(0),
            warm_answered: AtomicU64::new(0),
            opening: Mean::default(),
            round: Mean::default(),
            answering: Mean::default(),
            serving: Mean::default(),
            first_times: [const { AtomicU64::new(0) }; A_FEW],
            timed: AtomicUsize::new(0),
            failed: InVain::default(),
            again: Mutex::default(),
            unused: InVain::default(),
            opened: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            most_open: AtomicUsize::new(0),
        }
    }

    fn came(&self) -> [Tally; ROUNDS + 1] {
        self.rounds.each_ref().map(|came| Tally {
            sent: came.sent.load(Relaxed),
            answered: came.answered.load(Relaxed),
            refused: came.refused.load(Relaxed),
        })
    }

    /// For the log.
    pub fn totals(&self) -> serde_json::Value {
        let micros = |mean: &Mean| mean.get().map(|time| time.as_micros() as u64);
        let (answered, refused) = pace::totals(&self.came());
        serde_json::json!({
            "answered": answered,
            "refused": refused,
            "connections": self.opened.load(Relaxed),
            "most_open": self.most_open.load(Relaxed),
            "lost": self.lost.load(Relaxed),
            "allowed": self.allowed.load(Relaxed),
            "open_us": micros(&self.opening),
            "answer_us": micros(&self.answering),
            "serves_us": micros(&self.serving),
        })
    }

    /// See whether the service takes more, or wants less. Whichever lane comes first does it.
    fn take_stock(&self) {
        let Ok(mut pace) = self.pace.try_lock() else {
            return;
        };
        let (pace, last, counted) = &mut *pace;
        let took = last.elapsed();
        if took < 2 * TICK {
            return;
        }
        *last = Instant::now();
        let computed = processor_time();
        let share = computed.saturating_sub(counted.computed).as_secs_f64()
            / (took.as_secs_f64() * self.bounds.processors as f64);
        let rounds = self.came();
        let (answered, refused) = pace::totals(&rounds);
        let now = Counted {
            answered,
            warm_answered: self.warm_answered.load(Relaxed),
            carried: self.bytes_done.load(Relaxed),
            computed,
            // A moment tells little.
            computes: counted.computes * 0.75 + share.min(1.0) * 0.25,
        };
        let usual = Duration::from_millis(100);
        let serves = self.serving.get();
        let round = self.round.get().unwrap_or(usual);
        // With less than half of what the connections could carry on its way, something else than
        // their number decides how fast it goes.
        let busy = self.busy.load(Relaxed);
        let depth = serves.map_or(1, |serves| depth(round, serves.as_secs_f64()));
        let most = self.most_requests.load(Relaxed);
        let depth = depth.min(self.deepest.load(Relaxed)).min(most);
        let sent = self.sent.load(Relaxed);
        let short = 2 * sent < busy * depth;
        let observed = Observed {
            rounds,
            on_the_way: sent as u64,
            ready: self.ready.load(Relaxed) as u64,
            warm: self.warm.load(Relaxed) as u64,
            warm_answered: now.warm_answered - counted.warm_answered,
            answer: round + serves.unwrap_or(usual / 4),
            open: self.opening.get().unwrap_or(usual),
            serves,
            short,
            computes: now.computes,
        };
        if self.timed.load(SeqCst) >= A_FEW && !self.has_answered.swap(true, SeqCst) {
            self.begin(pace);
        }
        self.line.turn(
            took,
            Seen {
                on_the_way: self.on_line.load(Relaxed) as f64,
                carried: (now.carried - counted.carried) as f64,
                answers: answered - counted.answered,
                quickest: self.quickest.swap(u64::MAX, Relaxed) as f64 / 1e6,
                lost: self.packets_lost.swap(0, Relaxed),
                packets: self.packets.swap(0, Relaxed),
                answer: round + self.served_first(),
            },
        );
        if let Some(most) = self.line.most().filter(|_| sent > 0) {
            let each = self.on_line.load(Relaxed) / sent;
            self.at_once.store(most / each.max(1), Relaxed);
        }
        let speed = (answered - counted.answered) as f64 / (took.as_secs_f64() * 1e3);
        *counted = now;
        self.speed.store(speed as usize, Relaxed);
        let allowed = pace.turn(took, observed);
        self.follow(pace);
        self.exchange
            .wants(allowed.saturating_mul(DEEPEST).min(1 << 15));
        crate::s3::diagnostics::lanes(|| {
            let [open, ready, busy, sent] =
                [&self.open, &self.ready, &self.busy, &self.sent].map(|count| count.load(Relaxed));
            serde_json::json!({
                "allowed": allowed,
                "connections": {
                    "open": open, "ready": ready, "busy": busy,
                    "idle": self.idle.load(Relaxed), "warm": observed.warm,
                },
                "requests": { "sent": sent, "answered": answered, "refused": refused },
                "bytes": {
                    "sent": self.on_line.load(Relaxed),
                    "most": self.line.most(),
                    "flow": self.line.flow(),
                    "done": self.bytes_done.load(Relaxed),
                },
                "left": self.exchange.left(),
                "files": self.exchange.stock(),
                "computes": observed.computes,
                "state": pace.state(),
                "answer_s": observed.answer.as_secs_f64(),
                "serves_s": observed.serves.map(|time| time.as_secs_f64()),
            })
        });
    }

    fn follow(&self, pace: &Pace) {
        self.allowed.store(pace.allowed(), Relaxed);
        self.to_open.store(pace.open(), Relaxed);
        self.most_sent.store(pace.requests(), Relaxed);
        self.this_round.store(pace.round(), Relaxed);
    }

    /// The service has closed a connection that was opened at this time, after so many answers.
    fn closes_after(&self, served: usize, opened: Instant) {
        /// So many in a row are no chance.
        const TIMES: u32 = 3;
        let mut closed = self.closed_after.lock().unwrap();
        let (number, times, last) = &mut *closed;
        // When a machine of the service goes out of use, many are closed that have had about as many
        // since they were opened together. That is one event, which tells nothing.
        if last.is_some_and(|last| opened < last) {
            return;
        }
        *times = if *number == served { *times + 1 } else { 1 };
        (*number, *last) = (served, Some(Instant::now()));
        if *times >= TIMES {
            self.most_requests.fetch_min(served, Relaxed);
        }
    }

    /// What counts for this round, or for all that are over.
    fn of_round(&self, round: usize) -> &Came {
        match round + 1 >= self.this_round.load(Relaxed) {
            true => &self.rounds[round % ROUNDS],
            false => &self.rounds[OLD_ROUNDS],
        }
    }

    /// How many more requests may be on their way.
    fn room(&self) -> usize {
        let most = self.most_sent.load(Relaxed);
        most.saturating_sub(self.sent.load(Relaxed))
    }

    /// Begin with `first` connections after all, if it was to be fewer.
    pub fn begin_with(&self, first: usize) {
        self.first.fetch_max(first, SeqCst);
        if let Ok(mut pace) = self.pace.lock() {
            self.begin(&mut pace.0);
        }
    }

    /// Have `pace` begin with what is known by now. The first connections have got through long
    /// before there could be too many.
    fn begin(&self, pace: &mut Pace) {
        let first = self.first.load(SeqCst);
        let has_answered = self.has_answered.load(SeqCst);
        let serves = match has_answered {
            true => self.served_first(),
            false => self.served_others(),
        };
        let quickest = || {
            let times = self.first_times.iter().map(|time| time.load(SeqCst));
            Duration::from_micros(times.min().unwrap_or_default())
        };
        let enough = match self.nearest.load(SeqCst) {
            u64::MAX => USUAL,
            away => {
                let away = Duration::from_micros(away);
                // If it has answered something else soon, a service that is near only takes long for
                // these because it has so much to do.
                let serves = if away < NEAR {
                    self.served_others()
                } else {
                    serves
                };
                let guess = self.guess.load(SeqCst);
                let quickest = has_answered.then(quickest);
                enough_at_first(away, serves, quickest, guess, self.line.handshakes())
            }
        };
        let room = self.line.room(Some(serves).filter(|time| !time.is_zero()));
        // Those that are there have cost what they do.
        let room = room.max(self.ready.load(Relaxed));
        // With so few, each has to prove that it helps.
        let costly = enough == BESIDE || self.line.is_slow();
        pace.begin_with(first.min(enough).min(room), costly);
        self.follow(pace);
    }

    /// The service took so long for a request.
    fn took(&self, time: Duration) {
        if self.timed.load(Relaxed) < A_FEW {
            let place = self.timed.fetch_add(1, SeqCst);
            if let Some(first) = self.first_times.get(place) {
                first.store(time.as_micros() as u64, SeqCst);
            }
        }
    }

    /// How long it took for the first ones. Some of them seem to take longer, as this machine has a
    /// lot to do at first. And if the way to the service is not always the same, some seem to take
    /// no time. So this is what a quarter of them took at most.
    fn served_first(&self) -> Duration {
        let mut times = self.first_times.each_ref().map(|time| time.load(SeqCst));
        times.sort_unstable();
        Duration::from_micros(times[A_FEW / 4])
    }

    /// About how long the service takes for a request, or nothing if that is not known.
    fn serves(&self) -> Duration {
        match self.has_answered.load(SeqCst) {
            true => self.serving.get().unwrap_or_default(),
            false => self.served_others(),
        }
    }

    /// The same for something else than files.
    fn served_others(&self) -> Duration {
        // That can have been the way there, and several times if it was for the first request on a
        // connection.
        let away = self.nearest.load(SeqCst);
        let answers = self.answers.load(SeqCst);
        Duration::from_micros(answers.saturating_sub(away.saturating_mul(4)))
    }

    /// There are jobs, so what is said of their number from now on is no guess. The service took so
    /// long for something else.
    pub fn knows_jobs(&self, answers: Option<Duration>) {
        self.guess.store(false, SeqCst);
        let micros = answers.map_or(0, |time| time.as_micros() as u64);
        self.answers.store(micros, SeqCst);
    }

    /// A connection took this long to reach the service, by one round trip.
    fn reached(&self, took: Duration) {
        let took = took.as_micros() as u64;
        if self.nearest.fetch_min(took, SeqCst) == u64::MAX {
            self.begin_with(0);
        }
    }

    /// Start as many threads for files as would find something to do.
    fn add_file_threads(self: &Arc<Self>) {
        for _ in 0..self
            .exchange
            .lacks_threads(few_file_threads(self.bounds.processors))
        {
            // Without another thread, this only takes longer.
            if self.add_file_thread().is_err() {
                break;
            }
        }
    }

    pub fn add_file_thread(self: &Arc<Self>) -> io::Result<()> {
        let shared = self.clone();
        let thread = std::thread::Builder::new().name("syq-s3-files".into());
        let thread = thread.spawn(move || {
            let _alarm = Alarm(shared.clone());
            shared.exchange.deal_with_files();
        })?;
        self.threads.lock().unwrap().push(thread);
        Ok(())
    }

    /// How many connections there should be now.
    fn wanted(&self) -> usize {
        let left = self.exchange.left() + self.exchange.work.expected();
        if left == 0 || self.exchange.is_over() {
            return 0;
        }
        let files = left + self.sent.load(Relaxed);
        // With twice as many, each has half the work, and the last one begins twice as late. The
        // two times are the same for this number, if all of them are still to be opened.
        let serves = self.serves().as_secs_f64() * 1e3;
        let even = (files as f64 * serves * self.openings_in_a_millisecond()).sqrt() as usize;
        let worth = files
            .min(APART)
            .max(files.div_ceil(SHARE))
            .max(even)
            .min(files);
        let wanted = self.to_open.load(Relaxed).min(worth);
        // If many have nothing to do, others would not have either.
        match self.idle.load(Relaxed) > self.ready.load(Relaxed) / 8 {
            true => wanted.min(self.open.load(Relaxed)),
            false => wanted,
        }
    }

    fn openings_in_a_millisecond(&self) -> f64 {
        // A service that answers many requests also takes as many connections. But a handshake
        // takes a quarter of a millisecond here, and most of the processors have to be left for
        // requests.
        let speed = self.speed.load(Relaxed) as f64;
        // If it closes them soon, each takes the place of another, and there should be more.
        let needs = 2.0 * speed / self.most_requests.load(Relaxed) as f64;
        let takes = self.opening.get().map(|time| time.as_secs_f64() * 1e3);
        let soon = takes.map_or(0.0, |takes| UNDER_WAY / takes);
        let processors = self.bounds.processors as f64;
        speed.max(needs).max(soon).min(processors).max(OPENINGS)
    }

    /// How many of the connections that a lane could open now it should.
    fn may_open(&self, wanted: usize) -> usize {
        if wanted == 0 {
            return 0;
        }
        let rate = self.openings_in_a_millisecond();
        let openings = self.openings.lock();
        openings.map_or(0, |mut openings| openings.begin(wanted, rate))
    }

    /// A connection that [`Self::may_open`] has allowed took so long to open, or has failed.
    fn has_opened(&self, took: Option<Duration>) {
        if let Ok(mut openings) = self.openings.lock() {
            openings.end(took);
        }
    }

    /// Whether another connection may carry requests. Then it counts as one that does.
    fn let_work(&self) -> bool {
        let allowed = self.allowed.load(Relaxed);
        let another = |busy: usize| (busy < allowed).then_some(busy + 1);
        self.busy.fetch_update(Relaxed, Relaxed, another).is_ok()
    }

    /// There was an answer, so whatever was the matter with connections is over.
    fn goes_well(&self) {
        self.unused.is_over();
        if self.failed.is_over() {
            self.again.lock().unwrap().take();
        }
    }

    /// Nothing waits for connections any more.
    pub fn ends(&self) {
        self.again.lock().unwrap().take();
    }

    /// The system has no room for more connections than there are.
    fn no_more(&self) {
        let open = self.open.load(Relaxed);
        if let Ok(mut pace) = self.pace.lock() {
            pace.0.at_most(open.saturating_sub(1));
            self.follow(&pace.0);
        }
    }
}

/// What the connections of a lane share. They take turns, so nothing is ever borrowed twice.
struct Lane<W: Work> {
    shared: Arc<Shared<W>>,
    number: usize,
    /// Requests that this lane has taken, and answers that it has yet to hand on.
    requests: RefCell<Requests<W::Job>>,
    /// There were no others the last time, so its connections need not ask again.
    dry: Cell<bool>,
    answers: RefCell<Answers<W::Job>>,
    told: Cell<bool>,
    hand_on: tokio::sync::Notify,
    buffer: RefCell<Vec<u8>>,
    waiting: Waiting,
    watched: RefCell<Vec<std::rc::Weak<Watch>>>,
    /// For whoever watches the copy, what they have on their way.
    waits_for: RefCell<Option<InFlight>>,
}

/// What others may see of a connection.
struct Watch {
    socket: RawFd,
    /// Since when something is on its way without a sign of the service. That are so many
    /// requests, and these bytes of them are still here.
    since: Cell<Option<Instant>>,
    sent: Cell<usize>,
    unsent: Cell<usize>,
    /// Others were on their way when the first of them was sent, and how often that was tried in vain.
    behind: Cell<bool>,
    tries: Cell<u32>,
    /// What the other end had confirmed when somebody looked last, and when that had changed.
    /// This is for the silence that began at the time before it.
    confirmed: Cell<Option<(Instant, u64, Instant)>>,
    /// That was for too long. If the service may take its time, whoever watches the copy knows.
    expired: Cell<bool>,
    unanswered: RefCell<Option<Unanswered>>,
    waker: RefCell<Option<Waker>>,
    /// Packets that were lost there, and all of them, when somebody looked last.
    losses: Cell<Option<(u32, u32)>>,
    /// The list of those that wait for requests in which it is, and whether it has ended.
    listed: Cell<Listed>,
    ended: Cell<bool>,
}

impl Watch {
    fn new(socket: RawFd) -> Self {
        Self {
            socket,
            since: Cell::new(None),
            sent: Cell::new(0),
            unsent: Cell::new(0),
            behind: Cell::new(false),
            tries: Cell::new(0),
            confirmed: Cell::new(None),
            expired: Cell::new(false),
            unanswered: RefCell::default(),
            waker: RefCell::new(None),
            losses: Cell::default(),
            listed: Cell::new(Listed::No),
            ended: Cell::new(false),
        }
    }
}

/// Where a connection waits for requests, if it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listed {
    No,
    Idle,
    Spare,
}

/// The connections of a lane that wait for requests.
#[derive(Default)]
struct Waiting {
    /// Those that could take requests when there were none, and those that may not carry any yet.
    /// The latter can have some that are in the other list by now.
    idle: RefCell<Vec<Rc<Watch>>>,
    spare: RefCell<Vec<Rc<Watch>>>,
}
impl Waiting {
    fn of(&self, list: Listed) -> std::cell::RefMut<'_, Vec<Rc<Watch>>> {
        match list {
            Listed::Spare => self.spare.borrow_mut(),
            _ => self.idle.borrow_mut(),
        }
    }

    /// This one waits from now on. Returns whether that is one more which may `carry` requests.
    ///
    /// It can have begun to do so since it was put among the spare ones. Those are only woken if more
    /// connections may carry some, and this is none that is more.
    fn add(&self, watch: &Rc<Watch>, carries: bool) -> bool {
        let list = match carries {
            true => Listed::Idle,
            false => Listed::Spare,
        };
        let new = watch.listed.replace(list) != list;
        if new {
            self.of(list).push(watch.clone());
        }
        new && carries
    }

    /// Take the last ones out of a `list`, `most` of them at most, and give them to `each`. Returns
    /// how many that were.
    fn take(&self, list: Listed, most: usize, each: impl Fn(&Watch)) -> usize {
        let mut waiting = self.of(list);
        let left = waiting.len().saturating_sub(most);
        let taken = waiting.len() - left;
        for watch in waiting.drain(left..) {
            if watch.listed.get() == list {
                watch.listed.set(Listed::No);
                each(&watch);
            }
        }
        taken
    }

    /// How many are in a `list`, and how many were until now that have ended.
    fn count(&self, list: Listed) -> (usize, usize) {
        let mut waiting = self.of(list);
        let before = waiting.len();
        waiting.retain(|watch| !watch.ended.get() && watch.listed.get() == list);
        (waiting.len(), before - waiting.len())
    }
}

struct Sent<J> {
    job: J,
    at: Instant,
    /// The round in which it was sent, for [`Shared::rounds`].
    round: usize,
    /// Others were on their way then. And none may follow before it has its answer.
    behind: bool,
    alone: bool,
    tries: u32,
    /// Where it ends in what the connection sends ([`Connection::has_left`]).
    place: u64,
    /// As in [`Shared::bytes`].
    bytes: usize,
}

/// A connection and what is on its way there.
struct Link<W: Work> {
    lane: Rc<Lane<W>>,
    connection: Connection,
    watch: Rc<Watch>,
    sent: VecDeque<Sent<W::Job>>,
    /// Requests that it got in all, and how many the service refused because there were too many.
    total: usize,
    refused: usize,
    /// It gets no more, and the service has said that it takes none.
    closing: bool,
    refuses: bool,
    /// An answer was no success. Then that can be why it ends.
    denied: bool,
    /// [`Order::Doubtful`].
    doubtful: bool,
    /// Nothing more can be sent, for this reason.
    broken: Option<io::Error>,
    /// It no longer counts as open, so that another can take its place.
    retired: bool,
    counts_as_ready: bool,
    busy: bool,
    waits: bool,
    opened: Instant,
    received: u64,
    /// Nothing more goes out for it.
    cuts_off: bool,
    /// Since when it has carried requests, and whether that is long enough to be warm.
    began: Option<Instant>,
    warm: bool,
    /// The round trip, and how long the service works on a request here.
    round: Duration,
    serves: Option<f64>,
    last_answer: Instant,
}

impl<W: Work> Drop for Link<W> {
    fn drop(&mut self) {
        if self.cuts_off {
            self.connection.cut_off();
        }
        self.count_unsent(0);
        self.retire();
        if std::mem::take(&mut self.counts_as_ready) {
            self.lane.shared.ready.fetch_sub(1, Relaxed);
        }
        self.watch.ended.set(true);
    }
}

impl<W: Work> Link<W> {
    /// So many bytes of requests wait here by now.
    fn count_unsent(&mut self, now: usize) {
        let before = self.watch.unsent.replace(now);
        if now == before {
            return;
        }
        let all = &self.lane.shared.unsent;
        match now >= before {
            true => all.fetch_add(now - before, Relaxed),
            false => all.fetch_sub(before - now, Relaxed),
        };
    }

    /// Another one can take its place. It goes on with what it has, and maybe with more.
    fn retire(&mut self) {
        if !std::mem::replace(&mut self.retired, true) {
            self.lane.shared.open.fetch_sub(1, Relaxed);
        }
        if std::mem::take(&mut self.busy) {
            self.lane.shared.busy.fetch_sub(1, Relaxed);
        }
        if std::mem::take(&mut self.warm) {
            self.lane.shared.warm.fetch_sub(1, Relaxed);
        }
    }

    /// Go on until there is nothing to do but wait. Ready once the connection has ended.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let filled = {
                let mut buffer = self.lane.buffer.borrow_mut();
                self.connection.poll_fill(cx, &mut buffer)
            };
            if self.total == 0 {
                // These are handshakes.
                let received = self.connection.received();
                let new = received - std::mem::replace(&mut self.received, received);
                self.lane.shared.line.receives(new);
            }
            let filled = match filled {
                Poll::Ready(Ok(())) => true,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(self.broken.take().unwrap_or(error)));
                }
                Poll::Pending => false,
            };
            if filled {
                self.watch.since.set(None);
                self.watch.unanswered.take();
            }
            self.take_answers()?;
            if self.connection.has_ended() {
                let ended = || io::ErrorKind::UnexpectedEof.into();
                return Poll::Ready(match self.sent.is_empty() {
                    true => Ok(()),
                    false => Err(self.broken.take().unwrap_or_else(ended)),
                });
            }
            if self.watch.expired.get() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            self.become_ready();
            let has_more = self.watch.unsent.get() > 0 || self.send_more()?;
            let mut goes_on = false;
            if self.broken.is_none() && !self.connection.is_sent() {
                match self.connection.poll_flush(cx) {
                    Poll::Ready(Ok(())) => goes_on = has_more,
                    Poll::Ready(Err(error)) if self.sent.is_empty() => {
                        return Poll::Ready(Err(error));
                    }
                    Poll::Ready(Err(error)) => {
                        // What the service has said before that is worth hearing first. Then this
                        // ends for whoever reads, too.
                        self.broken.get_or_insert(error);
                        self.closing = true;
                        self.retire();
                    }
                    Poll::Pending => {}
                }
                self.count_unsent(self.connection.unsent());
            }
            if self.closing && self.sent.is_empty() {
                return Poll::Ready(Ok(()));
            }
            if !filled && !goes_on {
                break;
            }
        }
        self.watch.sent.set(self.sent.len());
        let first = self.sent.front();
        let behind = first.is_some_and(|sent| sent.behind);
        self.watch.behind.set(behind);
        self.watch.tries.set(first.map_or(0, |sent| sent.tries));
        if self.sent.is_empty() {
            self.watch.since.set(None);
        } else if self.watch.since.get().is_none() {
            self.watch.since.set(Some(Instant::now()));
        }
        let mut waker = self.watch.waker.borrow_mut();
        if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            *waker = Some(cx.waker().clone());
        }
        drop(waker);
        if std::mem::take(&mut self.waits) {
            let carries = self.busy || self.retired;
            if self.lane.waiting.add(&self.watch, carries) {
                self.lane.shared.idle.fetch_add(1, Relaxed);
            }
        }
        Poll::Pending
    }

    fn become_ready(&mut self) {
        if !self.counts_as_ready && !self.retired && self.connection.is_ready() {
            self.counts_as_ready = true;
            self.lane.shared.ready.fetch_add(1, Relaxed);
        }
    }

    /// Match what the service has sent to the requests it is for, in their order.
    fn take_answers(&mut self) -> io::Result<()> {
        let first = self.sent.front().map(|sent| sent.at);
        let (before, last, refused) = (self.sent.len(), self.last_answer, self.refused);
        let result = self.take_each();
        let answered = before - self.sent.len();
        // To refuse a request takes the service no time.
        let all_served = answered > 0 && self.refused == refused;
        if let (Some(first), true, Ok(())) = (first, all_served, &result) {
            self.measure(answered, first, last);
        }
        result
    }

    /// So many answers have come together, after others did at `last`. The `first` of their
    /// requests was sent then.
    fn measure(&mut self, answered: usize, first: Instant, last: Instant) {
        let took = worked(answered, self.last_answer, first, last, self.round);
        self.lane.shared.serving.add(took);
        self.lane.shared.took(took);
        let took = took.as_secs_f64();
        let serves = self.serves.map_or(took, |old| old * 0.8 + took * 0.2);
        self.serves = Some(serves);
    }

    fn take_each(&mut self) -> io::Result<()> {
        let malformed = |error| io::Error::new(io::ErrorKind::InvalidData, error);
        let shared = self.lane.shared.clone();
        loop {
            let input = self.connection.unused();
            if input.is_empty() {
                return Ok(());
            }
            let Some(sent) = self.sent.front() else {
                return Err(malformed(http1::Malformed("nobody has asked for it")));
            };
            let Some(head) = http1::head(input).map_err(malformed)? else {
                return Ok(());
            };
            if head.status < 200 {
                // The answer itself is still to come.
                let length = head.length;
                self.connection.uses(length);
                continue;
            }
            let good = head.status < 300;
            let has_left = self.connection.has_left(sent.place);
            if good && !has_left {
                // So this cannot be meant for all of the request, which may not get there.
                let value = |name: &[u8]| {
                    let mut headers = http1::headers(&input[..head.length]);
                    let found = headers.find(|header| header.0.eq_ignore_ascii_case(name));
                    found.map(|(_, value)| value)
                };
                let has_etag = value(b"etag").is_some();
                accepted_early(names_what_is_stored(has_etag, value(b"content-type")));
                let early = http1::Malformed("it came before all of the request had gone out");
                return Err(malformed(early));
            }
            let most = match head.status {
                200 => shared.bounds.largest.max(EXPLANATION),
                _ => EXPLANATION,
            };
            const TOO_LONG: http1::Malformed = http1::Malformed("its contents are too long");
            let mut answers = self.lane.answers.borrow_mut();
            let start = answers.bytes.len();
            let mut too_long = false;
            let used = match head.body {
                // Nobody wants so much. If something was to be read, the head tells all about it.
                Body::Length(length) if length > most as u64 => {
                    if !W::READS {
                        return Err(malformed(TOO_LONG));
                    }
                    answers.bytes.extend_from_slice(&input[..head.length]);
                    too_long = true;
                    head.length
                }
                Body::Length(length) => {
                    let end = head.length + length as usize;
                    let Some(answer) = input.get(..end) else {
                        return Ok(());
                    };
                    answers.bytes.extend_from_slice(answer);
                    end
                }
                Body::Chunked => {
                    answers.bytes.extend_from_slice(&input[..head.length]);
                    let rest = &input[head.length..];
                    match http1::chunks(rest, most, &mut answers.bytes).map_err(malformed)? {
                        Some(length) => head.length + length,
                        None => {
                            answers.bytes.truncate(start);
                            return Ok(());
                        }
                    }
                }
            };
            shared.goes_well();
            let now = Instant::now();
            shared.answering.add(now - sent.at);
            self.last_answer = now;
            let end = answers.bytes.len();
            let mut sent = self.sent.pop_front().expect("it is there");
            let work = &shared.exchange.work;
            let order = work.look_at(&mut sent.job, head.status, &input[..head.length]);
            if sent.behind && !shared.goes_on.load(Relaxed) {
                shared.goes_on.store(true, Relaxed);
            }
            shared.sent.fetch_sub(1, Relaxed);
            shared.bytes.fetch_sub(sent.bytes, Relaxed);
            shared.on_line.fetch_sub(on_line(sent.bytes), Relaxed);
            shared
                .bytes_done
                .fetch_add(on_line(sent.bytes) as u64, Relaxed);
            let took = (now - sent.at).as_micros() as u64;
            if took < shared.quickest.load(Relaxed) {
                shared.quickest.fetch_min(took, Relaxed);
            }
            let reply = Reply {
                status: head.status,
                head: start..start + head.length,
                body: start + head.length..end,
                in_doubt: self.doubtful && !good,
            };
            answers.each.push(Answer {
                job: sent.job,
                result: Ok(reply),
            });
            let (many, bytes) = (answers.each.len(), answers.bytes.len());
            drop(answers);
            self.lane.answered(many, bytes);
            self.connection.uses(used);
            self.denied |= !good;
            let came = shared.of_round(sent.round);
            if matches!(head.status, 429 | 503) {
                came.refused.fetch_add(1, Relaxed);
                self.refused += 1;
            } else {
                came.answered.fetch_add(1, Relaxed);
            }
            if self.warm {
                shared.warm_answered.fetch_add(1, Relaxed);
            } else if !self.retired {
                // Its first packets are on their way one round trip after the other, more each
                // time.
                let warms =
                    (self.round + Duration::from_secs_f64(self.serves.unwrap_or(0.0))).mul_f64(1.5);
                if self.began.is_some_and(|began| now - began >= warms) {
                    self.warm = true;
                    shared.warm.fetch_add(1, Relaxed);
                }
            }
            if too_long {
                // The rest would come before the next answer.
                return Err(malformed(TOO_LONG));
            }
            match order {
                Order::Kept => {}
                Order::Doubtful => {
                    (self.doubtful, self.closing) = (true, true);
                    self.retire();
                }
                Order::Broken => {
                    let other = http1::Malformed("the one before it was about something else");
                    return Err(malformed(other));
                }
            }
            if head.closes {
                // It takes this many on a connection, or has had enough for another reason.
                if !self.denied {
                    shared.closes_after(self.total - self.sent.len(), self.opened);
                }
                self.closing = true;
                self.refuses = true;
                self.retire();
                if !self.sent.is_empty() {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                return Ok(());
            }
            if !good && !has_left {
                // It did not want the rest of this request, but that is on its way.
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
        }
    }

    /// Send as many requests as the connection is worth, if there are any. Returns whether there
    /// may be others for it once these have left.
    fn send_more(&mut self) -> io::Result<bool> {
        let shared = self.lane.shared.clone();
        let alone = self.sent.back().is_some_and(|sent| sent.alone);
        if self.closing || alone || !self.connection.is_ready() || !self.connection.is_sent() {
            return Ok(false);
        }
        let most = shared.most_requests.load(Relaxed);
        let over = match self.busy {
            true => shared.busy.load(Relaxed) > shared.allowed.load(Relaxed),
            // Others that are still being opened can go instead.
            false => shared.ready.load(Relaxed) > shared.to_open.load(Relaxed),
        };
        if self.total >= most || shared.exchange.is_over() || over && !self.retired {
            self.closing = true;
            self.retire();
            return Ok(false);
        }
        // Another connection takes this long to get ready. Meanwhile, this one can carry so many.
        let opening = shared.opening.get().unwrap_or_default().as_secs_f64();
        let meanwhile = self.serves.map_or(0.0, |serves| {
            let at_once = depth(self.round, serves).min(shared.deepest.load(Relaxed)) as f64;
            let each = serves.max((self.round.as_secs_f64() + serves) / at_once);
            opening / each.max(1e-4)
        });
        if !self.retired && most - self.total <= (meanwhile as usize).min(most / 2) {
            self.retire();
        }
        if shared.exchange.is_full() {
            self.waits = true;
            return Ok(false);
        }
        if !self.busy && !self.retired {
            self.busy = shared.exchange.left() > 0 && shared.let_work();
            if !self.busy {
                self.waits = true;
                return Ok(false);
            }
        }
        // Few are shared fairly, as all of them take their time on a connection. That goes for
        // those that are on their way, too, and for connections that are about to be there.
        // Nor should a few connections have all of those that the service allows.
        let unanswered = shared.exchange.left() + shared.sent.load(Relaxed);
        let unanswered = unanswered
            .min(shared.most_sent.load(Relaxed))
            .min(shared.at_once.load(Relaxed));
        let open = shared.open.load(Relaxed).max(shared.wanted());
        let carry = open.min(shared.allowed.load(Relaxed));
        let fair = unanswered.div_ceil(carry.max(1)).max(1);
        // Others may have found out how long the service takes.
        let depth = match self
            .serves
            .or(shared.serving.get().map(|time| time.as_secs_f64()))
        {
            Some(serves) => depth(self.round, serves).max(shared.bounds.together),
            None if shared.bounds.together > 1 => FIRST_DEPTH,
            None => depth(self.round, FIRST_SERVES).min(FIRST_DEPTH),
        };
        let room = depth
            .min(fair)
            .min(shared.deepest.load(Relaxed))
            .saturating_sub(self.sent.len())
            .min(most - self.total);
        let mut wanted = room.min(shared.room());
        let bounds = &shared.bounds;
        let bytes = shared.bytes.load(Relaxed);
        if wanted < room && wanted == 0
            || shared.unsent.load(Relaxed) > bounds.unsent
            || !self.sent.is_empty() && bytes > bounds.on_the_way
            || !shared.line.lets_go(shared.on_line.load(Relaxed))
        {
            // All of that can be in the memory of this machine, if the line is slow. And what such a
            // line cannot carry soon gets lost.
            self.waits = true;
            return Ok(false);
        }
        while wanted > 0 && self.connection.unsent() < SOME {
            let mut requests = self.lane.requests.borrow_mut();
            if requests.each.is_empty() && !self.lane.takes_more(&mut requests) {
                self.waits = true;
                break;
            }
            let Requests { bytes, each } = &mut *requests;
            let alone = each.front().is_some_and(|request| request.alone);
            if alone && !self.sent.is_empty() {
                // One that has nothing on its way takes it. This one looks again with each answer.
                return Ok(false);
            }
            let next = if alone { 1 } else { wanted };
            let length = |request: &Request<_>| request.head.len() + request.body.len();
            let mut all = 0;
            let fit = each.iter().take(next).take_while(|request| {
                let fits = all < SOME && request.alone == alone;
                all += if fits { length(request) } else { 0 };
                fits
            });
            let count = fit.count();
            self.connection.expect(all);
            let (at, round) = (Instant::now(), shared.this_round.load(Relaxed));
            let (mut result, mut total, mut line) = (Ok(0), 0, 0);
            for request in each.drain(..count) {
                let work = &shared.exchange.work;
                let on_its_way = length(&request) + work.expects(&request.job);
                total += on_its_way;
                line += on_line(on_its_way);
                let parts = [request.head, request.body];
                let parts = parts.map(|range| IoSlice::new(&bytes[range]));
                if result.is_ok() {
                    result = self.connection.send(&parts);
                }
                // Even if that has failed, it counts as sent, and then as lost.
                self.sent.push_back(Sent {
                    job: request.job,
                    at,
                    round,
                    behind: !self.sent.is_empty(),
                    alone,
                    tries: request.tries,
                    place: *result.as_ref().unwrap_or(&u64::MAX),
                    bytes: on_its_way,
                });
            }
            shared.bytes.fetch_add(total, Relaxed);
            shared.on_line.fetch_add(line, Relaxed);
            shared.line.leaves(line);
            self.began.get_or_insert(at);
            self.total += count;
            shared.sent.fetch_add(count, Relaxed);
            shared.rounds[round % ROUNDS]
                .sent
                .fetch_add(count as u64, Relaxed);
            shared.exchange.sent(count);
            self.lane.waits_for_answers();
            result?;
            if alone {
                return Ok(false);
            }
            wanted -= count;
        }
        Ok(wanted > 0 && !self.waits)
    }

    /// Hand back what nobody has answered.
    fn end(&mut self, error: Option<io::Error>) {
        if self.sent.is_empty() {
            return;
        }
        let error = Arc::new(error.unwrap_or_else(|| io::ErrorKind::ConnectionAborted.into()));
        let shared = self.lane.shared.clone();
        let served = self.total - self.sent.len();
        let silent = !self.refuses && self.connection.has_ended();
        let orderly = silent && error.kind() != io::ErrorKind::InvalidData;
        if served > 0 && orderly && !self.denied {
            // It might have said so in the last answer.
            shared.closes_after(served, self.opened);
        }
        shared.sent.fetch_sub(self.sent.len(), Relaxed);
        let bytes = self.sent.iter().map(|sent| sent.bytes).sum();
        shared.bytes.fetch_sub(bytes, Relaxed);
        let line = self.sent.iter().map(|sent| on_line(sent.bytes)).sum();
        shared.on_line.fetch_sub(line, Relaxed);
        if !self.refuses {
            shared.lost.fetch_add(1, Relaxed);
        }
        let mut answers = self.lane.answers.borrow_mut();
        // The first one may have been about to succeed.
        let input = self.connection.unused();
        let head = http1::head(input).ok().flatten();
        let head = head.filter(|_| error.kind() != io::ErrorKind::InvalidData);
        let mut cut = head
            .filter(|head| W::READS && head.status == 200 && !self.refuses)
            .map(|head| {
                let start = answers.bytes.len();
                answers.bytes.extend_from_slice(input);
                Lost::Cut(Reply {
                    status: head.status,
                    head: start..start + head.length,
                    body: start + head.length..answers.bytes.len(),
                    in_doubt: false,
                })
            });
        for (place, sent) in self.sent.drain(..).enumerate() {
            let came = shared.of_round(sent.round);
            if !std::ptr::eq(came, &shared.rounds[OLD_ROUNDS]) {
                // Those of old rounds were never counted there.
                came.sent.fetch_sub(1, Relaxed);
            }
            let unread = self.refuses || !self.connection.has_left(sent.place);
            let lost = cut.take().unwrap_or_else(|| match place {
                _ if unread => Lost::Unread,
                0 => Lost::Unknown(error.clone()),
                _ => Lost::Behind(error.clone()),
            });
            answers.each.push(Answer {
                job: sent.job,
                result: Err(lost),
            });
        }
        let (many, bytes) = (answers.each.len(), answers.bytes.len());
        drop(answers);
        self.lane.answered(many, bytes);
    }
}

impl<W: Work> Lane<W> {
    /// There are so many answers to hand on now, and this many bytes of them. What a batch takes
    /// besides its answers is the same for one as for many, so they wait for others, if only until
    /// the next tick. When there is nothing left to ask for, somebody waits for the last of them.
    fn answered(&self, many: usize, bytes: usize) {
        if many >= self.shared.exchange.enough() || bytes >= BATCH_BYTES {
            self.hand_on();
        } else if self.shared.exchange.left() == 0 && !self.told.replace(true) {
            // Once the other connections that have something now had their turn.
            self.hand_on.notify_one();
        }
    }

    fn hand_on(&self) {
        let mut answers = self.answers.borrow_mut();
        if !answers.each.is_empty() {
            let next = Answers {
                bytes: self.shared.exchange.buffer(),
                each: Vec::with_capacity(BATCH),
            };
            let answers = std::mem::replace(&mut *answers, next);
            self.shared.exchange.give(answers);
        }
    }

    /// Put other requests in the place of those that have all been sent. Returns whether there
    /// are any.
    fn takes_more(&self, requests: &mut Requests<W::Job>) -> bool {
        if self.dry.get() {
            return false;
        }
        match self.shared.exchange.take(self.number) {
            Some(more) => {
                let empty = std::mem::replace(requests, more);
                self.shared.exchange.reuse(empty.bytes);
                true
            }
            None => {
                self.dry.set(true);
                false
            }
        }
    }

    /// Have connections send what there is for them by now.
    fn serve_idle(&self) {
        self.dry.set(false);
        let room = self.shared.room();
        if self.shared.exchange.is_full() || room == 0 {
            return;
        }
        let mut requests = self.requests.borrow_mut();
        if requests.each.is_empty() && !self.takes_more(&mut requests) {
            return;
        }
        // Each finds at least one. If there are more batches, the next to find none takes one.
        let more = match self.shared.exchange.has_batches() {
            true => 4 * BATCH,
            false => 0,
        };
        let alone = requests.each.front().is_some_and(|request| request.alone);
        let most = match alone {
            // Not every one of them can take it.
            true => usize::MAX,
            false => (requests.each.len() + more).min(room),
        };
        drop(requests);
        self.wake_idle(most);
    }

    /// Have up to `most` connections look again that could take requests, and as many of the
    /// spare ones as may carry some now.
    fn wake_idle(&self, most: usize) {
        let shared = &self.shared;
        let more = shared
            .allowed
            .load(Relaxed)
            .saturating_sub(shared.busy.load(Relaxed));
        let wake = |watch: &Watch| {
            if let Some(waker) = watch.waker.borrow_mut().take() {
                waker.wake();
            }
        };
        let taken = self.waiting.take(Listed::Idle, most, wake);
        shared.idle.fetch_sub(taken, Relaxed);
        self.waiting.take(Listed::Spare, more.min(most), wake);
    }

    /// Whether any connection waits for requests that it may send.
    fn has_idle(&self) -> bool {
        let shared = &self.shared;
        let (idle, ended) = self.waiting.count(Listed::Idle);
        shared.idle.fetch_sub(ended, Relaxed);
        let (spare, _) = self.waiting.count(Listed::Spare);
        let more_may = || shared.busy.load(Relaxed) < shared.allowed.load(Relaxed);
        idle > 0 || spare > 0 && more_may()
    }

    /// Open a connection and use it until it ends.
    async fn connect(self: Rc<Self>) {
        let shared = self.shared.clone();
        let waits = waits_on_purpose();
        let started = Instant::now();
        let service = &shared.service;
        let place = shared.tls.as_ref().and_then(|_| shared.line.starts());
        let connecting = connect_directly(&shared.names, &service.host, service.port);
        let connected = tokio::time::timeout(CONNECT_TIMEOUT, connecting).await;
        let tcp = match connected.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
            Ok(tcp) => tcp,
            Err(error) => {
                return self.failed(error, started);
            }
        };
        // Without TLS, requests go out a round trip after this began, and otherwise two or three.
        let round = started.elapsed();
        shared.reached(round);
        use std::os::fd::AsRawFd as _;
        let socket = tcp.as_raw_fd();
        let answer = crate::conn::best_round_trip(&socket).unwrap_or(round);
        // If it had to ask twice, the system takes the time since the first for that of a round trip. Then it
        // needs seconds to notice what else gets lost. A slow line loses more than others, and has few
        // connections, which all carry something until the end. So another one is better.
        let asked_twice = crate::conn::losses(&socket, false).is_some_and(|(lost, _)| lost > 0);
        let has_others = 2 * shared.ready.load(Relaxed) >= shared.to_open.load(Relaxed);
        if asked_twice && has_others && shared.line.is_slow() {
            shared.has_opened(None);
            shared.open.fetch_sub(1, Relaxed);
            return;
        }
        if shared.tls.is_some() {
            let Some(together) = self.goes_on(round).await else {
                shared.has_opened(None);
                return;
            };
            if let Some(place) = place {
                shared.line.begins(place, socket, answer, together);
            }
        }
        let connection = match Connection::new(tcp, shared.tls.clone()) {
            Ok(connection) => connection,
            Err(error) => return self.failed(error, started),
        };
        let watch = Rc::new(Watch::new(socket));
        self.watched.borrow_mut().push(Rc::downgrade(&watch));
        let mut link = Link {
            lane: self.clone(),
            connection,
            watch,
            sent: VecDeque::new(),
            total: 0,
            refused: 0,
            closing: false,
            refuses: false,
            denied: false,
            doubtful: false,
            broken: None,
            retired: false,
            counts_as_ready: false,
            busy: false,
            waits: false,
            opened: started,
            received: 0,
            cuts_off: false,
            began: None,
            warm: false,
            round,
            serves: None,
            last_answer: started,
        };
        let handshake = std::future::poll_fn(|cx| match link.poll(cx) {
            Poll::Pending if link.connection.is_ready() => Poll::Ready(Ok(())),
            result => result,
        });
        let handshake = tokio::time::timeout(CONNECT_TIMEOUT, handshake);
        let handshake = tokio::select! {
            biased;
            handshake = handshake => handshake,
            () = self.is_too_many() => {
                // It has given up its place already.
                link.retired = true;
                link.cuts_off = true;
                if let Some(place) = place {
                    shared.line.leaves_out(place);
                }
                shared.has_opened(None);
                return;
            }
        };
        drop(waits);
        let opened = match handshake {
            Ok(Ok(())) if link.connection.is_ready() && !link.connection.has_ended() => Ok(()),
            Ok(Ok(())) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        };
        let is_open = opened.is_ok().then(Instant::now);
        shared.has_opened(is_open.map(|at| at - started));
        if let Some(place) = place.filter(|_| opened.is_ok()) {
            if shared.line.is_ready(place) {
                shared.begin_with(0);
            }
        }
        if let Some(place) = place {
            shared.line.leaves_out(place);
        }
        let ended = match opened {
            Ok(()) => {
                if let Some(round) = crate::conn::best_round_trip(&socket) {
                    link.round = link.round.min(round);
                }
                shared.round.add(link.round);
                shared.opening.add(started.elapsed());
                shared.opened.fetch_add(1, Relaxed);
                let open = shared.open.load(Relaxed);
                shared.most_open.fetch_max(open, Relaxed);
                std::future::poll_fn(|cx| link.poll(cx)).await
            }
            failed => failed,
        };
        // A load balancer can take connections although nothing is behind it. But one that had nothing
        // to do for a while was closed for that.
        let (used, answered) = (link.total > 0, link.total > link.sent.len());
        let was_no_use = is_open.is_none() || used && !answered;
        let was_short = is_open.is_some_and(|at: Instant| at.elapsed() < SHORT);
        if !used && was_short && !link.closing {
            shared.unused.add(started);
        }
        let ended = ended.err();
        let why = ended
            .as_ref()
            .map_or(io::ErrorKind::UnexpectedEof, io::Error::kind);
        let why = match ended.as_ref().and_then(io::Error::raw_os_error) {
            Some(code) => io::Error::from_raw_os_error(code),
            None => why.into(),
        };
        link.end(ended);
        drop(link);
        if shared.tls.is_some() {
            shared.line.ends();
        }
        if was_no_use {
            self.was_no_use(why, started);
        }
    }

    /// Wait until a connection may go on to TLS, which costs much more than what it took so far.
    /// Returns whether others do at the same time. Or nothing if it is not worth it, and it has given up
    /// its place.
    async fn goes_on(&self, round: Duration) -> Option<bool> {
        let (shared, since) = (&self.shared, Instant::now());
        loop {
            let most = shared.to_open.load(Relaxed);
            let fewer = |open: usize| (open > most).then(|| open - 1);
            let is_slow = shared.line.is_slow();
            if is_slow && shared.open.fetch_update(Relaxed, Relaxed, fewer).is_ok() {
                return None;
            }
            match shared.line.goes_on(most, since.elapsed(), round) {
                GoesOn::Yes { together } => return Some(together),
                GoesOn::Later(after) => tokio::time::sleep(after.min(TICK)).await,
                GoesOn::No => {
                    shared.open.fetch_sub(1, Relaxed);
                    return None;
                }
            }
        }
    }

    /// Wait until a connection that is being opened turns out to be one too many for a slow line, and
    /// give up its place. Those that have not gone on to TLS do that without being asked.
    async fn is_too_many(&self) {
        let shared = &self.shared;
        loop {
            tokio::time::sleep(TICK).await;
            if shared.line.gives_up(shared.to_open.load(Relaxed)) {
                shared.open.fetch_sub(1, Relaxed);
                return;
            }
        }
    }

    /// There is no connection.
    fn failed(&self, error: io::Error, started: Instant) {
        self.shared.has_opened(None);
        self.shared.open.fetch_sub(1, Relaxed);
        self.was_no_use(error, started);
    }

    /// One that was `started` then and no longer counts could not be opened, or ended before its first
    /// answer.
    fn was_no_use(&self, error: io::Error, started: Instant) {
        let shared = &self.shared;
        let others = shared.open.load(Relaxed);
        if is_shortage(&error) || matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
        {
            shared.no_more();
            if others > 0 {
                // Those go on.
                return;
            }
        }
        stall::failed(stall::Failure::new(None, &error));
        let mut again = shared.again.lock().unwrap();
        again.get_or_insert_with(stall::again);
        let failed = shared.failed.add(started);
        // If nothing has ever gone this way, there is no reason to think that it will.
        let patience = match shared.answering.get() {
            Some(_) => shared.bounds.patience,
            None => shared.bounds.patience.min(UNKNOWN),
        };
        if failed > patience && shared.ready.load(Relaxed) == 0 {
            // Whatever has those jobs then says whether it goes on.
            *again = None;
            drop(again);
            shared.exchange.unreachable(error);
        }
    }

    /// Whoever watches the copy knows at once that something is on its way, and soon what it is
    /// ([`Self::look_after`]).
    fn waits_for_answers(&self) {
        self.waits_for
            .borrow_mut()
            .get_or_insert_with(|| on_a_lane(None));
    }

    /// See how many packets were lost lately.
    fn count_losses(&self) {
        /// Connections are much alike, so some of them are enough.
        const SOME: usize = 16;
        let mut seen = 0;
        for watch in self.watched.borrow().iter().rev() {
            let Some(watch) = watch.upgrade().filter(|watch| !watch.ended.get()) else {
                continue;
            };
            if watch.sent.get() == 0 {
                continue;
            }
            if let Some(now) = crate::conn::losses(&watch.socket, W::READS) {
                // What was lost before the first look may have been for the handshake.
                let before = watch.losses.replace(Some(now)).unwrap_or(now);
                let (lost, all) = (now.0.wrapping_sub(before.0), now.1.wrapping_sub(before.1));
                self.shared.packets_lost.fetch_add(lost.into(), Relaxed);
                self.shared.packets.fetch_add(all.into(), Relaxed);
            }
            seen += 1;
            if seen == SOME {
                break;
            }
        }
    }

    /// Look for connections on which the service has been silent for too long, and say what the
    /// copy waits for.
    fn look_after(&self) {
        let mut watched = self.watched.borrow_mut();
        // Whether something is not on its way there any more, or comes from there.
        let mut moves = false;
        // The uploads that have got there, and since when the last of them has been.
        let mut there: Option<(usize, Instant)> = None;
        watched.retain(|watch| {
            // The number of its socket can belong to another one once it has ended.
            let Some(watch) = watch.upgrade().filter(|watch| !watch.ended.get()) else {
                return false;
            };
            let Some(since) = watch.since.get() else {
                return true;
            };
            if since.elapsed() < LOOK {
                moves = true;
                return true;
            }
            // A slow path can take long for what is on its way. As long as that arrives, the
            // service has nothing to answer yet.
            let confirmed = crate::conn::confirmed(&watch.socket).unwrap_or(0);
            let last = match watch.confirmed.get() {
                Some((of, before, last)) if of == since => match confirmed == before {
                    true => last,
                    false => Instant::now(),
                },
                _ => since,
            };
            watch.confirmed.set(Some((since, confirmed, last)));
            if !W::READS && watch.unsent.get() == 0 && crate::conn::all_confirmed(&watch.socket) {
                let (count, latest) = there.unwrap_or((0, last));
                there = Some((count + watch.sent.get(), latest.max(last)));
            } else {
                moves = true;
            }
            let patience = match W::READS {
                true => {
                    let usual = self.shared.answering.get().unwrap_or_default();
                    patience(usual, watch.tries.get(), self.shared.bounds.patience)
                }
                false => HEADER_TIMEOUT,
            };
            if last.elapsed() >= patience {
                if !W::READS {
                    watch.unanswered.borrow_mut().get_or_insert_with(unanswered);
                    return true;
                }
                if watch.behind.get() && !self.shared.goes_on.load(Relaxed) {
                    self.shared.deepest.store(1, Relaxed);
                }
                watch.expired.set(true);
                if let Some(waker) = watch.waker.borrow_mut().take() {
                    waker.wake();
                }
            }
            true
        });
        // The new one counts before the old one ends, so there is always one of them.
        let now = (moves || there.is_some()).then(|| on_a_lane(there.filter(|_| !moves)));
        self.waits_for.replace(now);
    }
}

/// Run connections until everything is over, or `stop` says so.
pub(super) async fn run<W: Work>(shared: Arc<Shared<W>>, number: usize, stop: &AtomicBool) {
    let lane = Rc::new(Lane {
        shared: shared.clone(),
        number,
        requests: RefCell::default(),
        dry: Cell::new(false),
        answers: RefCell::default(),
        told: Cell::new(false),
        hand_on: tokio::sync::Notify::new(),
        buffer: RefCell::new(vec![0; BUFFER]),
        waiting: Waiting::default(),
        watched: RefCell::default(),
        waits_for: RefCell::default(),
    });
    let handing_on = lane.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn_local(async move {
        loop {
            handing_on.hand_on.notified().await;
            handing_on.told.set(false);
            handing_on.hand_on();
        }
    });
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut looked, mut counted) = (Instant::now(), Instant::now());
    let mut kept = 0;
    let exchange = &shared.exchange;
    exchange.is_hungry(number);
    while !exchange.is_over() && !stop.load(Relaxed) {
        lane.hand_on();
        shared.take_stock();
        if number == 0 {
            shared.add_file_threads();
        }
        let wanted = shared.wanted();
        let now = Instant::now();
        let mut lacks = wanted.saturating_sub(shared.open.load(Relaxed)).min(64);
        let in_vain = [&shared.failed, &shared.unused];
        if lacks > 0 && in_vain.iter().any(|it| it.is_there()) {
            lacks = in_vain.iter().all(|it| it.may_try()).into();
        }
        let mut may_open = shared.may_open(lacks);
        let another = |open: usize| (open < wanted).then_some(open + 1);
        while may_open > 0 {
            may_open -= 1;
            match shared.open.fetch_update(Relaxed, Relaxed, another) {
                Ok(_) => drop(tasks.spawn_local(lane.clone().connect())),
                Err(_) => shared.has_opened(None),
            }
        }
        // Requests that this lane has taken are for the next of its connections that has room.
        // If none has any for long, others can have them.
        let mine = lane.requests.borrow().each.len();
        let has_idle = lane.has_idle();
        if mine > 0 && mine == kept && !has_idle {
            exchange.put_back(lane.requests.take());
        }
        kept = mine;
        if has_idle && exchange.left() > 0 {
            lane.serve_idle();
        }
        if now.duration_since(counted) >= OFTEN {
            counted = now;
            lane.count_losses();
        }
        if now.duration_since(looked) >= LOOK {
            looked = now;
            lane.look_after();
        }
        while let Some(ended) = tasks.try_join_next() {
            if let Err(Ok(panic)) = ended.map_err(|error| error.try_into_panic()) {
                std::panic::resume_unwind(panic);
            }
        }
        tokio::select! {
            _ = ticks.tick() => {}
            () = exchange.told(number) => {}
        }
    }
    lane.hand_on();
}

#[cfg(test)]
mod tests;
