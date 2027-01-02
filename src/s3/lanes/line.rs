//! How many connections are worth opening over a line, and with a service.
//!
//! What a new connection costs is mostly the certificates that the service sends, which are as much
//! as a small file. On a slow line, hundreds of them take longer than the files. And a small service
//! computes for some milliseconds for each.
//!
//! So the first ones are opened together. The same line or machine holds them up, each a little longer
//! than the one before. That can show as soon as the service has accepted them, before any certificate
//! is on its way. Often it does not: the answers take few bytes, and a line that is held to a speed may
//! let some pass. But the first handshakes show it, soon after a round trip. Until then, others go on
//! as if the line was fast. If it is slow, those that are not done by then are given up: what has been
//! lost of them would be sent again otherwise.
//!
//! Connections should then be as many as keep the line busy, which depends on how long the service
//! works on each request.
use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        Mutex,
    },
    time::{Duration, Instant},
};

/// So many are opened together, and so many of them go on to TLS in any case. Fewer than some do not
/// tell much.
const TOGETHER: usize = 64;
const FEW: usize = 16;
const SOME: usize = 12;
/// About what the answer to an attempt to connect takes of a line, what a handshake does unless the
/// system tells, and what a small file does with its headers, in bytes.
const ANSWER: f64 = 74.0;
const HANDSHAKE: f64 = 5_000.0;
const FILE: f64 = 4_700.0;
/// Others wait until the first handshakes show how fast the line is, as they would take as much of a
/// slow one as many files do. But if a round trip takes longer than this, so many do not wait for that.
const SOON: Duration = Duration::from_millis(50);
const AHEAD: usize = 256;
/// How long a service works on a request until that is known.
const USUAL: f64 = 0.03;
/// So many times what it takes to keep the line busy are on their way, and no less than this. More
/// would have to wait in front of the line, which has room for some.
const HOLDS: f64 = 2.0;
const LITTLE: f64 = 65_536.0;
/// So many times as many connections as would just keep the line busy. Half or twice as many make
/// little difference. And there is no use in fewer than that.
const MORE: f64 = 1.5;
const LEAST: f64 = 16.0;
/// A line is fast enough for any number if an answer takes less of it than this, in seconds, or a
/// handshake less than that. Less than the latter can also be what this machine needs for each.
const FAST: f64 = 3e-6;
const CHEAP: f64 = 3e-4;
/// What is lost is not sent again before this time has passed, in seconds.
const LOST: f64 = 0.15;
/// With more connections than this, it is not worth to count.
const MANY: f64 = 2_000.0;

/// What one connection costs, as far as it is known.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cost {
    /// Nobody knows yet.
    Unknown,
    /// Their answers came too irregularly.
    Unclear,
    /// The line takes so many bytes a second, or the service takes as long as if it did.
    Speed(f64),
    /// It makes no difference.
    Little,
}

/// When a connection was started, how long it took the service to accept it, as the system measured
/// it, and how long that was ready after its first word for TLS.
#[derive(Clone, Copy, Default)]
struct Times {
    started: Option<Instant>,
    answer: Option<f64>,
    /// It did not have to wait for its turn until then.
    began: Option<Instant>,
    handshake: Option<f64>,
    /// When that was, and how many bytes all of them had received by then.
    ready: Option<(Instant, u64)>,
    failed: bool,
}

struct State {
    /// In the order in which they were started.
    first: Vec<Times>,
    cost: Cost,
    /// Whether the first few handshakes have been looked at, and whether the cost goes by them.
    has_looked: bool,
    is_sure: bool,
    /// On a slow line, when the next one may go on.
    next: Option<Instant>,
    /// What got through in the time before this one, in bytes a second.
    carried: f64,
}

pub(super) struct Line {
    state: Mutex<State>,
    /// How many have gone on to TLS, and how many bytes have come for that.
    on: AtomicUsize,
    received: AtomicU64,
}

/// How much longer each of these took than the one before, in seconds, and how far that may be off.
/// Those without a time take longer than all others.
///
/// Whatever holds them up delays the later half by more than the first. They take different times in
/// any case, but that does not depend on their order.
fn grows(times: &[Option<f64>]) -> Option<(f64, f64)> {
    let middle = |some: &[Option<f64>]| {
        let mut some: Vec<f64> = some.iter().map(|time| time.unwrap_or(f64::MAX)).collect();
        some.sort_unstable_by(f64::total_cmp);
        some.get(some.len() / 2)
            .copied()
            .filter(|time| *time < f64::MAX)
    };
    let (first, last) = times.split_at(times.len() / 2);
    let each = 2.0 * (middle(last)? - middle(first)?) / times.len() as f64;
    let steps = times
        .windows(2)
        .filter_map(|two| Some((two[1]? - two[0]?).abs()));
    let steps: Vec<_> = steps.map(Some).collect();
    // The deviation of one, as far as their steps show it, and what the two middles differ by then.
    let deviates = middle(&steps).unwrap_or(0.0) / (2f64.sqrt() * 0.6745);
    Some((each, 5.0 * deviates / (times.len() as f64).powf(1.5)))
}

impl Line {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                first: Vec::with_capacity(TOGETHER),
                cost: Cost::Unknown,
                has_looked: false,
                is_sure: false,
                next: None,
                carried: 0.0,
            }),
            on: AtomicUsize::new(0),
            received: AtomicU64::new(0),
        }
    }

    /// A connection is started. Returns its place if it is one of the first.
    pub fn starts(&self) -> Option<usize> {
        let mut state = self.state.lock().unwrap();
        if state.first.len() >= TOGETHER {
            return None;
        }
        state.first.push(Times::default());
        Some(state.first.len() - 1)
    }

    /// The service has accepted the one at `place`, which was `started` then and took a round trip of
    /// so long by what the system says. Returns whether that shows something new about the line.
    pub fn comes(&self, place: usize, started: Instant, round: Duration) -> bool {
        let mut state = self.state.lock().unwrap();
        let times = &mut state.first[place];
        (times.started, times.answer) = (Some(started), Some(round.as_secs_f64()));
        if state.cost != Cost::Unknown {
            return false;
        }
        state.cost = state.by_answers();
        state.cost != Cost::Unknown
    }

    /// The one at `place` could not be opened.
    pub fn fails(&self, place: usize) {
        self.state.lock().unwrap().first[place].failed = true;
    }

    /// The one at `place` goes on to TLS, one of those that do so `together`.
    pub fn begins(&self, place: usize, together: bool) {
        let began = together.then(Instant::now);
        self.state.lock().unwrap().first[place].began = began;
    }

    /// So many bytes have come for a handshake.
    pub fn receives(&self, bytes: u64) {
        self.received.fetch_add(bytes, Relaxed);
    }

    /// The one at `place` can take requests. Returns whether that shows something new.
    pub fn is_ready(&self, place: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        let times = &mut state.first[place];
        times.handshake = times.began.map(|began| began.elapsed().as_secs_f64());
        times.ready = Some((Instant::now(), self.received.load(Relaxed)));
        if state.is_sure {
            return false;
        }
        let before = state.cost;
        if !state.has_looked {
            if let Some(cost) = state.by_handshakes(FEW) {
                state.has_looked = true;
                if let Cost::Speed(_) = cost {
                    // Those after them can only confirm that, or come too late for it.
                    (state.cost, state.is_sure) = (cost, true);
                    return true;
                }
            }
        }
        if let Some(cost) = state.by_handshakes(TOGETHER) {
            (state.cost, state.is_sure) = (cost, true);
        }
        state.cost != before
    }

    /// Whether it costs a good part of what the line can do to open a connection.
    pub fn is_slow(&self) -> bool {
        matches!(
            self.state.lock().unwrap().cost,
            Cost::Speed(_) | Cost::Unclear
        )
    }

    /// So many bytes a second have got through for a while. Once in a while that is what had waited
    /// somewhere, so it takes as many twice in a row to be sure.
    pub fn carries(&self, speed: f64) {
        let mut state = self.state.lock().unwrap();
        let before = std::mem::replace(&mut state.carried, speed);
        if let Cost::Speed(known) = &mut state.cost {
            *known = known.max(speed.min(before));
        }
    }

    /// How many bytes should be on their way at a time, so that the line always has some to carry. An
    /// answer takes so long while nothing waits for anything else.
    pub fn holds(&self, answer: Duration) -> usize {
        match self.state.lock().unwrap().cost {
            Cost::Speed(speed) => (HOLDS * speed * answer.as_secs_f64()).max(LITTLE) as usize,
            _ => usize::MAX,
        }
    }

    /// How many connections are worth it if the service works for so long on each request, or for an
    /// unknown time.
    pub fn room(&self, serves: Option<Duration>) -> usize {
        match self.state.lock().unwrap().cost {
            Cost::Unknown | Cost::Unclear | Cost::Little => usize::MAX,
            Cost::Speed(speed) => {
                let serves = serves.map_or(USUAL, |time| time.as_secs_f64());
                let fill = (MORE * speed * serves / FILE).max(LEAST);
                if fill < MANY {
                    fill as usize
                } else {
                    usize::MAX
                }
            }
        }
    }

    /// Whether another connection may go on to TLS, where there should be up to `most`. It has
    /// `waited` for so long, and a round trip takes so long as well.
    pub fn goes_on(&self, most: usize, waited: Duration, round: Duration) -> GoesOn {
        let before = self.on.load(Relaxed);
        let mut state = self.state.lock().unwrap();
        let mut together = true;
        let is_open = !state.is_sure && state.first.len() >= TOGETHER;
        let at_first = if round < SOON { TOGETHER } else { AHEAD };
        if before >= at_first && is_open && waited < 2 * round + MOMENT * 10 {
            // The first handshakes are about to tell.
            return GoesOn::Later(MOMENT);
        }
        if let Cost::Speed(speed) = state.cost {
            if before >= most.max(FEW) {
                return GoesOn::No;
            }
            // Otherwise the line would have to keep all of them at once, and lose some.
            let (now, each) = (Instant::now(), Duration::from_secs_f64(HANDSHAKE / speed));
            let next = state.next.map_or(now, |next| next.max(now));
            if next > now + each {
                return GoesOn::Later(next - now - each);
            }
            (state.next, together) = (Some(next + each), false);
        }
        drop(state);
        self.on.fetch_add(1, Relaxed);
        GoesOn::Yes { together }
    }

    /// One that had gone on has ended, and another can take its place.
    pub fn ends(&self) {
        self.on.fetch_sub(1, Relaxed);
    }
}

impl State {
    /// Go by how long it took the service to accept them.
    fn by_answers(&self) -> Cost {
        let mut those: Vec<_> = self.first.iter().filter(|times| !times.failed).collect();
        // Those without a time, which are few, are in between.
        those.sort_by_key(|times| times.started);
        let Some((each, off)) = most_of(those.iter().map(|times| times.answer)) else {
            return Cost::Unknown;
        };
        let started: Vec<_> = those.iter().filter_map(|times| times.started).collect();
        let (Some(first), Some(last)) = (started.first(), started.last()) else {
            return Cost::Unknown;
        };
        let apart = (*last - *first).as_secs_f64() / started.len() as f64;
        log("answers", each, off, apart);
        if each > FAST && each > 3.0 * off {
            // The line was busy all the time, and each came after the one before it had begun to wait.
            Cost::Speed(ANSWER / (each + apart))
        } else if each + 2.0 * off > 3.0 * FAST {
            Cost::Unclear
        } else {
            Cost::Little
        }
    }

    /// Go by how long their handshakes took.
    ///
    /// The first `few` of them tell the most if the line is so slow that it loses some of the others.
    fn by_handshakes(&self, few: usize) -> Option<Cost> {
        let mut those: Vec<_> = self.first.iter().filter(|t| t.began.is_some()).collect();
        those.sort_by_key(|times| times.began);
        those.truncate(few);
        if those.len() < few {
            return None;
        }
        let (each, off) = most_of(those.iter().map(|times| times.handshake))?;
        log("handshakes", each, off, 0.0);
        let middle = |of: fn(&Times) -> Option<f64>| {
            let mut times: Vec<_> = those.iter().filter_map(|times| of(times)).collect();
            times.sort_unstable_by(f64::total_cmp);
            times.get(times.len() / 2).copied()
        };
        if each > CHEAP && each > 3.0 * off {
            // The bytes of all handshakes come in between.
            let ready = || those.iter().filter_map(|times| times.ready);
            let ((first, from), (last, to)) = (ready().min()?, ready().max()?);
            return Some(Cost::Speed(
                (to - from) as f64 / (last - first).as_secs_f64(),
            ));
        }
        // If the line had lost some of them, they would have come long after that.
        let (answer, handshake) = (middle(|t| t.answer)?, middle(|t| t.handshake)?);
        match handshake < 2.0 * answer + LOST {
            true => Some(Cost::Little),
            // Then the answers are all there is to go by.
            false if self.cost == Cost::Little => Some(Cost::Unclear),
            false => Some(self.cost),
        }
    }
}

/// What [`grows`] says of these `times`, once most of them are known.
fn most_of(times: impl Iterator<Item = Option<f64>>) -> Option<(f64, f64)> {
    let times: Vec<_> = times.collect();
    let known = times.iter().filter(|time| time.is_some()).count();
    if times.len() < SOME || known * 8 < times.len() * 7 {
        return None;
    }
    grows(&times)
}

fn log(by: &str, each: f64, off: f64, apart: f64) {
    crate::s3::diagnostics::record(serde_json::json!({
        "phase": "line", "by": by, "each_us": each * 1e6, "off_us": off * 1e6,
        "apart_us": apart * 1e6,
    }));
}

/// What [`Line::goes_on`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GoesOn {
    Yes {
        /// The line has to carry it at the same time as others.
        together: bool,
    },
    /// Ask again after that time.
    Later(Duration),
    /// It is not worth it.
    No,
}

const MOMENT: Duration = Duration::from_millis(1);

#[cfg(test)]
mod tests;
