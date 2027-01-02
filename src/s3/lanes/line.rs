//! How fast a line is, and how many connections are worth opening over it.
//!
//! A new connection takes about as much of a line as a small file: for the first word of TLS, which has a
//! large key by now, and for the certificates that the service sends. On a slow line, hundreds of them
//! take longer than the files.
//!
//! So the first ones are opened together. If the line is slow, they hold each other up. That can show as
//! soon as the service has accepted them. Often it does not: this takes few bytes, and a line that is held
//! to a speed may let some pass. But it shows a round trip later, by how long it takes until the other end
//! confirms the first word for TLS. Until then, others go on as if the line was fast. If it is slow, those
//! that are not done by then are given up: what has been lost of them would be sent again otherwise.
//!
//! How long the handshakes themselves take says little about the line. Services also do them one after
//! another, or hold some back.
//!
//! Connections should then be as many as keep the line busy, which depends on how long the service
//! works on each request.
use super::flow::{Flow, Seen};
use std::{
    os::fd::RawFd,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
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
const HANDSHAKE: f64 = 5_600.0;
const FILE: f64 = 4_700.0;
/// Others wait until the first handshakes show how fast the line is, as they would take as much of a
/// slow one as many files do. But if a round trip takes longer than this, so many do not wait for that.
const SOON: Duration = Duration::from_millis(50);
const AHEAD: usize = 256;
/// How long a service works on a request until that is known.
const USUAL: f64 = 0.03;
/// So many times what it takes to keep the line busy are on their way at first ([`Flow`]), by what the
/// handshakes say. Most of their bytes come from the service, so the way there may be slower by more.
const HOLDS: f64 = 1.25;
const HOLDS_THERE: f64 = 0.7;
/// A line is slow if first words for TLS usually wait for longer than this, in seconds, and for so many
/// times as long as round trips differ anyway.
const WAITS: f64 = 0.0015;
const VARIES: f64 = 3.0;
/// But with so many bytes a second, it makes no difference. By what the handshakes say of the way there,
/// it takes more.
const ENOUGH: f64 = 2e7;
const ENOUGH_THERE: f64 = 6e7;
/// No line that anybody copies over is slower.
const SLOWEST: f64 = 1e5;
/// If so many of this many packets were lost, a line is not fast, whatever it seemed to be.
const TOO_MANY: f64 = 0.1;
const PACKETS: u64 = 300;
/// So many times as many connections as would just keep the line busy. Half or twice as many make
/// little difference. And there is no use in fewer than that.
const MORE: f64 = 1.5;
const LEAST: f64 = 16.0;
/// A line is fast enough for any number if an answer takes less of it than this, in seconds.
const FAST: f64 = 3e-6;
/// With more connections than this, it is not worth to count.
const MANY: f64 = 2_000.0;

/// How fast the line is, as far as it is known.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cost {
    /// Nobody knows yet.
    Unknown,
    /// It takes so many bytes a second.
    Speed(f64),
    /// It makes no difference.
    Little,
}

/// When a connection was started, and how long it took the service to accept it, as the system measured
/// it.
#[derive(Clone, Copy, Default)]
struct Times {
    started: Option<Instant>,
    answer: Option<f64>,
    /// When it went on to TLS, if it did not have to wait for its turn, and by which socket.
    began: Option<Instant>,
    socket: Option<RawFd>,
    /// How much longer than that answer its first word took to be confirmed, if the system tells. Without
    /// an end if something had to be sent again.
    waited: Option<f64>,
    is_ready: bool,
    failed: bool,
}
impl Times {
    /// See whether its first word has been confirmed.
    fn looks(&mut self) {
        if let (None, Some(socket), Some(answer)) = (self.waited, self.socket, self.answer) {
            self.waited = crate::conn::waited(&socket, answer, self.is_ready);
        }
    }
}

struct State {
    /// In the order in which they were started.
    first: Vec<Times>,
    cost: Cost,
    /// Whether first words for TLS have told anything by now, and whether all of the first ones have.
    /// When somebody looked last.
    has_told: bool,
    is_sure: bool,
    looked: Option<Instant>,
    /// When the first bytes of handshakes came, and how many those are by now.
    came: Option<(Instant, u64)>,
    /// When the first handshake was done, and how many are. And the seconds from one to the next.
    done: Option<(Instant, usize)>,
    each: Option<f64>,
    /// On a slow line, when the next one may go on.
    next: Option<Instant>,
    /// What may be on its way, if the line cannot take everything at once. When somebody asked last, and
    /// how many seconds an answer takes.
    flow: Option<Flow>,
    asked: Instant,
    answer: f64,
    /// Packets since the last look, if there is no such limit: how many were lost, and all of them.
    packets: (u64, u64),
}

pub(super) struct Line {
    /// Whether files go to the service.
    uploads: bool,
    state: Mutex<State>,
    /// Whether there is a [`Flow`].
    limits: AtomicBool,
    /// How many have gone on to TLS.
    on: AtomicUsize,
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
    pub fn new(uploads: bool) -> Self {
        Self {
            uploads,
            limits: AtomicBool::new(false),
            state: Mutex::new(State {
                first: Vec::with_capacity(TOGETHER),
                cost: Cost::Unknown,
                has_told: false,
                is_sure: false,
                looked: None,
                came: None,
                done: None,
                each: None,
                next: None,
                flow: None,
                asked: Instant::now(),
                answer: 0.1,
                packets: (0, 0),
            }),
            on: AtomicUsize::new(0),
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
        if state.cost != Cost::Unknown || state.has_told {
            return false;
        }
        let Some(speed) = state.by_answers() else {
            return false;
        };
        self.tells(&mut state, Cost::Speed(speed), "answers");
        true
    }

    fn tells(&self, state: &mut State, cost: Cost, by: &str) {
        if cost != state.cost {
            crate::s3::diagnostics::record(serde_json::json!({
                "phase": "line", "by": by, "tells": format!("{cost:?}"),
            }));
        }
        state.cost = cost;
        let is_slow = matches!(cost, Cost::Speed(_));
        self.limits.store(is_slow || state.flow.is_some(), Relaxed);
    }

    /// The one at `place` could not be opened.
    pub fn fails(&self, place: usize) {
        self.state.lock().unwrap().first[place].failed = true;
    }

    /// The one at `place` goes on to TLS by this socket, one of those that do so `together`.
    pub fn begins(&self, place: usize, socket: RawFd, together: bool) {
        let times = &mut self.state.lock().unwrap().first[place];
        (times.began, times.socket) = (together.then(Instant::now), Some(socket));
    }

    /// The socket of the one at `place` is about to be closed.
    pub fn leaves_out(&self, place: usize) {
        self.state.lock().unwrap().first[place].socket = None;
    }

    /// So many bytes have come for a handshake.
    pub fn receives(&self, bytes: u64) {
        let mut state = self.state.lock().unwrap();
        if bytes > 0 && !state.is_sure {
            state.came.get_or_insert_with(|| (Instant::now(), 0)).1 += bytes;
        }
    }

    /// The one at `place` can take requests. Returns whether that shows something new.
    pub fn is_ready(&self, place: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        let (first, done) = state.done.get_or_insert_with(|| (Instant::now(), 0));
        *done += 1;
        let tells = *done == FEW;
        if tells {
            state.each = Some(first.elapsed().as_secs_f64() / (FEW - 1) as f64);
        }
        if state.is_sure {
            return tells;
        }
        let before = state.cost;
        state.first[place].is_ready = true;
        state.first[place].looks();
        let all = self.by_hellos(&state, TOGETHER);
        state.is_sure = all.is_some();
        if let Some(cost) = all.or_else(|| self.by_hellos(&state, FEW)) {
            state.has_told = true;
            self.tells(&mut state, cost, "hellos");
        }
        tells || state.cost != before
    }

    /// How many seconds there were between two of the first handshakes, once that is known.
    pub fn handshakes(&self) -> Option<f64> {
        self.state.lock().unwrap().each
    }

    /// Go by the first `few` that went on to TLS, once the system knows of most of them.
    fn by_hellos(&self, state: &State, few: usize) -> Option<Cost> {
        let mut those: Vec<_> = state.first.iter().filter(|t| t.began.is_some()).collect();
        those.sort_by_key(|times| times.began);
        those.truncate(few);
        // If it does not tell, they are ready at some time.
        let known = |times: &&&Times| times.waited.is_some() || times.is_ready;
        let known = those.iter().filter(known).count();
        (those.len() == few && known * 8 >= few * 7).then(|| self.judge(state, &those))
    }

    /// Go by how long these had to wait.
    fn judge(&self, state: &State, those: &[&Times]) -> Cost {
        let waited = middle(those.iter().filter_map(|times| times.waited));
        // Round trips differ by this much in any case.
        let answers = || state.first.iter().filter_map(|times| times.answer);
        let shortest = answers().fold(f64::INFINITY, f64::min);
        let varies = middle(answers()).map_or(0.0, |usual| usual - shortest);
        // That is how fast the handshakes came so far.
        let speed = state.came.map_or(0.0, |(first, bytes)| {
            bytes as f64 / first.elapsed().max(MOMENT).as_secs_f64()
        });
        let enough = if self.uploads { ENOUGH_THERE } else { ENOUGH };
        let is_slow = match waited {
            // Most of them were lost.
            Some(f64::INFINITY) => true,
            Some(waited) => waited > WAITS + VARIES * varies && speed < enough,
            // The system does not tell. A service that takes long for each looks like a slow line then.
            None => speed < enough,
        };
        match is_slow {
            true => Cost::Speed(speed.max(SLOWEST)),
            false => Cost::Little,
        }
    }

    /// Whether it costs a good part of what the line can do to open a connection.
    pub fn is_slow(&self) -> bool {
        matches!(self.state.lock().unwrap().cost, Cost::Speed(_))
    }

    /// Take note of what was `seen` since the last turn, which was `took` ago.
    pub fn turn(&self, took: Duration, seen: Seen) {
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        state.answer = seen.answer.as_secs_f64();
        if let Some(flow) = &mut state.flow {
            return flow.turn(took, seen);
        }
        let (lost, packets) = &mut state.packets;
        (*lost, *packets) = (*lost + seen.lost, *packets + seen.packets);
        if *packets >= PACKETS {
            if *lost as f64 > TOO_MANY * *packets as f64 {
                state.flow = Some(Flow::new(seen.on_the_way / 2.0));
                self.limits.store(true, Relaxed);
            }
            state.packets = (0, 0);
        }
    }

    /// Whether another request may leave while so many bytes are on their way.
    pub fn lets_go(&self, on_the_way: usize) -> bool {
        if !self.limits.load(Relaxed) {
            return true;
        }
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let asked = std::mem::replace(&mut state.asked, Instant::now());
        let flow = match (&mut state.flow, state.cost) {
            (Some(flow), _) => flow,
            (none, Cost::Speed(speed)) => {
                let holds = if self.uploads { HOLDS_THERE } else { HOLDS };
                none.insert(Flow::new(holds * speed * state.answer))
            }
            _ => return true,
        };
        flow.lets_go(state.asked - asked) && on_the_way < flow.most()
    }

    /// So many bytes leave.
    pub fn leaves(&self, bytes: usize) {
        if self.limits.load(Relaxed) {
            if let Some(flow) = &mut self.state.lock().unwrap().flow {
                flow.leaves(bytes as f64);
            }
        }
    }

    /// For the log.
    pub fn flow(&self) -> Option<String> {
        let state = self.state.lock().unwrap();
        state.flow.as_ref().map(Flow::state)
    }

    /// How many bytes may be on their way, for the log.
    pub fn most(&self) -> Option<usize> {
        let state = self.state.lock().unwrap();
        state.flow.as_ref().map(Flow::most)
    }

    /// How many connections are worth it if the service works for so long on each request, or for an
    /// unknown time.
    pub fn room(&self, serves: Option<Duration>) -> usize {
        match self.state.lock().unwrap().cost {
            Cost::Unknown | Cost::Little => usize::MAX,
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
        let is_open = !state.has_told && state.first.len() >= TOGETHER;
        let at_first = if round < SOON { TOGETHER } else { AHEAD };
        if before >= at_first && is_open {
            // The first ones are about to tell.
            if state.looked.is_some_and(|last| last.elapsed() < MOMENT) {
                return GoesOn::Later(MOMENT);
            }
            state.looked = Some(Instant::now());
            state.first.iter_mut().for_each(Times::looks);
            let found = self.by_hellos(&state, FEW).or_else(|| {
                // Whatever is not confirmed by now has been lost, or takes that long.
                let is_late = waited > 2 * round + MOMENT * 20;
                is_late.then(|| {
                    for times in state.first.iter_mut().filter(|t| t.began.is_some()) {
                        times.waited.get_or_insert(f64::INFINITY);
                    }
                    self.judge(&state, &state.first.iter().collect::<Vec<_>>())
                })
            });
            let Some(cost) = found else {
                return GoesOn::Later(MOMENT);
            };
            state.has_told = true;
            self.tells(&mut state, cost, "hellos");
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
    /// Go by how long it took the service to accept them. They have to hold each other up for sure.
    fn by_answers(&self) -> Option<f64> {
        let mut those: Vec<_> = self.first.iter().filter(|times| !times.failed).collect();
        // Those without a time, which are few, are in between.
        those.sort_by_key(|times| times.started);
        let (each, off) = most_of(those.iter().map(|times| times.answer))?;
        let started: Vec<_> = those.iter().filter_map(|times| times.started).collect();
        let apart = (*started.last()? - *started.first()?).as_secs_f64() / started.len() as f64;
        // The line was busy all the time, and each came after the one before it had begun to wait.
        (each > FAST && each > 3.0 * off).then(|| ANSWER / (each + apart))
    }
}

/// The one in the middle, if there are some.
fn middle(of: impl Iterator<Item = f64>) -> Option<f64> {
    let mut all: Vec<_> = of.collect();
    all.sort_unstable_by(f64::total_cmp);
    all.get(all.len() / 2).copied()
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
