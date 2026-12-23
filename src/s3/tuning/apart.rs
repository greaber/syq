//! A limit of their own for requests that are refused time and again.
//!
//! A service can refuse particular requests, such as those for some of the
//! keys, while it accepts all others. It may take a few of them at once, about
//! which the limit of the copy says nothing. If each went again as soon as its
//! backoff had ended, they would compete for the same few places, and those
//! that lose each time would run out of retries. So once a request was refused
//! three times, it is judged apart from the others:
//!
//! - These requests wait in line, which costs no retries, for a limit of their
//!   own. `Pressure` finds it from the answers to them alone, as it finds the
//!   limit of the copy from the answers to all.
//! - One of them goes once its backoff has ended. It may go before that, as
//!   other refused requests do (`early`). But only two do so at once at first,
//!   and after the second time each rests before it does so again, five times as
//!   long each time. After a few times its backoff ends before that, which keeps
//!   some of its retries for later.
//! - When one was accepted and leaves, its place is free. The one that was
//!   refused most often gets it, as it has the fewest retries left. At other
//!   times the next one may be refused, and the one goes that was refused least
//!   often. A service that takes so many of them per second rather than at once
//!   has no such places. Then those that go next are refused as often as others.
//! - If none of them is accepted for a minute, the service may refuse them for
//!   good. Then the limit holds them back no longer. Each goes once its backoff
//!   has ended, and runs out of retries like that. After another minute they do
//!   not wait for a slot of the copy either, if nothing else is in flight. The
//!   limit still holds while one has been in flight for longer than any refusal
//!   took, as the service must be working on that one.
//! - A busy service may refuse any request, and some of them three times by
//!   chance. Fewer of these at once would not help. So the limit does not hold
//!   while many requests are refused that are sent for the first time. If only
//!   some of the keys are limited, but enough of them for that, these requests
//!   soon turn out to be refused much more often. From then on it holds.
//!
//! A service that takes no more requests refuses whichever come next. If it accepts
//! those that it refused before much less often than others, it is selective: which
//! file they are for matters, and not how many there are. So while it is, refusals
//! do not lower the limit of the copy. Otherwise a few files that the service
//! refuses for good could hold all others up, as each of them is refused up to
//! eleven times.
//!
//! - In an outage, or once a quota is used up, the service refuses everything, which
//!   says nothing about single files. So a refusal counts for this only once the
//!   service accepts another request that was sent for the first time after it.
//! - Once it has refused 32 in a row that were sent for the first time, it may be
//!   out, and every refusal counts for the limit. The order in which they were sent
//!   matters: one that was sent before the last refused one and has no answer yet
//!   was in flight for longer, so the service works on it. If it refuses most of
//!   the files for good, that hardly ever happens by chance.
//! - A quota may hold for uploads alone, while the service accepts all checks of
//!   files. So only requests of the same kind are compared.
//! - With few retries, requests that are refused by chance may fail before any is
//!   accepted, which would look the same. So refusals do not count for this then.
use super::{
    early::Tries,
    pressure::{Change, Pressure},
};
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

/// Requests are judged apart once they were refused this often.
pub(super) const OFTEN: u32 = 3;
/// How many may go at once at first, and how many of them early.
const START: usize = 64;
const START_EARLY: usize = 2;
/// The first rest.
const REST: Duration = Duration::from_millis(100);
/// For how long the limit holds them back while none is accepted.
const PATIENCE: Duration = Duration::from_secs(60);
/// The least time that one has to be in flight to show that the service works on
/// it.
const LATE: Duration = Duration::from_secs(1);
/// If this share of first tries is refused, chance explains other refusals,
/// unless their share is larger by as much, among so many answers at least.
const BY_CHANCE: f64 = 0.25;
const ENOUGH: f64 = 50.0;
/// The service is selective if it accepts first tries more than this many times as
/// often as others, and would be if it had accepted so many more of the others.
const SELECTIVE: f64 = 5.0;
const MARGIN: f64 = 3.0;
/// However many others were refused before a first try that it accepts, no more
/// than so many count.
const MOST_AT_ONCE: u32 = 10;
/// If more than this share is refused of those that go right after another was
/// accepted, that one has not left a place.
const TAKEN: f64 = 0.2;

/// What a request does, by its HTTP method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Kind {
    #[default]
    Get,
    Head,
    Put,
    Post,
    Delete,
}
impl Kind {
    pub fn of(method: &str) -> Self {
        match method {
            "HEAD" => Self::Head,
            "PUT" => Self::Put,
            "POST" => Self::Post,
            "DELETE" => Self::Delete,
            _ => Self::Get,
        }
    }
}
const KINDS: usize = Kind::Delete as usize + 1;

/// What was known when a request was sent: how many had been sent for the first time
/// until then, with this one, and how many others of each kind had been refused.
#[derive(Clone, Copy, Default)]
pub(super) struct Before {
    firsts: u64,
    others: [u32; KINDS],
}

pub(super) struct Apart<T> {
    /// Those that wait, in the order in which they came.
    line: VecDeque<Waiting<T>>,
    limit: Pressure,
    in_flight: usize,
    /// Whether an accepted one has left and none was sent since, and how often
    /// those are refused that go next.
    vacant: bool,
    next: Share,
    /// Counts the rounds of `limit`.
    round: u64,
    /// How those fare that go early.
    tries: Tries,
    /// When one was first refused since one was accepted, and how long the
    /// longest refusal took since then.
    refused: Option<Instant>,
    longest: Duration,
    /// Since when at least one has been in flight.
    since: Instant,
    /// How often requests are refused that are sent for the first time, and how
    /// often these are when the limit does not hold.
    first: Share,
    these: Share,
    /// Whether these were refused much more often.
    more: bool,
    /// How many of these were refused in a row, while no request was accepted.
    row: u32,
    /// How the requests of each kind fare, and how many were refused so far that
    /// had been before.
    kinds: [Fares; KINDS],
    refusals: [u32; KINDS],
    /// How many requests were sent for the first time.
    firsts: u64,
    /// Whether the service has accepted any request.
    accepts: bool,
}
/// One in flight: the round of the limit in which it was sent, and whether that
/// was right after another was accepted.
#[derive(Clone, Copy)]
pub(super) struct Flight {
    round: u64,
    next: bool,
}
/// How the requests of one kind fare: those that are sent for the first time, and
/// those that were refused before. Refusals of the latter count up to `counted`.
#[derive(Default)]
struct Fares {
    first: Share,
    again: Share,
    counted: u32,
    /// How many first tries had been sent when the last one was sent that the
    /// service accepted, whichever it was.
    accepted: u64,
    /// The number of the last first try after that that it refused, and a bit for it
    /// and each of the 31 before it, the lowest for itself, that tells whether it
    /// refused that one.
    refused: u64,
    row: u32,
}
impl Fares {
    /// One was accepted that was sent after so many `firsts`.
    fn accept(&mut self, firsts: u64) {
        self.accepted = self.accepted.max(firsts);
        let later = self.refused.saturating_sub(self.accepted);
        if later < u32::BITS.into() {
            self.row &= (1 << later) - 1;
        }
    }
    /// The first try with this number was refused.
    fn refuse(&mut self, number: u64) {
        if number <= self.accepted {
            return;
        }
        let later = number.saturating_sub(self.refused);
        let bits = u64::from(u32::BITS);
        self.row = if later < bits { self.row << later } else { 0 };
        self.refused = self.refused.max(number);
        let before = self.refused - number;
        if before < bits {
            self.row |= 1 << before;
        }
    }
    /// Whether the service may refuse all of them now.
    fn out(&self) -> bool {
        self.row == u32::MAX
    }
    /// Whether the service refuses some of them for the file that they are for.
    fn selective(&self) -> bool {
        if self.out() {
            return false;
        }
        let answers = self.again.answers;
        let accepted = (1.0 - self.again.refused) * answers;
        let of_first_tries = (1.0 - self.first.refused) * answers;
        SELECTIVE * (accepted + MARGIN) < of_first_tries
    }
}
struct Waiting<T> {
    request: T,
    /// How often it was refused, and when it last was.
    refusals: u32,
    refused: Instant,
    /// How often it has gone early, and when it may do so again. `None` once
    /// its backoff has ended.
    tries: u32,
    rested: Option<Instant>,
}
/// The share of refusals among the answers so far. From the hundredth on, each
/// new one counts for a hundredth.
#[derive(Default)]
struct Share {
    refused: f64,
    answers: f64,
}
impl Share {
    fn count(&mut self, refused: bool) {
        self.answers = (self.answers + 1.0).min(100.0);
        self.refused += (f64::from(u8::from(refused)) - self.refused) / self.answers;
    }
}

impl<T> Apart<T> {
    /// No more than `most` can be in flight.
    pub fn new(most: usize, now: Instant) -> Self {
        Self {
            line: VecDeque::new(),
            limit: Pressure::new(most, START, false, now),
            in_flight: 0,
            vacant: false,
            next: Share::default(),
            round: 0,
            tries: Tries::new(START_EARLY),
            refused: None,
            longest: Duration::ZERO,
            since: now,
            first: Share::default(),
            these: Share::default(),
            more: false,
            row: 0,
            kinds: Default::default(),
            refusals: [0; KINDS],
            firsts: 0,
            accepts: false,
        }
    }
    /// Forget how earlier requests fared. Those that are here stay.
    pub fn restart(&mut self, most: usize, now: Instant) {
        self.tries.restart(START_EARLY);
        (self.refused, self.longest) = (None, Duration::ZERO);
        (self.first, self.these, self.next) = Default::default();
        (self.more, self.accepts, self.vacant) = (false, false, false);
        self.row = 0;
        // Requests of the last batch may still be in flight.
        let accepted = self.firsts;
        self.kinds = self.refusals.map(|counted| Fares {
            counted,
            accepted,
            ..Fares::default()
        });
        self.limit = Pressure::new(most, START, false, now);
        self.round += 1;
    }
    /// Find the limit anew, from `limit` on.
    fn reopen(&mut self, limit: usize, now: Instant) {
        self.limit = Pressure::new(self.limit.goal(), limit, false, now);
        self.round += 1;
    }
    /// A request is sent, for the `first` time or not. Returns what `first_try` and
    /// `another_try` need.
    pub fn send(&mut self, first: bool) -> Before {
        self.firsts += u64::from(first);
        Before {
            firsts: self.firsts,
            others: self.refusals,
        }
    }
    /// A request sent for the first time was refused or not.
    pub fn first_try(&mut self, kind: Kind, refused: bool, before: Before) {
        self.first.count(refused);
        let fares = &mut self.kinds[kind as usize];
        fares.first.count(refused);
        if !refused {
            fares.accept(before.firsts);
            let more = before.others[kind as usize].saturating_sub(fares.counted);
            fares.counted += more;
            (0..more.min(MOST_AT_ONCE)).for_each(|_| fares.again.count(true));
        } else {
            fares.refuse(before.firsts);
        }
    }
    /// A request that was refused before was refused again or not.
    pub fn another_try(&mut self, kind: Kind, refused: bool, before: Before) {
        if refused {
            self.refusals[kind as usize] += 1;
        } else {
            let fares = &mut self.kinds[kind as usize];
            fares.accept(before.firsts);
            fares.again.count(false);
        }
    }
    /// Whether the service refuses some requests of this kind for the file that they
    /// are for.
    pub fn selective(&self, kind: Kind) -> bool {
        self.kinds[kind as usize].selective()
    }
    /// Whether the service may be out for requests of some kind.
    pub fn out(&self) -> bool {
        self.kinds.iter().any(Fares::out)
    }
    /// The service accepted a request, whichever it was.
    pub fn accepts(&mut self, now: Instant) {
        if f64::from(std::mem::take(&mut self.row)) >= ENOUGH {
            // In an outage, all are refused. That says nothing about these.
            self.these = Share::default();
        }
        if self.by_chance() && self.these.answers >= ENOUGH {
            self.more = self.these.refused > self.first.refused + BY_CHANCE;
        }
        if !std::mem::replace(&mut self.accepts, true) {
            // It was down so far, or full with the first requests, which says
            // nothing about these. They can go together.
            self.reopen(START, now);
            self.tries.restart(self.line.len().max(START_EARLY));
        }
    }
    /// Add a request that was refused so often, the last time at `refused`, and
    /// has gone early `tries` times. If its backoff has ended, it is `due`.
    pub fn push(
        &mut self,
        request: T,
        refusals: u32,
        refused: Instant,
        tries: u32,
        due: bool,
        now: Instant,
    ) {
        let rest = match tries.checked_sub(2) {
            Some(more) => REST * 5u32.saturating_pow(more),
            None => Duration::ZERO,
        };
        self.line.push_back(Waiting {
            request,
            refusals,
            refused,
            tries,
            rested: (!due).then(|| now + rest),
        });
    }
    /// The backoff has ended of the request in line for which `is` holds.
    pub fn due(&mut self, is: impl Fn(&T) -> bool) {
        if let Some(waiting) = self.line.iter_mut().find(|waiting| is(&waiting.request)) {
            waiting.rested = None;
        }
    }
    /// Take the request out for which `is` holds.
    pub fn remove(&mut self, is: impl Fn(&T) -> bool) {
        self.line.retain(|waiting| !is(&waiting.request));
    }
    /// Whether the service works on one of them. It would have refused it by now.
    fn works(&self, now: Instant) -> bool {
        let refused = (self.longest * 5 / 4).max(LATE);
        self.in_flight > 0 && now >= self.since + refused
    }
    /// Whether the service works on one of them, or it is not `long` ago that it
    /// may have accepted one.
    fn patient(&self, long: Duration, now: Instant) -> bool {
        self.works(now) || self.refused.is_none_or(|since| now < since + long)
    }
    /// Whether nothing else is among the `active` requests in flight, and the
    /// service does not work on any of these either.
    pub fn alone(&self, active: usize, now: Instant) -> bool {
        active <= self.in_flight && !self.works(now)
    }
    /// Whether they may be refused as any others are.
    fn by_chance(&self) -> bool {
        let selective = self.kinds.iter().any(Fares::selective);
        self.first.refused >= BY_CHANCE && !self.more && !selective
    }
    /// The next request to go, and whether it goes early. That takes the service
    /// to be `ready` for one that was refused at the time given.
    pub fn next(&mut self, now: Instant, ready: impl Fn(Instant) -> bool) -> Option<(T, bool)> {
        let patient = self.patient(PATIENCE, now);
        let holds = patient && !self.by_chance();
        if holds && !self.limit.free(self.in_flight, now) {
            return None;
        }
        let early = patient && self.tries.free(now);
        let goes = |waiting: &Waiting<T>| match waiting.rested {
            Some(rested) => early && now >= rested && ready(waiting.refused),
            None => true,
        };
        let line = self.line.iter().enumerate();
        let line = line.filter(|(_, waiting)| goes(waiting));
        let next = if holds && self.vacant && self.next.refused <= TAKEN {
            let last = |waiting: &Waiting<T>| (waiting.refusals, waiting.rested.is_none());
            line.rev().max_by_key(|(_, waiting)| last(waiting))
        } else {
            line.min_by_key(|(_, waiting)| match waiting.rested {
                None => (false, waiting.refusals),
                Some(_) => (true, waiting.tries),
            })
        };
        let (place, _) = next?;
        let next = self.line.remove(place)?;
        let early = next.rested.is_some();
        if early {
            self.tries.sent();
        }
        Some((next.request, early))
    }
    /// The next request to go although the copy has no slot for it, with `active`
    /// in flight. A few that are refused late could take its slots for long.
    pub fn next_anyway(&mut self, active: usize, now: Instant) -> Option<T> {
        if active > self.in_flight || self.patient(2 * PATIENCE, now) {
            return None;
        }
        self.next(now, |_| false).map(|(request, _)| request)
    }
    /// A request is in flight from now on that was refused so often. Returns what
    /// `answered` needs to know if it is one of these.
    pub fn sent(&mut self, refusals: u32, now: Instant) -> Option<Flight> {
        // Whichever it is, it may take the place.
        let next = std::mem::take(&mut self.vacant);
        if refusals < OFTEN {
            return None;
        }
        self.limit.sent(self.in_flight, now);
        if self.in_flight == 0 {
            self.since = now;
        }
        self.in_flight += 1;
        Some(Flight {
            round: self.round,
            next,
        })
    }
    /// One left the service that was sent at `started`.
    pub fn left(&mut self, started: Instant, now: Instant) {
        self.in_flight -= 1;
        self.forget(started, now);
    }
    /// If the first of those in flight was sent at `started`, nothing shows for
    /// how long the others have been in flight without it.
    fn forget(&mut self, started: Instant, now: Instant) {
        if started <= self.since {
            self.since = now;
        }
    }
    /// One that left the service was refused or not, after it `took` this long.
    pub fn answered(
        &mut self,
        refused: bool,
        flight: Flight,
        took: Duration,
        jitter: impl FnOnce() -> f64,
        now: Instant,
    ) {
        if refused {
            self.refused.get_or_insert(now);
            self.longest = self.longest.max(took);
            self.row += 1;
        } else {
            (self.refused, self.longest) = (None, Duration::ZERO);
        }
        if self.by_chance() {
            self.these.count(refused);
        }
        if flight.next {
            self.next.count(refused);
        }
        let (current, in_flight) = (flight.round == self.round, self.in_flight);
        let change = self
            .limit
            .answered(refused, current, in_flight, took, jitter, now);
        self.vacant = !refused;
        self.apply(change, now);
    }
    /// One that went early ended with a refusal or not, or with neither. No more
    /// than `ceiling` requests can be in flight.
    pub fn ended(&mut self, refused: Option<bool>, ceiling: usize, now: Instant) {
        self.tries.ended(refused, ceiling, now);
    }
    /// What is in flight has been so without a refusal only from `now` on, and
    /// the one sent at `started` was not in flight before that.
    pub fn quiet_from(&mut self, started: Instant, now: Instant) {
        self.limit.quiet_from(now);
        self.forget(started, now);
    }
    /// If none was refused for long enough, those in flight count as accepted.
    pub fn tick(&mut self, now: Instant) {
        let change = self.limit.tick(self.in_flight, now);
        self.apply(change, now);
    }
    fn apply(&mut self, change: Change, now: Instant) {
        match change {
            Change::None => {}
            Change::Round => self.round += 1,
            Change::Over => self.reopen(self.limit.goal(), now),
        }
    }
    /// When to look again, if any wait: at the end of a pause or a rest, and
    /// after a second at most.
    pub fn alarm(&self, now: Instant) -> Option<Instant> {
        if self.line.is_empty() {
            return None;
        }
        let rests = self.line.iter().filter_map(|waiting| waiting.rested);
        let ends = rests.filter(|end| *end > now).chain(self.tries.paused(now));
        Some(ends.fold(self.limit.alarm(now), Instant::min))
    }
    /// Whether none waits or is in flight.
    #[cfg(test)]
    pub fn is_idle(&self) -> bool {
        self.line.is_empty() && self.in_flight == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND_TRIP: Duration = Duration::from_millis(25);

    struct Sent {
        request: u32,
        early: bool,
        flight: Flight,
        at: Instant,
    }

    /// Put a request in line that was refused just now, for the third time, and
    /// has gone early `tries` times.
    fn push(apart: &mut Apart<u32>, request: u32, tries: u32, now: Instant) {
        apart.push(request, OFTEN, now, tries, false, now);
    }
    /// Put one in line whose backoff has ended.
    fn push_due(apart: &mut Apart<u32>, request: u32, now: Instant) {
        apart.push(request, OFTEN, now, 0, true, now);
    }
    /// So many of those are in line. The service has accepted others.
    fn waiting(requests: u32, now: Instant) -> Apart<u32> {
        let mut apart = Apart::new(4096, now);
        apart.accepts(now);
        (0..requests).for_each(|request| push_due(&mut apart, request, now));
        apart
    }
    fn send_one(apart: &mut Apart<u32>, now: Instant) -> Option<Sent> {
        let (request, early) = apart.next(now, |_| true)?;
        Some(Sent {
            request,
            early,
            flight: apart.sent(OFTEN, now).unwrap(),
            at: now,
        })
    }
    /// Send as many as may go at once.
    fn send(apart: &mut Apart<u32>, now: Instant) -> Vec<Sent> {
        std::iter::from_fn(|| send_one(apart, now)).collect()
    }
    fn answer(apart: &mut Apart<u32>, sent: &Sent, refused: bool, now: Instant) {
        apart.left(sent.at, now);
        if sent.early {
            apart.ended(Some(refused), 4096, now);
        }
        apart.answered(refused, sent.flight, now - sent.at, || 0.5, now);
    }
    /// So many requests are sent for the first time, and one in so many of them
    /// is refused.
    fn first_tries(apart: &mut Apart<u32>, count: u32, one_in: u32, now: Instant) {
        for request in 0..count {
            let refused = request % one_in == 0;
            let first = apart.send(true);
            apart.first_try(Kind::Put, refused, first);
            if !refused {
                apart.accepts(now);
            }
        }
    }
    /// A request that was refused before is refused again or not.
    fn again(apart: &mut Apart<u32>, refused: bool) {
        let before = apart.send(false);
        apart.another_try(Kind::Put, refused, before);
    }
    /// So many times, the service refuses so many `others` that it refused before
    /// and accepts one that is sent for the first time after that.
    fn tells_apart(apart: &mut Apart<u32>, times: u32, others: u32) {
        for _ in 0..times {
            (0..others).for_each(|_| again(apart, true));
            let first = apart.send(true);
            apart.first_try(Kind::Put, false, first);
        }
    }
    /// Refuse one, which is back in line at once.
    fn refuse(apart: &mut Apart<u32>, sent: Sent, now: Instant) {
        answer(apart, &sent, true, now);
        push_due(apart, sent.request, now);
    }
    /// The service takes so many of them at once. Returns how many it refused.
    fn round(apart: &mut Apart<u32>, accepts: usize, now: &mut Instant) -> usize {
        let mut sent = send(apart, *now);
        let refused = sent.split_off(accepts.min(sent.len()));
        *now += ROUND_TRIP;
        for one in sent {
            answer(apart, &one, false, *now);
        }
        let count = refused.len();
        for one in refused {
            refuse(apart, one, *now);
        }
        apart.tick(*now);
        count
    }

    #[test]
    fn they_wait_in_line_for_a_limit_of_their_own() {
        let mut now = Instant::now();
        let mut apart = waiting(400, now);
        let (mut rounds, mut refused) = (0, 0);
        while !apart.is_idle() {
            refused += round(&mut apart, 4, &mut now);
            rounds += 1;
            assert!(rounds < 200, "{} still wait", apart.line.len());
        }
        // The best is 100. All that went together at first were refused, and few
        // after that.
        assert!(rounds < 115, "{rounds}");
        assert!(refused < START + 50, "{refused}");
    }

    #[test]
    fn the_limit_stays_up_while_they_are_accepted() {
        let mut now = Instant::now();
        let mut apart = waiting(10_000, now);
        apart.restart(100, now);
        // The service accepts them all, then few of them, and all again.
        for (accepts, rounds) in [(100, 20), (20, 3), (100, 40)] {
            (0..rounds).for_each(|_| _ = round(&mut apart, accepts, &mut now));
        }
        for _ in 0..20 {
            assert_eq!(apart.limit.limit(), 100);
            round(&mut apart, 100, &mut now);
        }
    }

    /// The service may refuse all of these for a while, and no others. As it is
    /// not out, they do not come back as fast as all requests of a copy.
    #[test]
    fn their_limit_doubles_only_to_half_of_what_was_refused_at_once() {
        let mut now = Instant::now();
        let mut apart = waiting(10_000, now);
        for _ in 0..5 {
            assert!(round(&mut apart, 0, &mut now) > 0);
            now += Duration::from_secs(1);
        }
        let sizes = [(); 12].map(|()| {
            round(&mut apart, usize::MAX, &mut now);
            apart.limit.limit()
        });
        // It doubles once they need no pause, up to half of those that went
        // together at first.
        assert_eq!(sizes, [1, 1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 36]);
    }

    #[test]
    fn those_whose_backoff_has_ended_go_first() {
        let now = Instant::now();
        let mut apart = waiting(0, now);
        for request in 1..=4 {
            push(&mut apart, request, 0, now);
        }
        apart.due(|request| *request == 3);
        let sent = send(&mut apart, now);
        let went: Vec<_> = sent.iter().map(|one| (one.request, one.early)).collect();
        assert_eq!(went, [(3, false), (1, true), (2, true)]);
        // Of the others only two may go at once.
        assert_eq!(apart.line.len(), 1);
        apart.remove(|request| *request == 4);
        assert!(apart.line.is_empty());
    }

    #[test]
    fn a_free_place_is_for_the_one_with_the_fewest_retries_left() {
        let now = Instant::now();
        // One was accepted and leaves, unless it is still in flight or was
        // refused. Then another request may take its place, or chance explains
        // why these are refused.
        for (left, taken, by_chance, first) in [
            (None, false, false, 4),
            (Some(true), false, false, 4),
            (Some(false), false, false, 8),
            (Some(false), true, false, 4),
            (Some(false), false, true, 4),
        ] {
            let mut apart = waiting(1, now);
            let one = send_one(&mut apart, now).unwrap();
            if by_chance {
                first_tries(&mut apart, 100, 2, now);
            }
            // One that may go early waits longest, but the backoff of the others
            // has ended.
            apart.push(80, 8, now, 0, false, now);
            for refusals in [5, 8, 4, 7] {
                apart.push(refusals, refusals, now, 0, true, now);
            }
            apart.push(81, 8, now, 0, true, now);
            // Those that rest do not get it, however often they were refused.
            apart.push(9, 9, now, 2, false, now);
            if let Some(refused) = left {
                answer(&mut apart, &one, refused, now);
            }
            if taken {
                assert!(apart.sent(OFTEN - 1, now).is_none());
            }
            let sent = send(&mut apart, now);
            let mut order = vec![4, 5, 7, 8, 81, 80];
            order.retain(|refusals| *refusals != first);
            order.insert(0, first);
            let went: Vec<_> = sent.iter().map(|one| one.request).collect();
            assert_eq!(went, order, "{left:?} {taken} {by_chance}");
        }
    }

    /// If the service takes so many per second, none leaves a place.
    #[test]
    fn no_place_is_free_if_those_that_go_next_are_refused() {
        let mut now = Instant::now();
        let mut apart = waiting(0, now);
        let mut went = Vec::new();
        for refused in [true, false, true, false, false, false, false, false, false] {
            for refusals in [4, 6, 8] {
                apart.push(refusals, refusals, now, 0, true, now);
            }
            // One is accepted. The one that goes next is refused or not.
            let one = send_one(&mut apart, now).unwrap();
            answer(&mut apart, &one, false, now);
            now += Duration::from_secs(1);
            let next = send_one(&mut apart, now).unwrap();
            answer(&mut apart, &next, refused, now);
            now += Duration::from_secs(1);
            went.push(next.request);
            // Another request follows on that.
            assert!(apart.sent(0, now).is_none());
            apart.line.clear();
        }
        assert_eq!(went, [8, 6, 6, 6, 6, 6, 6, 6, 6]);
        // Two of ten are few.
        assert!((TAKEN..TAKEN + 0.03).contains(&apart.next.refused));
    }

    #[test]
    fn requests_rest_longer_each_time_before_they_go_early() {
        let now = Instant::now();
        let mut rests = Vec::new();
        for tries in 0..6 {
            let mut apart = waiting(0, now);
            push(&mut apart, tries, tries, now);
            let mut waits = (0..20_000).map(Duration::from_millis);
            let goes = |wait: &Duration| apart.next(now + *wait, |_| true).is_some();
            rests.push(waits.find(goes).unwrap().as_millis());
        }
        assert_eq!(rests, [0, 0, 100, 500, 2500, 12_500]);
        let mut apart = waiting(0, now);
        // However often that was, it is still a time that can be told.
        push(&mut apart, 1000, 1000, now);
        assert_eq!(apart.line[0].rested, Some(now + REST * u32::MAX));
        // Those that did so least often go first, once the service accepts
        // others.
        for tries in [4, 3, 2] {
            push(&mut apart, tries, tries, now);
        }
        assert_eq!(apart.alarm(now), Some(now + REST));
        let rested = now + 5 * REST;
        assert_eq!(apart.next(rested, |refused| refused > now), None);
        assert_eq!(apart.next(rested, |_| true), Some((2, true)));
        assert_eq!(apart.next(rested, |_| true), Some((3, true)));
    }

    #[test]
    fn they_go_early_again_as_soon_as_a_pause_ends() {
        let now = Instant::now();
        let mut apart = waiting(0, now);
        (0..3).for_each(|request| push(&mut apart, request, 0, now));
        for one in send(&mut apart, now) {
            answer(&mut apart, &one, true, now);
        }
        let end = apart.alarm(now).unwrap();
        assert!(end < now + Duration::from_secs(1));
        assert!(send(&mut apart, end - Duration::from_millis(1)).is_empty());
        assert_eq!(send(&mut apart, end).len(), 1);
    }

    #[test]
    fn late_answers_say_nothing_about_the_next_round() {
        let mut now = Instant::now();
        let mut apart = waiting(8, now);
        let sent = send(&mut apart, now);
        now += Duration::from_secs(1);
        apart.tick(now);
        for one in sent {
            refuse(&mut apart, one, now);
        }
        assert_eq!(apart.limit.limit(), START);
    }

    /// The service may refuse them for good, which has to end.
    #[test]
    fn the_limit_holds_none_back_after_a_minute_of_refusals() {
        // After a last attempt, a request does not come back.
        for last in [false, true] {
            let mut now = Instant::now();
            let mut apart = waiting(401, now);
            // All are in line when one is accepted. The others are not.
            let one = send_one(&mut apart, now).unwrap();
            answer(&mut apart, &one, false, now);
            let end = now + PATIENCE + ROUND_TRIP;
            let mut refused = 0;
            while now < end {
                let sent = send(&mut apart, now);
                now += ROUND_TRIP;
                refused += sent.len();
                for one in sent {
                    if last {
                        answer(&mut apart, &one, true, now);
                    } else {
                        refuse(&mut apart, one, now);
                    }
                }
            }
            // One at a time, about once a second.
            assert!((50..250).contains(&refused), "{refused}");
            let left = apart.line.len();
            assert_eq!(left, if last { 400 - refused } else { 400 });
            // One whose backoff has not ended waits for that.
            push(&mut apart, 400, 0, end);
            let mut sent = send(&mut apart, now);
            assert_eq!((sent.len(), apart.line.len()), (left, 1));
            // If one is accepted after all, the limit holds the others back
            // again.
            answer(&mut apart, &sent.pop().unwrap(), false, now);
            for one in sent {
                refuse(&mut apart, one, now);
            }
            assert!(send(&mut apart, now).len() <= 1);
        }
    }

    /// One in flight may have been accepted, unless it is refused after all.
    #[test]
    fn the_minute_starts_again_for_as_long_as_one_is_in_flight() {
        for late in [false, true] {
            let mut now = Instant::now();
            let mut apart = waiting(100, now);
            for _ in 0..10 {
                round(&mut apart, 0, &mut now);
            }
            now += Duration::from_secs(2);
            let long = send_one(&mut apart, now).unwrap();
            let mut refused = 0;
            for _ in 0..200 {
                now += Duration::from_secs(1);
                apart.tick(now);
                for one in send(&mut apart, now) {
                    refuse(&mut apart, one, now);
                    refused += 1;
                }
            }
            // Those that go beside it are refused, and few do.
            assert!(refused < 20, "{refused}");
            answer(&mut apart, &long, late, now);
            let others = send(&mut apart, now).len();
            assert_eq!(others > 90, late, "{others}");
        }
    }

    /// If one was refused late, others in flight may be so as well.
    #[test]
    fn the_minute_does_not_start_again_once_one_was_refused_late() {
        for late in [0, 3, 20] {
            let mut now = Instant::now();
            let mut apart = waiting(1, now);
            let end = now + PATIENCE + Duration::from_secs(1);
            while now < end {
                let one = send_one(&mut apart, now).unwrap();
                for _ in 0..late {
                    now += Duration::from_secs(1);
                    apart.tick(now);
                }
                refuse(&mut apart, one, now);
                now += Duration::from_secs(1);
            }
            // The next one has been in flight for almost as long.
            let one = send_one(&mut apart, now).unwrap();
            now += Duration::from_secs(late);
            assert!(!apart.patient(PATIENCE, now), "{late}");
            // It is not refused.
            now += LATE + Duration::from_secs(late);
            assert!(apart.patient(PATIENCE, now), "{late}");
            // Once it is accepted, the others count no longer.
            answer(&mut apart, &one, false, now);
            for request in 0..2 {
                push_due(&mut apart, request, now);
                let one = send_one(&mut apart, now).unwrap();
                now += ROUND_TRIP;
                answer(&mut apart, &one, true, now);
                now += PATIENCE;
            }
            push_due(&mut apart, 2, now);
            send_one(&mut apart, now).unwrap();
            assert!(!apart.patient(PATIENCE, now), "{late}");
            now += LATE;
            assert!(apart.patient(PATIENCE, now), "{late}");
        }
    }

    /// The one that has been in flight longest may fail, or have waited for a
    /// place within a shared ceiling so far.
    #[test]
    fn only_time_in_flight_shows_that_the_service_works_on_one() {
        let start = Instant::now();
        let long = start + 2 * PATIENCE;
        for (ends, waited, works) in [
            (None, None, true),
            (Some(0), None, false),
            (Some(1), None, true),
            (None, Some(0), false),
            (None, Some(1), true),
        ] {
            let mut apart = waiting(3, start);
            let refused = send_one(&mut apart, start).unwrap();
            answer(&mut apart, &refused, true, start);
            let sent = [start, start + LATE].map(|at| {
                send_one(&mut apart, at).unwrap();
                at
            });
            if let Some(one) = ends {
                apart.left(sent[one], long);
            }
            if let Some(one) = waited {
                apart.quiet_from(sent[one], long);
            }
            assert_eq!(apart.patient(PATIENCE, long), works, "{ends:?} {waited:?}");
        }
    }

    #[test]
    fn after_two_minutes_they_do_not_wait_for_a_slot_of_the_copy() {
        let mut now = Instant::now();
        let mut apart = waiting(9, now);
        let refused = now;
        for one in send(&mut apart, now) {
            refuse(&mut apart, one, now);
        }
        now = refused + 2 * PATIENCE - ROUND_TRIP;
        assert_eq!(apart.next_anyway(0, now), None);
        now = refused + 2 * PATIENCE;
        // The service may be working on another.
        assert_eq!(apart.next_anyway(1, now), None);
        for in_flight in 0..3 {
            assert!(apart.next_anyway(in_flight, now).is_some());
            apart.sent(OFTEN, now);
        }
        // It must be on these.
        now += LATE;
        assert_eq!(apart.next_anyway(3, now), None);
    }

    /// There may be none in line for a while, as each backs off.
    #[test]
    fn the_minute_goes_on_while_none_is_in_line() {
        let start = Instant::now();
        let mut apart = waiting(3, start);
        let mut together = Vec::new();
        for tens in 0..=6 {
            let mut now = start + tens * Duration::from_secs(10);
            let mut sent = send(&mut apart, now);
            together.push(sent.len());
            let mut refused = Vec::new();
            while !sent.is_empty() {
                for one in sent {
                    answer(&mut apart, &one, true, now);
                    refused.push(one.request);
                }
                now += Duration::from_secs(1);
                sent = send(&mut apart, now);
            }
            for request in refused {
                push_due(&mut apart, request, now);
            }
        }
        assert_eq!(together, [3, 3, 1, 1, 1, 1, 3]);
    }

    /// If the service refuses others as well, a limit does not help.
    #[test]
    fn the_limit_does_not_hold_while_first_tries_are_refused_as_often() {
        let mut now = Instant::now();
        let mut apart = waiting(100, now);
        for _ in 0..10 {
            round(&mut apart, 0, &mut now);
        }
        // One in five is refused, one in three, and one in five again.
        for (one_in, holds) in [(5, true), (3, false), (5, true)] {
            first_tries(&mut apart, 500, one_in, now);
            let sent = send(&mut apart, now);
            assert_eq!(sent.len() <= 1, holds, "{one_in}: {} went", sent.len());
            for one in sent {
                refuse(&mut apart, one, now);
            }
        }
    }

    /// If enough of the keys are limited, many first tries are refused as well.
    #[test]
    fn the_limit_holds_once_they_are_refused_much_more_often() {
        // One in so many first tries is refused, and one in so many of these.
        for (first, these, holds) in [(3, 1, true), (3, 3, false), (1, 1, false)] {
            let mut now = Instant::now();
            let mut apart = waiting(100, now);
            let mut went = Vec::new();
            for _ in 0..3 {
                first_tries(&mut apart, 100, first, now);
                let sent = send(&mut apart, now);
                went.push(sent.len());
                now += ROUND_TRIP;
                for (asked, one) in sent.into_iter().enumerate() {
                    answer(&mut apart, &one, asked % these == 0, now);
                    push_due(&mut apart, one.request, now);
                    if asked.is_multiple_of(20) && first > 1 {
                        apart.accepts(now);
                    }
                }
            }
            assert_eq!(went[0], 100);
            // By chance, or in an outage, none of them waits.
            assert_eq!(went[2] <= 1, holds, "{went:?}");
            assert_eq!(went[2] == 100, !holds, "{went:?}");
            // That does not change when others are refused as often.
            if holds {
                first_tries(&mut apart, 100, 1, now);
                first_tries(&mut apart, 9, 3, now);
                now += Duration::from_secs(2);
                assert!(send(&mut apart, now).len() <= 1);
            }
        }
    }

    /// All first tries may be over by the time that these were refused often.
    #[test]
    fn any_acceptance_can_show_that_they_are_refused_more_often() {
        let now = Instant::now();
        let mut apart = waiting(100, now);
        first_tries(&mut apart, 100, 3, now);
        let sent = send(&mut apart, now);
        assert_eq!(sent.len(), 100);
        for one in sent {
            refuse(&mut apart, one, now);
            if apart.line.len().is_multiple_of(20) {
                apart.accepts(now);
            }
        }
        let limit = apart.limit.limit();
        assert!(limit < 50, "{limit}");
        assert_eq!(send(&mut apart, now).len(), limit);
    }

    /// Nor does a calm time between two busy ones.
    #[test]
    fn what_was_refused_by_chance_does_not_count_once_it_is_calm() {
        let now = Instant::now();
        let mut apart = waiting(100, now);
        first_tries(&mut apart, 100, 3, now);
        for one in send(&mut apart, now) {
            let refused = one.request % 3 == 0;
            answer(&mut apart, &one, refused, now);
            push_due(&mut apart, one.request, now);
        }
        for one_in in [u32::MAX, 3] {
            first_tries(&mut apart, 400, one_in, now);
        }
        assert_eq!(send(&mut apart, now).len(), 100);
    }

    #[test]
    fn an_outage_or_a_few_answers_do_not_make_the_limit_hold() {
        // An outage starts when some first tries are refused already.
        let mut now = Instant::now();
        let mut apart = waiting(100, now);
        first_tries(&mut apart, 60, 2, now);
        for _ in 0..2 {
            now += ROUND_TRIP;
            let sent = send(&mut apart, now);
            assert_eq!(sent.len(), 100);
            for one in sent {
                refuse(&mut apart, one, now);
            }
        }
        first_tries(&mut apart, 60, 2, now);
        assert_eq!(send(&mut apart, now).len(), 100);
        // So many first tries are accepted before, one in so many is refused
        // then, and so many of these.
        for (before, one_in, these) in [(100, 1, 100), (0, 3, 40)] {
            let now = Instant::now();
            let mut apart = waiting(100, now);
            first_tries(&mut apart, before, u32::MAX, now);
            first_tries(&mut apart, 60, one_in, now);
            let sent = send(&mut apart, now);
            assert_eq!(sent.len(), 100);
            for one in sent.into_iter().take(these) {
                refuse(&mut apart, one, now);
            }
            first_tries(&mut apart, 3, one_in, now);
            assert_eq!(send(&mut apart, now).len(), these, "{before} {one_in}");
        }
    }

    /// It takes more answers to tell if it refuses some of the others as well.
    #[test]
    fn a_service_is_selective_if_it_accepts_first_tries_much_more_often() {
        let now = Instant::now();
        // It refuses one in so many first tries. Of the others, it accepts so many
        // among so many answers.
        for (one_in, accepted, answers) in [
            (u32::MAX, 0, 16),
            (u32::MAX, 5, 41),
            (4, 0, 19),
            (4, 5, 48),
            (2, 0, 25),
        ] {
            let mut apart = waiting(0, now);
            first_tries(&mut apart, 400, one_in, now);
            (0..accepted).for_each(|_| again(&mut apart, false));
            let mut refused = 0;
            while !apart.selective(Kind::Put) && refused < 100 {
                tells_apart(&mut apart, 1, 1);
                refused += 1;
            }
            assert_eq!(accepted + refused, answers, "{one_in} {accepted}");
            // It is no longer once it accepts a few more of them.
            (0..15).for_each(|_| again(&mut apart, false));
            assert!(!apart.selective(Kind::Put), "{one_in} {accepted}");
        }
    }

    /// It may refuse any while it accepts none, or only one that was sent before.
    #[test]
    fn refusals_count_once_a_first_try_is_accepted_that_was_sent_later() {
        let now = Instant::now();
        let mut apart = waiting(0, now);
        first_tries(&mut apart, 400, u32::MAX, now);
        let refuse = |apart: &mut Apart<u32>| {
            (0..100).for_each(|_| again(apart, true));
        };
        let answers = |apart: &Apart<u32>| apart.kinds[Kind::Put as usize].again.answers;
        // One was sent before they are refused, and one that is sent later is refused
        // as well.
        let before = apart.send(true);
        refuse(&mut apart);
        apart.first_try(Kind::Put, false, before);
        let later = apart.send(true);
        apart.first_try(Kind::Put, true, later);
        // Requests of another kind say nothing about these.
        for _ in 0..10 {
            let other = apart.send(true);
            apart.first_try(Kind::Head, false, other);
        }
        assert_eq!(answers(&apart), 0.0);
        // A single one tells little, however many were refused.
        for (times, selective) in [(1, false), (2, true)] {
            refuse(&mut apart);
            tells_apart(&mut apart, 5, 0);
            assert_eq!(answers(&apart), f64::from(times * MOST_AT_ONCE));
            assert_eq!(apart.selective(Kind::Put), selective);
            assert!(!apart.selective(Kind::Head));
        }
        // A new batch starts afresh, even if some of the last one are in flight.
        refuse(&mut apart);
        let last = apart.send(true);
        apart.restart(4096, now);
        assert!(!apart.selective(Kind::Put));
        apart.first_try(Kind::Put, false, last);
        assert_eq!(answers(&apart), 0.0);
    }

    /// Then it may be out. It may still accept those that were sent before, and
    /// others may be in flight.
    #[test]
    fn a_service_that_refuses_32_new_requests_in_a_row_is_not_selective() {
        let now = Instant::now();
        let refuse = |apart: &mut Apart<u32>, first| apart.first_try(Kind::Put, true, first);
        let refuse_new = |apart: &mut Apart<u32>, count| {
            for _ in 0..count {
                // Others go again in between.
                let (first, _) = (apart.send(true), apart.send(false));
                refuse(apart, first);
            }
        };
        let mut apart = waiting(100, now);
        first_tries(&mut apart, 100, 3, now);
        tells_apart(&mut apart, 10, 10);
        // It refuses some at once, and works on the others for long.
        for _ in 0..10 {
            refuse_new(&mut apart, 31);
            apart.send(true);
            assert!(!apart.out());
        }
        first_tries(&mut apart, 100, 3, now);
        // Now it refuses each after a while, and a new one goes each time.
        let before = [apart.send(true), apart.send(false)];
        let mut sent: VecDeque<_> = (0..40).map(|_| apart.send(true)).collect();
        for _ in 0..32 {
            assert!(apart.selective(Kind::Put) && !apart.by_chance());
            refuse(&mut apart, sent.pop_front().unwrap());
            sent.push_back(apart.send(true));
        }
        assert!(apart.out() && !apart.selective(Kind::Put) && apart.by_chance());
        apart.first_try(Kind::Put, false, before[0]);
        apart.another_try(Kind::Put, false, before[1]);
        assert!(apart.out());
        // It accepts one that was sent since, for the first time or not.
        apart.first_try(Kind::Put, false, sent.pop_front().unwrap());
        assert!(!apart.out() && apart.selective(Kind::Put));
        refuse_new(&mut apart, 32);
        assert!(apart.out());
        again(&mut apart, false);
        assert!(!apart.out());
        // Those that were sent after one that it accepts still count.
        refuse_new(&mut apart, 16);
        let middle = apart.send(false);
        refuse_new(&mut apart, 16);
        assert!(apart.out());
        apart.another_try(Kind::Put, false, middle);
        assert!(!apart.out());
        refuse_new(&mut apart, 15);
        assert!(!apart.out());
        refuse_new(&mut apart, 1);
        assert!(apart.out());
        again(&mut apart, false);
        refuse_new(&mut apart, 31);
        assert!(!apart.out());
        again(&mut apart, false);
        // The answers may come in another order.
        let mut last: Vec<_> = (0..32).map(|_| apart.send(true)).collect();
        while let Some(first) = last.pop() {
            assert!(!apart.out());
            refuse(&mut apart, first);
        }
        assert!(apart.out());
        // Those of the last batch say nothing about the next one.
        apart.restart(4096, now);
        sent.drain(..).for_each(|first| refuse(&mut apart, first));
        assert!(!apart.out());
    }

    /// If the service works on a request, this or another one, it accepts some.
    #[test]
    fn they_are_alone_unless_the_service_works_on_a_request() {
        let now = Instant::now();
        let mut apart = waiting(10, now);
        assert!(apart.alone(0, now) && !apart.alone(1, now));
        send_one(&mut apart, now).unwrap();
        assert!(!apart.alone(2, now));
        let short = Duration::from_millis(1);
        assert!(apart.alone(1, now + LATE - short) && !apart.alone(1, now + LATE));
    }

    #[test]
    fn a_kind_is_told_by_the_method() {
        let kinds = ["GET", "HEAD", "PUT", "POST", "DELETE"].map(Kind::of);
        let all = [Kind::Get, Kind::Head, Kind::Put, Kind::Post, Kind::Delete];
        assert_eq!(kinds, all);
    }

    /// Chance does not explain what a selective service refuses.
    #[test]
    fn the_limit_holds_while_the_service_is_selective() {
        let now = Instant::now();
        let mut apart = waiting(100, now);
        first_tries(&mut apart, 100, 3, now);
        assert!(apart.by_chance());
        tells_apart(&mut apart, 3, 10);
        assert!(!apart.by_chance());
        assert_eq!(send(&mut apart, now).len(), START);
    }

    /// The service may take only some of a batch at once, or be down at first.
    #[test]
    fn those_that_waited_for_the_first_acceptance_go_together() {
        let mut now = Instant::now();
        let mut apart = Apart::new(4096, now);
        (0..50).for_each(|request| push_due(&mut apart, request, now));
        for _ in 0..10 {
            round(&mut apart, 0, &mut now);
        }
        assert_eq!(apart.limit.limit(), 1);
        for waiting in &mut apart.line {
            waiting.rested = Some(now);
        }
        apart.accepts(now);
        assert_eq!(send(&mut apart, now).len(), 50);
        // Only the first one says so.
        (0..50).for_each(|request| push(&mut apart, request, 1, now));
        let before = apart.limit.limit();
        apart.accepts(now);
        assert_eq!(apart.limit.limit(), before);
    }

    #[test]
    fn a_new_batch_starts_afresh() {
        let mut now = Instant::now();
        let mut apart = waiting(100, now);
        for _ in 0..10 {
            round(&mut apart, 0, &mut now);
        }
        now += Duration::from_secs(2);
        assert_eq!(send(&mut apart, now).len(), 1);
        first_tries(&mut apart, 20, 1, now);
        // None may go early for now.
        for _ in 0..5 {
            apart.tries.sent();
            apart.ended(Some(true), 4096, now);
        }
        (apart.more, apart.vacant) = (true, true);
        apart.restart(30, now);
        assert_eq!((apart.first.refused, apart.accepts), (0.0, false));
        assert!(!apart.vacant && apart.row == 0);
        assert!(apart.refused.is_none() && !apart.more);
        // Those here stay, and the one in flight counts.
        assert_eq!(send(&mut apart, now).len(), 29);
        assert_eq!(apart.line.len(), 70);
        apart.restart(4096, now);
        for waiting in &mut apart.line {
            waiting.rested = Some(now);
        }
        assert_eq!(send(&mut apart, now).len(), START_EARLY);
    }
}
