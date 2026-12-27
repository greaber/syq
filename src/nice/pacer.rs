//! How fast a nice copy may send.
//!
//! While packets queue, it sends a little less than what arrives. If it has the whole
//! line, that is nearly as much as the line carries, and the queue goes. If others share
//! the line, the queue stays. Then less arrives the less it sends, so its part gets
//! smaller and smaller.
//!
//! Without a queue there is room. If it had the whole line, it goes back to that at once
//! and looks for more. If not, it takes back what others leave step by step, so that they
//! can fill the line instead.

use std::collections::VecDeque;
use std::ops::RangeInclusive;

/// In microseconds, by a clock of one machine's own.
pub(super) type Time = u64;
const MILLISECOND: Time = 1000;
pub(super) const SECOND: Time = 1000 * MILLISECOND;

/// A queue that takes this part of the round trip means that the line is full. A
/// shorter one than this could be chance on a wireless network, and many routers have
/// no room for a much longer one.
const QUEUE: f64 = 1.0 / 16.0;
const QUEUES: RangeInclusive<f64> = 2.5 * MILLISECOND as f64..=7.5 * MILLISECOND as f64;
/// Any message can be late by chance. So the shortest delay of this long counts, and
/// of so many messages.
const RECENT: Time = 60 * MILLISECOND;
const MESSAGES: RangeInclusive<usize> = 4..=32;
/// On many wireless networks, delays scatter so widely that even the shortest of several can be
/// long by chance. So that of `n` messages has to be `SCATTER / n` times as long as delays
/// differ from one message to the next. The shorter a queue is, the more messages it takes to
/// see it. One that is very late counts only for so much.
const SCATTER: f64 = 9.0;
const VERY_LATE: f64 = 100.0 * MILLISECOND as f64;
/// Messages that arrive together, closer than this, had been held up: a wireless network
/// can pause for a tenth of a second, and what follows a lost packet waits for it. The last
/// of them had to wait least. So they count as one message with the shortest delay.
const TOGETHER: Time = 3 * MILLISECOND;
/// How long the shortest trip counts. The route may change.
const ROUTE_AGE: Time = 60 * SECOND;
/// Where data waits before it is sent, answers can take seconds. So it counts as a
/// queue if none has come for so much longer than five round trips, in which a lost
/// packet is sent again, even if that is lost as well.
const NO_ANSWER: Time = 200 * MILLISECOND;

/// How often to ask.
const INTERVALS: RangeInclusive<Time> = 10 * MILLISECOND..=25 * MILLISECOND;
/// While no message comes, it does not see whether there is room. So no more than this counts
/// between two of them.
const BLIND: Time = 75 * MILLISECOND;
/// Never wait for more answers than this. That has to take much longer than `NO_ANSWER` and so
/// many round trips, since the other end learns a new rate with a question.
pub(super) const UNANSWERED: usize = 256;

/// How fast data arrives is seen over two round trips, but no less than this.
const SPEED_TIME: Time = 150 * MILLISECOND;
/// What arrives all at once after it was held up can look too fast. Not so the slower of
/// two spells like this in a row.
const SPELL: Time = 300 * MILLISECOND;
/// How long to remember what the line carried. While much less than that arrives, which
/// others then have, it does not forget.
const MEMORY: Time = 5 * SECOND;
const MUCH_LESS: f64 = 0.25;

/// It starts like one new TCP connection, in bytes per second, or it would push others
/// off the line before it can see them.
pub(crate) const START: u64 = 500_000;
/// It may have had no chance to be faster yet if it was never faster than this. Its connections
/// are new for so long, or for three round trips.
const SLOW: f64 = 4.0 * START as f64;
const NEW: Time = 300 * MILLISECOND;
/// If it may keep a part of its speed, it first sees how fast it can be. That takes so long,
/// or so many round trips. It takes less the less it may keep, since it pushes others aside
/// meanwhile.
const LEARNS: Time = 3 * SECOND;
const LEARNING_TRIPS: Time = 30;
/// If it had so much of what the line carried, it had all of it, and goes back to that.
const WHOLE: f64 = 0.97;
/// To look for more than that: this much more at first, twice that after so long, or
/// after four round trips, and so on.
const MORE: f64 = 0.02;
const DOUBLING: Time = 250 * MILLISECOND;
/// How fast the network interface sends from which the data comes is seen over so long. Some
/// only count once a second.
const READING: Time = 700 * MILLISECOND;
/// If it does not count for so long, the data goes another way.
const STOPPED: Time = 4 * SECOND;
/// So often in a row it has to show something that cannot be until it is not looked at again.
const WRONG: u32 = 3;
/// How much it sends for each byte of the copy, about. The rest is what others send. They are
/// there if that is more than this part of what it can send.
const OVERHEAD: f64 = 1.05;
const PRESENT: f64 = 0.02;
/// It is full if it sends so much of what it can. The copy fills it up to the second part.
/// The rest is what Ethernet itself needs.
const FULL: f64 = 0.93;
const FILLED: f64 = 0.97;
/// To see whether others want more, the copy leaves them such a part of what it sends itself,
/// or of so much of what the interface can send if that is more. While they take so much of
/// that at once, it leaves them so many times as much again and again.
const ROOM: f64 = 0.2;
const OWN: f64 = 0.3;
const TAKEN: f64 = 0.7;
const FURTHER: f64 = 4.0;
/// It takes only such a part of what others leave at once. If several nice copies all took all
/// of it, each would then give way to the others, over and over.
const STEP: f64 = 0.15;
/// Many take long to get faster. Once they have come or got faster by so much, it goes on
/// leaving them that room until so many readings in a row have not shown them faster.
const FASTER: f64 = 0.01;
const PATIENCE: u32 = 12;
/// It also leaves them room for a moment after so long, since they may have too little to be
/// seen.
const PAUSE: Time = 10 * SECOND;
/// The least that it sends, as a part of its best speed and in bytes per second. It has
/// to go on, however long others take.
const LEAST_PART: f64 = 0.01;
pub(super) const LEAST: f64 = 65536.0;

/// The least or the most of what was seen lately, for between one and two times `age`.
#[derive(Default)]
struct Lately<T> {
    current: Option<(Time, T)>,
    previous: Option<T>,
}

impl<T: Copy> Lately<T> {
    fn add(&mut self, now: Time, value: T, age: Time, pick: impl Fn(T, T) -> T) -> T {
        let current = match self.current {
            Some((since, current)) if now < since + age => (since, pick(current, value)),
            _ => {
                self.previous = self.current.map(|(_, current)| current);
                (now, value)
            }
        };
        self.current = Some(current);
        self.previous
            .map_or(current.1, |previous| pick(previous, current.1))
    }
}

/// How much longer messages take than they did at best.
#[derive(Default)]
struct Trips {
    /// There and back, and only the way that the data goes, by clocks that do not
    /// agree.
    both: Lately<i64>,
    way: Lately<i64>,
    shortest: Option<Time>,
    /// The queue as each of the last answers showed it.
    recent: VecDeque<(Time, Time)>,
    /// When the last message arrived where the data goes.
    arrived_at: Time,
    /// For how long messages have to come until they show the shortest queue that means that the
    /// line is full, if their delays scatter.
    takes: Time,
    /// What queues the other way, which is no reason to send less.
    elsewhere: Time,
}

impl Trips {
    /// A message took so long the way that the data goes, and the other way. At the
    /// end of the former it arrived `at` that time by the clock there. Returns how full
    /// the line is.
    fn add(&mut self, now: Time, at: Time, way: i64, other: i64) -> f64 {
        let both = way + other;
        let shortest = self.both.add(now, both, ROUTE_AGE, i64::min);
        self.shortest = Some(shortest.max(1) as Time);
        // The clocks drift apart, so this alone would grow in time.
        let queue = way - self.way.add(now, way, ROUTE_AGE, i64::min);
        let queue = queue.min(both - shortest);
        self.elsewhere = (both - shortest - queue) as Time;
        let mut queue = queue as Time;
        if at.abs_diff(self.arrived_at) < TOGETHER {
            queue = queue.min(self.recent.pop_back().map_or(queue, |(_, last)| last));
        }
        self.arrived_at = at;
        self.recent.push_back((now, queue));
        if self.recent.len() > *MESSAGES.end() {
            self.recent.pop_front();
        }
        self.full(now)
    }

    /// How many times as long the queue is as means that the line is full, as far as the last
    /// answers show.
    fn full(&mut self, now: Time) -> f64 {
        let queue = |n: usize| self.recent[n].1 as f64;
        let last = self.recent.len() - 1;
        let differences = (0..last).map(|n| (queue(n + 1) - queue(n)).abs().min(VERY_LATE));
        let scatter = differences.sum::<f64>() / last.max(1) as f64;
        let (mut shortest, mut full, mut takes) = (f64::INFINITY, 0.0, 0);
        for first in (0..=last).rev() {
            shortest = shortest.min(queue(first));
            let count = last + 1 - first;
            let by_chance = SCATTER * scatter / count as f64;
            if by_chance > self.full_queue() {
                takes = now - self.recent[first].0;
            }
            // Those of the last moment belong together.
            let is_old = |(then, _): (Time, Time)| then + RECENT < now;
            if count >= *MESSAGES.start() && (first == 0 || is_old(self.recent[first - 1])) {
                full = f64::max(full, shortest / by_chance.max(self.full_queue()));
            }
        }
        self.takes = takes;
        full
    }

    /// The round trip without a queue.
    fn usual(&self) -> Time {
        self.shortest.unwrap_or(100 * MILLISECOND).max(MILLISECOND)
    }

    /// The shortest queue that means that the line is full.
    fn full_queue(&self) -> f64 {
        let part = self.usual() as f64 * QUEUE;
        part.clamp(*QUEUES.start(), *QUEUES.end())
    }
}

/// How fast data arrives, in bytes per second.
#[derive(Default)]
struct Arrivals {
    /// How much had by then.
    seen: VecDeque<(Time, u64)>,
    /// How fast it did lately, each over the same time, and how fast it was to be at most.
    speeds: VecDeque<(Time, f64)>,
    allowed: Lately<f64>,
    /// What the line carried: ever, and lately.
    best: f64,
    lately: Lately<f64>,
    line: f64,
}

impl Arrivals {
    /// So much had arrived. It was to send at such a rate at most.
    fn add(&mut self, now: Time, arrived: u64, round_trip: Time, rate: f64) {
        let over = SPEED_TIME.max(2 * round_trip);
        let spell = SPELL.max(over);
        self.seen.push_back((now, arrived));
        while self.seen.len() > 2 && self.seen[1].0 + 2 * spell < now {
            self.seen.pop_front();
        }
        // What arrives faster than that had been held up before.
        let allowed = self.allowed.add(now, rate, over + round_trip, f64::max);
        let speed = self.speed(over).min(allowed);
        self.speeds.push_back((now, speed));
        while self.speeds.len() > 2 && self.speeds[1].0 + 2 * over < now {
            self.speeds.pop_front();
        }
        if self.seen[0].0 + 2 * spell > now || speed < MUCH_LESS * self.line {
            return;
        }
        let (one, two) = (self.speed(spell), self.speed(2 * spell));
        let steady = one.min(2.0 * two - one).max(0.0);
        self.best = self.best.max(steady);
        self.line = self.lately.add(now, steady, MEMORY, f64::max);
    }

    /// Of the last so long.
    fn speed(&self, over: Time) -> f64 {
        let Some(&(last, arrived)) = self.seen.back() else {
            return 0.0;
        };
        let mut before = self.seen.iter().rev();
        let before = before.find(|(at, _)| at + over <= last);
        let &(first, then) = before.unwrap_or(&self.seen[0]);
        (arrived - then) as f64 * SECOND as f64 / (last - first).max(1) as f64
    }

    /// The best of the last speeds. What was lost can hold up everything behind it for
    /// a moment.
    fn share(&self) -> f64 {
        let speeds = self.speeds.iter().map(|(_, speed)| *speed);
        speeds.fold(0.0, f64::max)
    }
}

/// How many bytes a network interface had sent in all at some time, and how many of the copy's
/// had arrived. Each end tells the time by its own clock.
#[derive(Clone, Copy)]
pub(super) struct Look {
    pub(super) at: Time,
    pub(super) sent: u64,
    pub(super) arrived_at: Time,
    pub(super) arrived: u64,
}

/// What goes out through the network interface from which the data comes. If that is the
/// tightest spot, no queue shows others, since the system keeps one for each connection
/// there. But the interface counts what it sends for all, so what others send is known. When
/// it is full, the copy leaves them some room. If they take that, they want more.
struct Port {
    /// How much the copy may send, in bytes per second.
    most: f64,
    /// What the interface can send in a second, and what it shows now, if that is known.
    speed: f64,
    look: Option<Look>,
    /// What it showed when it counted last.
    counted: Option<Look>,
    /// What it showed when this reading began.
    began: Option<Look>,
    /// How many times in a row it sent more than it is said to be able to, or less than the
    /// copy did. One look can be late. But some virtual machines have interfaces that do the
    /// former all the time, and after the latter the data goes another way.
    wrong: u32,
    /// How fast others were at least since they last got faster, or since the copy did
    /// something about them.
    others: f64,
    seem_faster: bool,
    /// What part it leaves them to see whether they take it, how much that is, and for how many
    /// readings they have not.
    room: Option<f64>,
    left: f64,
    waited: u32,
    next_room: Time,
}

impl Port {
    fn new() -> Self {
        Self {
            most: f64::INFINITY,
            speed: 0.0,
            look: None,
            counted: None,
            began: None,
            wrong: 0,
            others: 0.0,
            seem_faster: false,
            room: None,
            left: 0.0,
            waited: PATIENCE,
            next_room: 0,
        }
    }

    /// How fast it has sent since the last reading, and how fast the copy's bytes arrived.
    fn read(&mut self) -> Option<(f64, f64)> {
        let look = self.look?;
        let counted = *self.counted.get_or_insert(look);
        if look.sent == counted.sent {
            if look.at > counted.at + STOPPED {
                self.forget();
            }
            return None;
        }
        self.counted = Some(look);
        // If it counts once a second, this is what it sent in the last one. If it does all the
        // time, it seems to send little at first.
        let then = *self.began.get_or_insert(Look {
            at: look.at.saturating_sub(SECOND),
            arrived_at: look.arrived_at.saturating_sub(SECOND),
            ..counted
        });
        if look.at < then.at + READING || self.wrong == WRONG {
            return None;
        }
        self.began = Some(look);
        let per_second = |now: u64, then: u64, end: Time, start: Time| {
            // An interface that starts anew counts from zero.
            let bytes = now.saturating_sub(then) as f64;
            bytes * SECOND as f64 / end.saturating_sub(start).max(1) as f64
        };
        let all = per_second(look.sent, then.sent, look.at, then.at);
        let ours = per_second(look.arrived, then.arrived, look.arrived_at, then.arrived_at);
        if all <= 1.1 * self.speed && ours <= 1.1 * all {
            self.wrong = 0;
            return Some((all, ours));
        }
        self.wrong += 1;
        if self.wrong == WRONG {
            self.forget();
        }
        None
    }

    /// What it shows says nothing of others any more.
    fn forget(&mut self) {
        self.look = None;
        (self.most, self.room) = (f64::INFINITY, None);
    }

    fn is_full(&self, all: f64) -> bool {
        all >= FULL * self.speed
    }

    /// Decides what the copy may send after such a reading, if it was `told` to send so much.
    fn steer(&mut self, now: Time, all: f64, ours: f64, told: f64) {
        let others = (all - OVERHEAD * ours).max(0.0);
        let more = others - self.others;
        self.others = self.others.min(others);
        // What is lost holds up all behind it for a while, so one reading can be wrong.
        let seem_faster = more > FASTER * self.speed;
        let are_faster = std::mem::replace(&mut self.seem_faster, seem_faster) && seem_faster;
        let is_full = self.is_full(all);
        if !are_faster && self.room.is_some() && ours > told + 0.5 * self.left {
            // What its transport still had goes out first. Until then, others have no room.
            return;
        }
        // It can only leave them what it has.
        let has_some = OVERHEAD * ours > PRESENT * self.speed;
        self.room = match self.room {
            Some(room) if are_faster && is_full && more > TAKEN * self.left => Some(FURTHER * room),
            Some(_) if has_some && (seem_faster || self.waited < PATIENCE) => Some(ROOM),
            // They have what they want for now.
            Some(_) => None,
            None if !is_full => None,
            None if are_faster || now >= self.next_room => Some(ROOM),
            None => return,
        };
        if self.room.is_some() {
            self.next_room = now + PAUSE;
        }
        self.waited = if are_faster {
            0
        } else {
            PATIENCE.min(self.waited + 1)
        };
        if are_faster || self.room.is_none() {
            self.others = others;
        }
        let own = f64::max(OVERHEAD * ours, OWN * self.speed);
        self.left = self.room.unwrap_or(0.0) * own;
        let mut free = (FILLED * self.speed - all - self.left) / OVERHEAD;
        if free > 0.0 {
            // It may have sent less than it was allowed, for a moment or now and then. But while
            // others get faster, that is theirs.
            let had = if self.seem_faster && self.most.is_finite() {
                0.0
            } else {
                (self.most - ours).clamp(0.0, free)
            };
            free = had + STEP * (free - had);
        }
        // It can have all if nobody else is there. But they may only pause.
        let is_alone = self.room.is_none() && self.waited == PATIENCE;
        let is_alone = is_alone && others < PRESENT * self.speed;
        self.most = if is_alone { f64::INFINITY } else { ours + free };
    }
}

/// Decides how fast a nice copy may send.
pub(super) struct Pacer {
    /// The part of its best speed that it keeps, however much others want.
    keeps: f64,
    /// The bandwidth limit, if there is one.
    limit: f64,
    rate: f64,
    trips: Trips,
    arrivals: Arrivals,
    /// How many bytes were sent before the last message but had not arrived with it, and
    /// the least of that lately.
    held: u64,
    held_lately: Lately<u64>,
    /// It has not slowed down yet.
    is_fresh: bool,
    /// When the line or the interface seemed to be full for the first time, and since when the
    /// line does now.
    first_full_at: Option<Time>,
    full_since: Option<Time>,
    /// When it was full last, and whether others have had a part of it since the copy had
    /// all.
    full_at: Time,
    beside_others: bool,
    /// If it looks for more: from which rate, how much more that was at first, and how many times
    /// it has doubled that.
    looks: Option<(f64, f64, f64)>,
    steered_at: Time,
    port: Port,
}

impl Pacer {
    pub(super) fn new(nice: u8, limit: Option<u64>) -> Self {
        Self {
            keeps: f64::from(100 - nice) / 100.0,
            limit: limit.map_or(f64::INFINITY, |limit| limit as f64),
            rate: START as f64,
            trips: Trips::default(),
            arrivals: Arrivals::default(),
            held: 0,
            held_lately: Lately::default(),
            is_fresh: true,
            first_full_at: None,
            full_since: None,
            full_at: 0,
            beside_others: false,
            looks: None,
            steered_at: 0,
            port: Port::new(),
        }
    }

    /// The interface from which the data comes can send so many bytes a second and shows
    /// this, if it shows anything.
    pub(super) fn port_shows(&mut self, shown: Option<(u64, Look)>) {
        match shown {
            Some((speed, look)) => (self.port.speed, self.port.look) = (speed as f64, Some(look)),
            None => self.port.forget(),
        }
    }

    /// From now on, messages do not wait behind the copy's own data any more. That may have looked
    /// as if others were there all the time. The shortest trips still count, since what others
    /// have queueing now would pass for a part of the way.
    pub(super) fn start_over(&mut self) {
        let trips = &mut self.trips;
        (trips.recent, trips.arrived_at, trips.elsewhere) = (VecDeque::new(), 0, 0);
        if self.arrivals.best < SLOW {
            (self.is_fresh, self.beside_others) = (true, false);
            (self.first_full_at, self.full_since, self.looks) = (None, None, None);
        }
    }

    /// How long after one question to ask the next.
    pub(super) fn interval(&self) -> Time {
        (self.trips.usual() / 4).clamp(*INTERVALS.start(), *INTERVALS.end())
    }

    /// An answer came (`Trips::add`). `arrived` counts the copy's bytes at their end,
    /// and `sent` those that had been sent when the message left that arrived with them.
    /// Returns the rate from now on.
    pub(super) fn answered(
        &mut self,
        now: Time,
        at: Time,
        way: i64,
        other: i64,
        sent: u64,
        arrived: u64,
    ) -> u64 {
        self.held = sent.saturating_sub(arrived);
        let full = self.trips.add(now, at, way, other);
        self.steer(now, full, arrived)
    }

    /// No answer has come for so long. If something has to be queueing by now, returns
    /// the rate from now on.
    pub(super) fn unanswered(&mut self, now: Time, waiting: Time, arrived: u64) -> Option<u64> {
        let usual = self.trips.shortest?;
        let queue = waiting.saturating_sub(usual + self.trips.elsewhere);
        let full = queue as f64 / self.trips.full_queue();
        (queue > 4 * usual + NO_ANSWER).then(|| self.steer(now, full, arrived))
    }

    /// The queue is so many times as long as means that the line is full.
    fn steer(&mut self, now: Time, full: f64, arrived: u64) -> u64 {
        let round_trip = self.trips.usual();
        self.arrivals.add(now, arrived, round_trip, self.rate);
        let share = self.arrivals.share();
        // What a lost connection had never arrives.
        let under_way = self.held - self.held_lately.add(now, self.held, MEMORY, u64::min);
        let is_idle = under_way == 0 && self.arrivals.speed(round_trip) == 0.0;
        if is_idle {
            // It has nothing to send, so nothing shows how fast it can be, or whether it
            // would be too fast.
            if let Some(first) = &mut self.first_full_at {
                *first += now - self.steered_at;
            }
        }
        let reading = self.port.read();
        if full >= 1.0 || reading.is_some_and(|(all, _)| self.port.is_full(all)) {
            self.first_full_at.get_or_insert(now);
        }
        if let Some((all, ours)) = reading.filter(|_| !self.is_learning(now)) {
            self.port.steer(now, all, ours, self.rate);
        }
        if full < 1.0 {
            self.full_since = None;
            self.speed_up(now, is_idle);
        } else if self.is_learning(now) {
            self.speed_up(now, is_idle);
        } else if !self.is_new(now, share) {
            self.slow_down(now, full, share);
        }
        // After a loss, one round trip's data waits in any case.
        let bearable = (round_trip + RECENT) as f64 / SECOND as f64;
        if under_way as f64 > share.max(START as f64) * bearable {
            // The transport has much that it could not send yet. All of that has to go before
            // sending less has an effect.
            self.rate = self.rate.min(share.max(START as f64));
        }
        self.steered_at = now;
        let least = self.arrivals.best * self.keeps.max(LEAST_PART);
        self.rate = self.rate.min(self.port.most);
        self.rate = self.rate.max(least.max(LEAST)).min(self.limit);
        self.rate as u64
    }

    /// Whether it still has to see how fast it can be. That goes on for some time after there
    /// was no room for more.
    fn is_learning(&self, now: Time) -> bool {
        let learns = LEARNS.max(LEARNING_TRIPS * self.trips.usual());
        let learns = (self.keeps * learns as f64) as Time;
        let has_learned = self
            .first_full_at
            .is_some_and(|first| now >= first + learns);
        self.is_fresh && self.keeps > LEAST_PART && !has_learned
    }

    /// Whether its connections may still be so new that packets wait for them, and not
    /// for the line.
    fn is_new(&mut self, now: Time, share: f64) -> bool {
        let since = *self.full_since.get_or_insert(now);
        let until = since + NEW.max(3 * self.trips.usual());
        self.is_fresh && share < SLOW && now < until
    }

    /// The line is full.
    fn slow_down(&mut self, now: Time, full: f64, share: f64) {
        self.is_fresh = false;
        self.looks = None;
        self.full_at = now;
        let line = self.arrivals.line.max(share);
        self.beside_others |= share < WHOLE * line;
        let less = (full - 1.0).powi(2) / 32.0 * line;
        self.rate = self.rate.min((share - less).max(0.5 * share));
    }

    /// There is room on the line.
    fn speed_up(&mut self, now: Time, is_idle: bool) {
        let round_trip = self.trips.usual();
        let seen = (now - self.steered_at).min(BLIND) as f64;
        // What came of the last time shows only by then.
        let shows = self.is_fresh || now >= self.full_at + round_trip;
        let back = WHOLE * self.arrivals.line;
        if self.beside_others {
            if shows {
                // It notices so much later that the line is full. By then the queue is to
                // be about twice as long as means that.
                let notices = (round_trip + 100 * MILLISECOND) as f64;
                let part = 4.0 * self.trips.full_queue() / notices * (seen / notices).min(1.0);
                self.rate += part * self.arrivals.line;
                self.beside_others = self.rate < back;
            }
            return;
        }
        self.rate = self.rate.max(back);
        // What it sends after a pause goes as fast as before.
        if shows && !is_idle {
            let (doubling, first) = if self.is_fresh {
                // Where delays scatter, it takes longer to notice others.
                let takes = RECENT.max(self.trips.takes / 2);
                (round_trip + takes, (0.0, START as f64, 0.0))
            } else {
                let more = (MORE * self.arrivals.line).max(START as f64 / 8.0);
                (DOUBLING.max(4 * round_trip), (self.rate, more, 0.0))
            };
            if let Some((.., doubled)) = &mut self.looks {
                *doubled += seen / doubling as f64;
            }
            let (from, more, doubled) = *self.looks.get_or_insert(first);
            let more = more * doubled.exp2();
            // Not far beyond what it can use. But it may have had nothing to send for a
            // moment.
            let speed = self.arrivals.speed(round_trip).max(self.arrivals.share());
            let most = 2.0 * speed.max(START as f64);
            self.rate = (from.max(back) + more).min(most.max(back));
        }
    }
}

#[cfg(test)]
mod tests;
