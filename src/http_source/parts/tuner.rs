//! How many connections to use, from how fast the file arrives.
use super::{HOLD, LEAST, MOST};
use std::time::{Duration, Instant};

/// The connections to begin with, as far as the file is large enough. If the
/// server limits each of them, a few would take long to find that out. If one
/// fills the link, the others do little harm: they ask for little until their
/// speed is known, and the first goes on past them.
const START: usize = 8;
/// Those for a server that is far away. Each connection takes seconds to get
/// up to speed there, and so does finding out that more of them pay.
const START_FAR: usize = 16;
/// How long a new connection to such a server takes to be answered. That is
/// about three round trips over HTTPS, and two over HTTP.
const FAR: Duration = Duration::from_millis(100);
/// The shortest time to measure with `MANY` connections. Each of them is seen
/// to bring something only about once in that time, so that the speed of a few
/// takes longer to tell.
const WINDOW: Duration = Duration::from_millis(100);
const MANY: usize = 8;
/// How long to go on with one connection before another is tried again.
const AGAIN: Duration = Duration::from_secs(3);
/// The share of their fair speed that further connections have to add. When
/// something else holds the download back, they add nothing.
const PAYING: f64 = 0.25;

#[derive(Debug)]
pub(super) struct Tuner {
    size: u64,
    limit: usize,
    /// The connections that a file of this size can keep busy.
    worth: usize,
    /// How long a new connection takes to be answered.
    setup: Duration,
    /// When the current number has taken effect.
    settled: Instant,
    /// When the measurement began, and what was done by then.
    began: Option<(Instant, u64)>,
    /// The number before the last increase, and its speed.
    before: Option<(usize, f64)>,
    /// The increase has had one measurement that did not justify it.
    doubted: bool,
    held: Option<Instant>,
}

impl Tuner {
    pub fn new(size: u64, setup: Duration, now: Instant) -> Self {
        let worth = (size / LEAST).clamp(1, MOST as u64) as usize;
        let start = if setup >= FAR { START_FAR } else { START };
        Self {
            size,
            limit: start.min(worth),
            worth,
            setup,
            settled: now + setup,
            began: None,
            before: None,
            doubted: false,
            held: None,
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// So many connections seem to be enough. Where that is one, another is
    /// tried after a while, and then for long only if it paid. The first look
    /// was short, and a server can treat the beginning of a download otherwise.
    pub fn lower(&mut self, limit: usize, now: Instant) {
        if limit < self.limit {
            self.limit = limit;
            self.before = None;
            self.held = (limit == 1).then(|| now + AGAIN);
            self.settle(now);
        }
    }

    /// More connections than that are still at work, so there is nothing to
    /// measure yet.
    pub fn postpone(&mut self, now: Instant) {
        self.settle(now);
    }

    fn window(&self) -> Duration {
        let few = (MANY / self.limit).max(1) as u32;
        (WINDOW * few).max(self.setup * 3 / 2)
    }

    /// How long nothing will be decided.
    pub fn pause(&self, now: Instant) -> Duration {
        let next = match self.began {
            Some((began, _)) => began + self.window(),
            None => self.settled,
        };
        next.saturating_duration_since(now)
            .max(Duration::from_millis(1))
    }

    /// The number of connections to use from now on, of which the server
    /// allows `most`, once `done` bytes are written.
    pub fn observe(&mut self, done: u64, most: usize, now: Instant) -> usize {
        if self.limit > most {
            self.limit = most;
            self.before = None;
            self.settle(now);
        }
        if now < self.settled {
            return self.limit;
        }
        let (began, base) = *self.began.get_or_insert((now, done));
        let elapsed = now - began;
        if elapsed >= self.window() {
            self.began = Some((now, done));
            let speed = (done - base) as f64 / elapsed.as_secs_f64();
            self.judge(speed, self.size - done, most, now);
        }
        self.limit
    }

    fn judge(&mut self, speed: f64, left: u64, most: usize, now: Instant) {
        if speed <= 0.0 {
            // Nothing arrives at all, whatever the number.
            return;
        }
        if let Some((fewer, slower)) = self.before {
            let added = self.limit as f64 / fewer as f64 - 1.0;
            if speed < slower * (1.0 + PAYING * added) {
                // New connections start slowly. They get a second chance.
                if !std::mem::replace(&mut self.doubted, true) {
                    return;
                }
                self.limit = fewer;
                self.before = None;
                self.held = Some(now + HOLD);
                return self.settle(now);
            }
            self.before = None;
        }
        let more = (self.limit * 2).min(self.worth).min(most);
        // They have to earn back the time that they take to get up to speed,
        // and to be judged before the last ones finish and the speed falls.
        let time = (self.setup * 12).max(self.window() * 3);
        let soon = left as f64 <= speed * time.as_secs_f64();
        if more > self.limit && !soon && self.held.is_none_or(|held| now >= held) {
            self.before = Some((self.limit, speed));
            self.limit = more;
            self.settle(now);
        }
    }

    fn settle(&mut self, now: Instant) {
        self.doubted = false;
        self.began = None;
        self.settled = now + self.setup * 3 / 2;
    }
}
