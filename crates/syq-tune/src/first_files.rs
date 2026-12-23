//! Scores from the first files that every worker delivers.
//!
//! An ordinary score takes 2.5 seconds, because workers can hold many small
//! files before they deliver any. From slow storage they deliver a few at a
//! time (`WorkSource::slow_reads`), and two files for each worker show how
//! fast a count is. A search can then end within about a second, while a copy
//! of a few thousand files still has work left. Its scores are rough, so more
//! workers have to be clearly faster to stay, and trials double or halve the
//! count where they can. Once one fails, ordinary scores take over. Storage can
//! have paused just then, or change later, so the search repeats now and then,
//! and as soon as a score is far lower than before.

use super::*;

/// How often to look for delivered files during a search.
pub(super) const POLL: Duration = Duration::from_millis(10);
/// What makes a score: so many files for each worker, and at least so many
/// files and seconds. A read can be slow just once on fast storage.
const FOR_EACH_WORKER: u64 = 2;
const AT_LEAST: u64 = 32;
const SHORTEST: f64 = 0.05;
/// Files that a score takes even if it ends early.
const EARLY: u64 = 8;
/// More workers have to be so many times as fast.
pub(super) const GAIN: f64 = 1.2;
/// A trial slower than this share of the count before it ends early, after so
/// many seconds and at least as long as that count took for so many files.
pub(super) const LOSS: f64 = 0.7;
const PATIENCE: f64 = 0.2;
const PATIENCE_FILES: f64 = 3.0;
/// A trial needs so many seconds of work left at the last score.
const WORK_LEFT: f64 = 0.5;
/// Search again when a copy is so many times as old. When a copy settled
/// quickly below the maximum, cap the first recheck wait so mid-copy capacity
/// increases do not wait for `AGAIN` times age; once confirmed unchanged, or
/// once the copy is already older, return to `AGAIN` times age.
const AGAIN: u32 = 4;
const RECHECK_CAP: Duration = Duration::from_secs(6);
const RECHECK_CAP_MAX_AGE: Duration = Duration::from_secs(15);
/// Reads are still slow if one was so shortly ago.
const LATELY: Duration = Duration::from_millis(250);

pub(super) fn next_search(age: Duration, unchanged: bool, at_max: bool) -> Duration {
    let scaled = age.saturating_mul(AGAIN);
    if at_max || unchanged || age > RECHECK_CAP_MAX_AGE {
        return scaled;
    }
    scaled.min(age.saturating_add(RECHECK_CAP))
}

pub(super) fn still_slow(now: Instant, slow: SlowReads) -> bool {
    slow_within(now, slow, LATELY)
}

pub(super) fn slow_within(now: Instant, slow: SlowReads, time: Duration) -> bool {
    now.saturating_duration_since(slow.until) <= time
}

/// What the active workers have delivered since they became active.
pub(super) struct FirstFiles {
    since: Instant,
    /// Bytes and files delivered before.
    before: (u64, u64),
    /// Whether `before` was recorded after all parked workers finished draining.
    settled: bool,
    /// The rate that a trial has to beat, and the seconds that a worker took
    /// for a file then.
    last: Option<(f64, f64)>,
}

#[derive(Debug)]
pub(super) struct Delivered {
    pub rate: f64,
    pub seconds: f64,
    pub bytes: u64,
    pub files: u64,
}

impl Delivered {
    /// The same files, had they arrived at this rate.
    pub fn at(self, rate: f64) -> Self {
        Self {
            rate,
            seconds: self.seconds * self.rate / rate,
            ..self
        }
    }

    pub fn speed(&self) -> history::Speed {
        history::Speed {
            bytes: self.bytes as f64 / self.seconds,
            files: self.files as f64 / self.seconds,
        }
    }
}

impl FirstFiles {
    pub fn new(since: Instant, before: (u64, u64)) -> Self {
        Self {
            since,
            before,
            settled: true,
            last: None,
        }
    }

    pub fn restart(&mut self, now: Instant, delivered: (u64, u64)) {
        (self.since, self.before) = (now, delivered);
    }

    /// Record that parked workers are still draining, so the next tick where
    /// `measurement_ready` becomes true must anchor a fresh baseline after
    /// their final deliveries rather than counting them toward the new count.
    pub fn draining(&mut self, now: Instant, delivered: (u64, u64)) {
        self.settled = false;
        self.restart(now, delivered);
    }

    /// Ensure `before` was taken after draining ended. Returns false on the
    /// anchor tick so scoring starts cleanly on the following poll.
    pub fn ensure_settled(&mut self, now: Instant, delivered: (u64, u64)) -> bool {
        if self.settled {
            return true;
        }
        self.settled = true;
        self.restart(now, delivered);
        false
    }

    pub fn is_settled(&self) -> bool {
        self.settled
    }

    pub fn so_far(&self, now: Instant, delivered: (u64, u64)) -> Delivered {
        let seconds = now.saturating_duration_since(self.since).as_secs_f64();
        Delivered {
            rate: activity_rate(self.before, delivered, seconds)
                .filter(|rate| rate.is_finite())
                .unwrap_or(0.0),
            seconds,
            bytes: delivered.0.saturating_sub(self.before.0),
            files: delivered.1.saturating_sub(self.before.1),
        }
    }

    /// What a start with more than so many workers has to beat, once they
    /// delivered enough to tell: a file for each.
    pub fn before_start(
        &self,
        now: Instant,
        delivered: (u64, u64),
        workers: usize,
    ) -> Option<Delivered> {
        let score = self.so_far(now, delivered);
        (score.files >= workers as u64 && score.seconds >= SHORTEST).then_some(score)
    }

    /// The score of so many workers, once there is enough to tell, or once
    /// what they delivered is `hopeless`.
    pub fn score(
        &mut self,
        now: Instant,
        delivered: (u64, u64),
        workers: usize,
        hopeless: impl Fn(&Delivered) -> bool,
    ) -> Option<Delivered> {
        let score = self.so_far(now, delivered);
        let per_file = self.last.map_or(0.0, |(_, per_file)| per_file);
        let enough = score.files >= AT_LEAST.max(FOR_EACH_WORKER * workers as u64)
            && score.seconds >= SHORTEST;
        let early =
            score.files >= EARLY && score.seconds >= PATIENCE.max(PATIENCE_FILES * per_file);
        if !(enough || early && hopeless(&score)) {
            return None;
        }
        self.restart(now, delivered);
        Some(score)
    }

    /// A count with this score is what the next trial has to beat.
    pub fn rated(&mut self, workers: usize, score: &Delivered) {
        let per_file = workers as f64 * score.seconds / score.files.max(1) as f64;
        self.last = Some((score.rate, per_file));
    }

    /// The activity that has to remain for a trial.
    pub fn work_left(&self) -> u64 {
        self.last
            .map_or(0, |(rate, _)| (rate * WORK_LEFT).ceil() as u64)
    }
}
