//! More requests at once before the first ones are done.
//!
//! Whether more of them pay shows from how much a whole round of them moved. A copy of a
//! few seconds may be nearly over by then. But connections that share a full path differ
//! from each other, since some lose more than others. As long as all of them move about as
//! much, and go on so, each is limited by itself: by the service, or by how much may be
//! under way on it. Then twice as many move twice as much.
use super::*;

/// At least so many connections tell, and half of those in flight.
const TELLING: usize = 8;
/// The speeds of four fifths of them lie within this share of the one in the middle. That
/// share more or less is what one gained from one half of the time to the other.
const EVEN: f64 = 0.25;
const STEADY: f64 = 0.15;
/// There may be yet more if each still moves this share of what it did before.
const HOLDS: f64 = 0.8;
/// The copy must go on for so many times what a new connection takes to come up to speed.
/// It may have so many packets under way at first.
const LASTS: f64 = 1.5;
const FIRST: f64 = 10.0;

impl Progress {
    /// How much the request moved in each of the last `span` seconds, and how many times as
    /// much in the second half as in the first.
    fn steady(&self, now: Instant, span: f64) -> Option<(f64, f64)> {
        let (took, first) = (self.took(now)?, *self.marks.front()?);
        let before = |mark: &&(f64, u64)| mark.0 + span / 2.0 <= took;
        let half = *self.marks.iter().rev().find(before)?;
        if first.0 + span > took || half.0 <= first.0 {
            return None;
        }
        let between = |a: (f64, u64), b: (f64, u64)| (b.1 - a.1) as f64 / (b.0 - a.0);
        let here = (took, self.bytes);
        let gained = between(half, here) / between(first, half).max(1.0);
        Some((between(first, here), gained))
    }
}
impl Relief {
    /// How much each connection moves in a second, if that is about as much and goes on so.
    fn alike(&self, now: Instant, span: f64) -> Option<f64> {
        let (mut speeds, mut gains) = (Vec::new(), Vec::new());
        // Those that were sent since the limit was last doubled, and how many of them tell.
        let (mut new, mut tell) = (0, 0);
        for flying in self.flights.values() {
            let late = self.grew.is_some_and(|(grew, _)| flying.sent > grew);
            new += usize::from(late);
            let progress = flying.progress.lock().unwrap();
            let Some((speed, gained)) = progress.steady(now, span) else {
                continue;
            };
            tell += usize::from(late);
            speeds.push(speed);
            gains.push(gained);
        }
        if speeds.len() < TELLING.max(self.flights.len() / 2) || tell < new.div_ceil(2) {
            return None;
        }
        speeds.sort_unstable_by(f64::total_cmp);
        gains.sort_unstable_by(f64::total_cmp);
        let at = |all: &[f64], tenths: usize| all[all.len() * tenths / 10];
        let speed = at(&speeds, 5);
        let even = at(&speeds, 9) - at(&speeds, 1) <= EVEN * speed;
        let steady = (at(&gains, 5) - 1.0).abs() <= STEADY;
        (even && steady).then_some(speed)
    }
    /// The speed of each connection and what a request moves in a second with its wait, if twice
    /// as many of them would move twice as much for long enough. `left` bytes are not there yet.
    fn grows(&self, now: Instant, round: f64, left: u64) -> Option<(f64, f64)> {
        if self.ending {
            return None;
        }
        let speed = self.alike(now, SPAN.max(ROUNDS * round))?;
        let holds = self.grew.is_none_or(|(_, before)| speed >= HOLDS * before);
        let (mut came, mut size) = (0, 0);
        for flying in self.flights.values() {
            came += flying.progress.lock().unwrap().bytes;
            size += flying.size;
        }
        let flights = self.flights.len() as f64;
        let lasts = left.saturating_sub(came) as f64 / (flights * speed);
        let rises = (speed * round / (FIRST * PACKET)).max(1.0).log2();
        let size = size as f64 / flights;
        let wait = median(&self.waits).unwrap_or(2.0 * round);
        (holds && lasts > LASTS * round * (CONNECT + rises))
            .then(|| (speed, size / (wait + size / speed)))
    }
}

impl Budget {
    /// Allow twice as many requests if each connection is limited by itself. A round trip takes
    /// `round` seconds, and the copy still has `left` bytes to move.
    pub(super) fn grow_early(
        &self,
        state: &mut MutexGuard<'_, State>,
        now: Instant,
        round: f64,
        left: u64,
    ) {
        let Some((speed, each)) = state.relief.grows(now, round, left) else {
            return;
        };
        let before = state.limit;
        let after = state.doubled(each);
        if after > before {
            state.relief.grew = Some((now, speed));
            state.changed(after, now);
            self.publish(state, before, now);
            crate::s3::diagnostics::record(serde_json::json!({
                "phase": "request_limit_doubled", "before": before, "after": after,
                "bytes_per_second": speed,
            }));
        }
    }
}
