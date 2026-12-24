//! More requests at once before the first ones are done.
//!
//! Whether more of them pay shows from how much a whole round of them moved. A copy of a
//! few seconds may be nearly over by then. But connections that share a full path mostly
//! differ from each other, since some lose more than others. If all of them move about as
//! much, and go on so, each is probably limited by itself: by the service, or by how much
//! may be under way on it. Then what a round of them will move shows after a few round trips.
use super::*;

/// At least so many connections tell, and this share of all that there may be. So they are not
/// only those that did before the limit doubled. If each request in flight moved as much, that
/// would be this share of what all move together. Others may be done before they can tell.
const TELLING: usize = 8;
const SHARE: f64 = 5.0 / 8.0;
const EXPLAINS: f64 = 0.75;
/// The speeds of four fifths of them lie within this share of the one in the middle. That
/// share more or less is what one gained from one half of the time to the other.
const EVEN: f64 = 0.25;
const STEADY: f64 = 0.15;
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
    /// How much each connection moves in a second, if that is about as much for all of them,
    /// and goes on so.
    fn alike(&self, now: Instant, span: f64, limit: usize) -> Option<f64> {
        let steady = |flying: &Arc<Flying>| flying.progress.lock().unwrap().steady(now, span);
        let all: Vec<_> = self.flights.values().filter_map(steady).collect();
        if all.len() < TELLING || (all.len() as f64) < SHARE * limit as f64 {
            return None;
        }
        let (mut speeds, mut gains): (Vec<_>, Vec<_>) = all.into_iter().unzip();
        speeds.sort_unstable_by(f64::total_cmp);
        gains.sort_unstable_by(f64::total_cmp);
        let at = |all: &[f64], tenths: usize| all[all.len() * tenths / 10];
        let speed = at(&speeds, 5);
        let even = at(&speeds, 9) - at(&speeds, 1) <= EVEN * speed;
        let steady = (at(&gains, 5) - 1.0).abs() <= STEADY;
        (even && steady).then_some(speed)
    }
    /// What the window would measure if the requests in flight go on as they do, if that shows
    /// already, and the copy goes on for long enough. A round trip takes `round` seconds,
    /// `left` bytes are not there yet, and so many slots are in use and all.
    fn foresees(
        &self,
        now: Instant,
        round: f64,
        left: u64,
        (active, limit): (usize, usize),
    ) -> Option<Sample> {
        let speed = self.alike(now, SPAN.max(ROUNDS * round), limit)?;
        let (mut came, mut size) = (0, 0);
        for flying in self.flights.values() {
            came += flying.progress.lock().unwrap().bytes;
            size += flying.size;
        }
        let flights = self.flights.len() as f64;
        if flights * speed < EXPLAINS * self.speed {
            return None;
        }
        let lasts = left.saturating_sub(came) as f64 / (flights * speed);
        let rises = (speed * round / (FIRST * PACKET)).max(1.0).log2();
        if lasts <= LASTS * round * (CONNECT + rises) {
            return None;
        }
        let size = size as f64 / flights;
        let wait = median(&self.waits).unwrap_or(2.0 * round);
        let time = (wait + size / speed) / (size + REQUEST_CREDIT as f64);
        let in_flight = active as f64;
        Some(Sample {
            in_flight,
            time,
            rate: in_flight / time,
        })
    }
}

impl Budget {
    /// Allow twice as many requests if each connection is limited by itself, as soon as that
    /// shows.
    pub(super) fn grow_early(
        &self,
        state: &mut MutexGuard<'_, State>,
        now: Instant,
        round: f64,
        left: u64,
    ) {
        if state.relief.ending || !state.doubles() {
            return;
        }
        let (before, slots) = (state.limit, (state.active, state.limit));
        let sample = state.relief.foresees(now, round, left, slots);
        if sample.is_some_and(|sample| state.raise(sample, now)) {
            self.publish(state, before, now);
            crate::s3::diagnostics::record(serde_json::json!({
                "phase": "request_limit_raised", "before": before, "after": state.limit,
            }));
        }
    }
}
