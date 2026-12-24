//! More requests at once before the first ones are done.
//!
//! Whether more of them pay shows from how much a whole round of them moved. A copy of a
//! few seconds may be nearly over by then. But connections that share a full path mostly
//! differ from each other, since some lose more than others. If all of them move about as
//! much, and go on so, each is probably limited by itself: by the service, or by how much
//! may be under way on it. Then what a round of them will move shows after a few round trips.
use super::*;

/// At least so many connections tell, and this share of all that there may be. So they are not
/// only those that did before the limit doubled.
const TELLING: usize = 8;
const SHARE: f64 = 5.0 / 8.0;
/// What all move together is at least this share of what follows from that, and the other way
/// round. Others may be done before they can tell, or wait for the service or the disk.
const FITS: f64 = 0.75;
/// The speeds of four fifths of them lie within this share of the one in the middle. That
/// share more or less is what one gained from one half of the time to the other.
const EVEN: f64 = 0.25;
const STEADY: f64 = 0.15;
/// What nobody has asked for yet must last for so many times what a new connection takes to
/// come up to speed.
const LASTS: f64 = 1.5;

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
    /// What the window would measure if the requests in flight go on as they do, and how long
    /// each would take. `None` if that does not show yet, or if too few of the `left` bytes
    /// are still to be asked for. A round trip takes `round` seconds, and so many slots are in
    /// use and all.
    fn foresees(
        &self,
        now: Instant,
        round: f64,
        left: u64,
        (active, limit): (usize, usize),
    ) -> Option<(Sample, Duration)> {
        let speed = self.alike(now, SPAN.max(ROUNDS * round), limit)?;
        let (mut asked, mut size, mut waits) = (0, 0, VecDeque::new());
        for flying in self.flights.values() {
            asked += flying.range;
            size += flying.size;
            let began = flying.progress.lock().unwrap().began;
            let wait = began.map(|began| began.saturating_duration_since(flying.sent));
            waits.extend(wait.map(|wait| (1.0, wait.as_secs_f64())));
        }
        let (in_flight, flights) = (active as f64, self.flights.len() as f64);
        let size = size as f64 / flights;
        // None may have ended yet.
        let wait = median(&self.waits).or_else(|| median(&waits))?;
        let takes = wait + size / speed;
        let fits =
            in_flight * speed >= FITS * self.speed && self.speed >= FITS * in_flight * size / takes;
        let unasked = left.saturating_sub(asked) as f64 / (in_flight * speed);
        if !fits || unasked <= LASTS * round * (CONNECT + rises(speed, round)) {
            return None;
        }
        let time = takes / (size + REQUEST_CREDIT as f64);
        let sample = Sample {
            in_flight,
            time,
            rate: in_flight / time,
        };
        Some((sample, Duration::from_secs_f64(takes)))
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
        if !state.doubles() {
            return;
        }
        let (before, slots) = (state.limit, (state.active, state.limit));
        let foreseen = state.relief.foresees(now, round, left, slots);
        if foreseen.is_some_and(|(sample, response)| state.raise(sample, response, now)) {
            self.publish(state, before, now);
            crate::s3::diagnostics::record(serde_json::json!({
                "phase": "request_limit_raised", "before": before, "after": state.limit,
            }));
        }
    }
}
