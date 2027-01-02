//! Whether small downloads wait for the service only, and not in line.
//!
//! Twice as many at once then take half the time. That holds until they have to wait for each
//! other: for the line, for the service or for this machine. Waiting in line shows in how long
//! they take. Some are always among the first in line, so the time that the quickest tenth takes
//! is about what the service needs. If half of them take not much longer, nobody waits long.
//!
//! The first ones tell this, too, though their connections are new. Certificates are about as
//! large as a tiny file, and on a slow line they come one after another. Over 50 Mbit/s, half of
//! the first 256 took 1.5 times as long as the quickest tenth, and over 1 Gbit/s 1.2 times.
//!
//! A fast line shows nothing of the kind until it is full, and then loses packets. So there is
//! also a limit to what so many would move.
use std::time::Duration;

/// How many times as long half of them may take.
const LONGER: f64 = 1.33;
/// The bytes per second that they may move then, which is most of what a path of 10 Gbit/s does.
const MOST: f64 = 1e9;
/// The seconds that a processor is busy with one more connection, and how many times as long
/// it has to save. Connections that open at once also lose more packets.
const OPENING: f64 = 0.0014;
const PAYS: f64 = 2.0;

#[derive(Default)]
pub(super) struct Unqueued {
    /// How long those took that have been answered in this window, in seconds.
    took: Vec<f32>,
    bytes: u64,
    /// What the quickest tenth of a window took at most, in the best one.
    quick: Option<f64>,
}
impl Unqueued {
    pub fn answered(&mut self, bytes: u64, took: Duration) {
        self.took.push(took.as_secs_f32());
        self.bytes += bytes;
    }
    /// At the end of a window, whether twice as many as `limit` pay with so many `processors`, if
    /// so many files are `left`, or an unknown number.
    pub fn doubles(&mut self, limit: usize, left: Option<u64>, processors: usize) -> bool {
        let (mut took, bytes) = (
            std::mem::take(&mut self.took),
            std::mem::take(&mut self.bytes),
        );
        if took.is_empty() {
            return false;
        }
        took.sort_unstable_by(f32::total_cmp);
        let part = |parts: usize| f64::from(took[(took.len() - 1) / parts]);
        let (usual, limit) = (part(2), limit as f64);
        let quick = self.quick.map_or(part(10), |quick| quick.min(part(10)));
        self.quick = Some(quick);
        let each = bytes as f64 / took.len() as f64;
        let fits = 2.0 * limit * each <= MOST * usual;
        let pays = left.is_none_or(|left| {
            let saves = left as f64 * usual / (2.0 * limit);
            saves >= PAYS * limit * OPENING / processors as f64
        });
        usual <= LONGER * quick && fits && pays
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers to 256 requests at once for `bytes` each, of which the first takes so many
    /// milliseconds and the last so many.
    fn window(unqueued: &mut Unqueued, bytes: u64, (first, last): (f64, f64)) {
        for i in 0..256 {
            let took = first + (last - first) * f64::from(i) / 255.0;
            unqueued.answered(bytes, Duration::from_secs_f64(took / 1000.0));
        }
    }
    const FAST: (f64, f64) = (68.0, 100.0);

    #[test]
    fn doubles_while_nobody_waits_in_line() {
        let mut unqueued = Unqueued::default();
        window(&mut unqueued, 4096, FAST);
        assert!(unqueued.doubles(256, None, 8));
        // Each window counts for itself.
        assert!(!unqueued.doubles(256, None, 8));
        // Over a slow line, they come one after another.
        window(&mut unqueued, 4096, (140.0, 350.0));
        assert!(!unqueued.doubles(256, None, 8));
        // All wait about as long once the line is full, but longer than the first ones.
        window(&mut unqueued, 4096, (130.0, 160.0));
        assert!(!unqueued.doubles(256, None, 8));
    }

    #[test]
    fn more_connections_have_to_pay() {
        let doubles = |limit, left, processors, times| {
            let mut unqueued = Unqueued::default();
            window(&mut unqueued, 4096, times);
            unqueued.doubles(limit, Some(left), processors)
        };
        // A service that takes its time.
        assert!(doubles(256, 1_700, 8, FAST));
        assert!(!doubles(512, 1_200, 8, FAST));
        assert!(doubles(512, 5_000, 8, FAST));
        assert!(!doubles(1024, 4_000, 8, FAST));
        // With fewer processors, opening connections takes longer.
        assert!(!doubles(512, 5_000, 2, FAST));
        // One that answers sooner.
        let soon = (25.0, 35.0);
        assert!(doubles(256, 5_700, 8, soon));
        assert!(!doubles(512, 4_400, 8, soon));
    }

    #[test]
    fn leaves_room_on_a_fast_path() {
        let doubles = |bytes, times| {
            let mut unqueued = Unqueued::default();
            window(&mut unqueued, bytes, times);
            unqueued.doubles(256, None, 8)
        };
        let soon = (25.0, 35.0);
        assert!(doubles(50 << 10, soon));
        assert!(!doubles(100 << 10, soon));
        assert!(doubles(100 << 10, FAST));
    }
}
