//! When a further SSH login may start to carry data.
//!
//! A new TCP connection doubles its speed with every round trip, until data is
//! lost or, on Linux, until round trips take longer. If other connections fill
//! the line just then, the second comes at once, and the new one stays slow for
//! seconds. Meanwhile `ssh` holds megabytes for it that nobody can take back, and
//! a worker may have given it a whole file. A copy then ended up to twice as late
//! with another login as without.
//!
//! So a login waits until those that carry data have had the time to reach their
//! full speed, and then until small requests on it take about as long as one did
//! when the line was empty. If that does not happen, the line is full, and another
//! login would not make the copy faster. The other workers go on meanwhile. Logins
//! that are ready together also become fast together, so these do not wait. Nor
//! do they for smaller files: with these, a slow login gets less to do.

use super::*;
use std::time::{Duration, Instant};

/// Round trips that a connection takes to reach its full speed, from ten packets
/// to four megabytes, and until its first burst is over.
const RAMP: u32 = 10;
/// When a file ends, a full line can be empty for up to three round trips. So
/// many requests in a row have to take no longer than on an empty line then, or
/// else one.
const QUIET: usize = 4;
/// So many are looked at together if some take longer.
const RECENT: usize = 8;
/// Linux looks for round trips that take longer than the shortest by an eighth,
/// or by this much.
const LONGER: (Duration, Duration) = (Duration::from_millis(4), Duration::from_millis(16));
/// How often to look whether the login is still needed.
const LOOK: Duration = Duration::from_millis(20);
/// On a shorter line, a slow start is soon over.
const NEAR: Duration = Duration::from_millis(2);
/// After this time a login may start anyway if half of the copy is still to come.
/// Then it has the time to become fast, and the line may just have changed.
const LONG: Duration = Duration::from_secs(10);
/// If no data has arrived for this long, others do not fill the line.
const IDLE: Duration = Duration::from_secs(1);
/// Files that are this large on average.
const LARGE: u64 = 4 << 20;

/// The state of the line of a copy over SSH, between this machine and one other.
#[derive(Clone, Copy)]
pub(super) struct QuietLine {
    /// Of the first login before any data.
    round_trip: Duration,
    /// A server that takes longer to answer does not answer any more.
    patience: Duration,
}

impl QuietLine {
    /// None if a login that is ready now, so long after the first, needs no wait.
    pub(super) fn of(round_trip: Duration, after: Duration, progress: &Progress) -> Option<Self> {
        let bytes = progress.bytes_total.load(Relaxed);
        let is_large = bytes / progress.files_total.load(Relaxed).max(1) >= LARGE;
        let waits = round_trip >= NEAR && after >= round_trip && is_large;
        waits.then_some(Self {
            round_trip,
            patience: LONG,
        })
    }

    /// Whether the line has room, by the `recent` round trips, oldest first. If a
    /// file has just `ended`, a few quick ones say little. Those over a full line
    /// all take longer by about the same time. If they differ by as much, the line
    /// is just unsteady.
    fn has_room(&self, recent: &[Duration], ended: bool) -> bool {
        let limit = self.round_trip + (self.round_trip / 8).clamp(LONGER.0, LONGER.1);
        let quiet = if ended { QUIET } else { 1 };
        if recent.len() >= quiet && recent.iter().rev().take(quiet).all(|&time| time <= limit) {
            return true;
        }
        if recent.len() < RECENT {
            return false;
        }
        let mut sorted = recent.to_vec();
        sorted.sort_unstable();
        // A gap on a full line is shorter than this.
        let (low, high) = (sorted[QUIET - 1], sorted[RECENT - 2]);
        low <= limit + (high - low)
    }

    /// Wait on the new `login` until it may carry data, as long as that is
    /// `needed`. False if it is not any more. Then it can still owe a reply.
    pub(super) fn wait(
        &self,
        login: &mut dyn Conn,
        (policy, setups): (crate::hashing::HashPolicy, &crate::conn::WorkerSetups),
        progress: &Progress,
        needed: impl Fn() -> bool,
    ) -> Result<bool> {
        let done = || progress.bytes_done.load(Relaxed);
        let began = Instant::now();
        let mut recent = Vec::with_capacity(RECENT);
        let mut last = (done(), began);
        let files = || progress.files_done.load(Relaxed);
        // Whether one has just ended is not known.
        let mut ended = (files(), Some(began).filter(|_| files() > 0));
        let has_room = loop {
            if !needed() {
                break false;
            }
            let now = Instant::now();
            if done() != last.0 {
                last = (done(), now);
            }
            let is_idle = now - last.1 >= IDLE.max(self.round_trip * RAMP);
            let has_time = done() < progress.bytes_total.load(Relaxed) / 2;
            if is_idle || now - began >= LONG && has_time {
                break true;
            }
            // From when the others can have begun to send.
            let ramp = progress.transfer_started().unwrap_or(now) + self.round_trip * RAMP;
            if now < ramp {
                // This ends early with the copy.
                let _ = setups.sleep((ramp - now).min(LOOK));
                continue;
            }
            // It has this setting already, or gets the same again, and answers
            // at once.
            login.take_timed_round_trip();
            let request = Request::ConfigureHashing(policy);
            let mut time = login.send_timing_ok(request, "configure hashing")?;
            while time.is_none() && needed() {
                if now.elapsed() >= self.patience {
                    // Nor will it end the connection when asked to.
                    login.abandon();
                    bail!("the server does not answer");
                }
                time = login.wait_for_timed_round_trip(LOOK)?;
            }
            let Some(time) = time else {
                break false;
            };
            if recent.len() == RECENT {
                recent.remove(0);
            }
            recent.push(time);
            if files() != ended.0 {
                ended = (files(), Some(Instant::now()));
            }
            let gap = self.round_trip * QUIET as u32;
            let has_ended = ended.1.is_some_and(|at| at.elapsed() < gap);
            if self.has_room(&recent, has_ended) {
                break true;
            }
            // One that answers at once would be asked all the time.
            let _ = setups.sleep(NEAR.saturating_sub(time));
        };
        if debug() {
            crate::output::diagnostic!(
                "syq: a further login waited {:.2}s for a quiet line",
                began.elapsed().as_secs_f64()
            );
        }
        Ok(has_room)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const fn ms(time: u64) -> Duration {
        Duration::from_millis(time)
    }

    const LINE: QuietLine = QuietLine {
        round_trip: ms(30),
        patience: LONG,
    };

    /// Of a copy of ten files of this size.
    fn progress(size: u64) -> std::sync::Arc<Progress> {
        let progress = Progress::new(false, false, None);
        progress.files_total.store(10, Relaxed);
        progress.bytes_total.store(10 * size, Relaxed);
        progress
    }

    #[test]
    fn a_full_line_has_no_room_and_an_unsteady_one_may_have() {
        let room = |times: &[u64], ended| {
            let times: Vec<_> = times.iter().copied().map(ms).collect();
            LINE.has_room(&times, ended)
        };
        assert!(room(&[33], false));
        assert!(room(&[46, 46, 31], false));
        assert!(!room(&[30, 31, 35], false));
        assert!(!room(&[], false));
        // As a file ends.
        let has_room = |times: &[u64]| room(times, true);
        assert!(!has_room(&[]));
        assert!(has_room(&[30, 31, 30, 33]));
        assert!(!has_room(&[30, 31, 30]));
        assert!(!has_room(&[30, 31, 30, 40]));
        assert!(has_room(&[47, 46, 31, 30, 30, 30]));
        // Full, also as a file ends, and as the queue grows.
        assert!(!has_room(&[46, 46, 47, 46, 45, 46, 46, 47]));
        assert!(!has_room(&[46, 46, 30, 30, 30, 46, 46, 47]));
        assert!(!has_room(&[30, 46, 46, 30, 45, 46, 30, 47]));
        assert!(!has_room(&[36, 38, 40, 43, 45, 47, 48, 50]));
        // These take longer now and then, or never as little as the first.
        assert!(has_room(&[30, 48, 36, 41, 33, 55, 39, 44]));
        assert!(has_room(&[36, 48, 38, 41, 39, 55, 39, 44]));
        assert!(!has_room(&[36, 48, 38, 41, 39, 55, 39]));
    }

    #[test]
    fn a_login_waits_for_large_files_on_a_distant_line() {
        let waits = |round_trip: u64, after: u64, size: u64| {
            QuietLine::of(ms(round_trip), ms(after), &progress(size)).is_some()
        };
        assert!(waits(30, 200, LARGE));
        assert!(waits(30, 5000, LARGE));
        // Ready with the first one, not far away, and for smaller files.
        assert!(!waits(30, 0, LARGE));
        assert!(!waits(30, 29, LARGE));
        assert!(!waits(1, 200, LARGE));
        assert!(!waits(30, 200, LARGE - 1));
    }

    /// Takes these times to reply, and then gives no reply, or is lost.
    struct Login<'a> {
        times: std::iter::Copied<std::slice::Iter<'a, u64>>,
        is_lost: bool,
        asked: usize,
        looked: &'a AtomicUsize,
        is_abandoned: bool,
    }

    impl Conn for Login<'_> {
        fn send(&mut self, _request: Request) -> Result<()> {
            unreachable!()
        }
        fn recv(&mut self) -> Result<Response> {
            unreachable!("waited for a reply without a limit")
        }
        fn abandon(&mut self) {
            self.is_abandoned = true;
        }
        fn send_timing_ok(
            &mut self,
            request: Request,
            _what: &'static str,
        ) -> Result<Option<Duration>> {
            assert!(matches!(request, Request::ConfigureHashing(_)));
            self.asked += 1;
            Ok(None)
        }
        fn wait_for_timed_round_trip(&mut self, _most: Duration) -> Result<Option<Duration>> {
            self.looked.fetch_add(1, Relaxed);
            std::thread::sleep(ms(1));
            let time = self.times.next().map(ms);
            ensure!(time.is_some() || !self.is_lost, "lost");
            Ok(time)
        }
        fn scan(
            &mut self,
            _: &[u8],
            _: Option<&RegisteredPath>,
            _: bool,
            _: &[String],
            _: bool,
            _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
            _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
            _: &mut dyn FnMut(crate::proto::ScanWarning),
        ) -> Result<u64> {
            unreachable!()
        }
        fn native_remove(
            &mut self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            _: &[NativeRemoveSelection],
            _: bool,
            _: bool,
            _: usize,
            _: &mut dyn FnMut(Vec<String>) -> Result<()>,
            _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
        ) -> Result<()> {
            unreachable!()
        }
    }

    #[test]
    fn a_wait_ends_with_the_need_for_it() {
        let looked = AtomicUsize::new(0);
        // What comes of it, and how many requests it takes, if the login is needed
        // until it has been looked so often for a reply.
        let wait = |times: &[u64], is_lost: bool, needed: usize, progress: &Progress| {
            looked.store(0, Relaxed);
            let mut login = Login {
                times: times.iter().copied(),
                is_lost,
                asked: 0,
                looked: &looked,
                is_abandoned: false,
            };
            let setups = crate::conn::WorkerSetups::default();
            let with = (Default::default(), &setups);
            let result = LINE.wait(&mut login, with, progress, || looked.load(Relaxed) < needed);
            assert!(!login.is_abandoned);
            (result, login.asked)
        };
        let copy = progress(LARGE);
        // Nobody sends anything yet.
        assert!(matches!(wait(&[30; 4], false, 0, &copy), (Ok(false), 0)));
        copy.begin_transfer();
        std::thread::sleep(ms(30) * RAMP);
        assert!(matches!(wait(&[30; 4], false, 100, &copy), (Ok(true), 1)));
        assert!(matches!(
            wait(&[46, 46, 30], false, 100, &copy),
            (Ok(true), 3)
        ));
        assert!(matches!(wait(&[46; 20], false, 10, &copy), (Ok(false), 10)));
        // It is not needed any more while it owes a reply.
        assert!(matches!(wait(&[46; 3], false, 10, &copy), (Ok(false), 4)));
        assert!(matches!(wait(&[46; 3], true, 100, &copy), (Err(_), 4)));
        // One may have ended just before.
        copy.files_done.store(1, Relaxed);
        assert!(matches!(wait(&[30; 4], false, 100, &copy), (Ok(true), 4)));
        // The others may have stopped.
        let began = Instant::now();
        assert!(matches!(
            wait(&[46; 5000], false, 5000, &copy),
            (Ok(true), _)
        ));
        assert!(began.elapsed() >= IDLE);
    }
    #[test]
    fn a_server_that_does_not_answer_is_not_waited_for_when_closing() {
        let line = QuietLine {
            patience: ms(50),
            ..LINE
        };
        let copy = progress(LARGE);
        copy.begin_transfer();
        std::thread::sleep(ms(30) * RAMP);
        let mut login = Login {
            times: [46].iter().copied(),
            is_lost: false,
            asked: 0,
            looked: &AtomicUsize::new(0),
            is_abandoned: false,
        };
        let setups = crate::conn::WorkerSetups::default();
        let with = (Default::default(), &setups);
        let result = line.wait(&mut login, with, &copy, || true);
        assert_eq!(
            result.unwrap_err().to_string(),
            "the server does not answer"
        );
        assert!(login.is_abandoned);
        assert_eq!(login.asked, 2);
    }
}
