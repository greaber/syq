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

/// Round trips that a connection takes to reach its full speed: from ten
/// packets to four megabytes. With two fewer, most of the gain was lost.
const RAMP: u32 = 8;
/// So many requests in a row that take no longer than on an empty line are
/// enough. When a file ends, a full line can be empty for up to three.
const QUIET: usize = 4;
/// So many are looked at together if some take longer.
const RECENT: usize = 8;
/// Linux looks for round trips that take longer than the shortest by an eighth,
/// or by this much.
const LONGER: (Duration, Duration) = (Duration::from_millis(4), Duration::from_millis(16));
/// How often to look for a reply.
const PAUSE: Duration = Duration::from_millis(1);
/// On a shorter line, a slow start is soon over.
const NEAR: Duration = Duration::from_millis(2);
/// After this time a login may start anyway if half of the copy is still to come.
/// Then it has the time to become fast, and the line may just have changed.
const LONG: Duration = Duration::from_secs(10);
/// Files that are this large on average.
const LARGE: u64 = 4 << 20;

/// The state of the line of a copy over SSH, between this machine and one other.
#[derive(Clone, Copy)]
pub(super) struct QuietLine {
    /// Of the first login before any data.
    round_trip: Duration,
    /// When the first worker was ready to send or receive.
    busy_since: Instant,
}

impl QuietLine {
    /// None if a login that is ready now needs no wait. One that comes later in
    /// a copy has more time to become fast.
    pub(super) fn of(round_trip: Duration, busy_since: Instant) -> Option<Self> {
        let begins = round_trip..round_trip * RAMP;
        (round_trip >= NEAR && begins.contains(&busy_since.elapsed())).then_some(Self {
            round_trip,
            busy_since,
        })
    }

    /// Whether the line has room, by the `recent` round trips, oldest first.
    /// Those over a full line all take longer by about the same time. If they
    /// differ by as much, the line is just unsteady.
    fn has_room(&self, recent: &[Duration]) -> bool {
        let limit = self.round_trip + (self.round_trip / 8).clamp(LONGER.0, LONGER.1);
        if recent.len() >= QUIET && recent.iter().rev().take(QUIET).all(|&time| time <= limit) {
            return true;
        }
        let mut sorted = recent.to_vec();
        sorted.sort_unstable();
        // Leave out the odd one on both sides.
        let (low, high) = (sorted[sorted.len() / 4], sorted[sorted.len() * 3 / 4]);
        recent.len() == RECENT && low <= limit + (high - low)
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
        let bytes = || progress.bytes_total.load(Relaxed);
        if bytes() / progress.files_total.load(Relaxed).max(1) < LARGE {
            return Ok(true);
        }
        let has_time = || progress.bytes_done.load(Relaxed) < bytes() / 2;
        // This ends early with the copy.
        let pause = |time: Duration| {
            let _ = setups.sleep(time.min(Duration::from_millis(20)));
        };
        let began = Instant::now();
        let ramp = self.busy_since + self.round_trip * RAMP;
        let mut recent = Vec::with_capacity(RECENT);
        let has_room = loop {
            if !needed() {
                break false;
            }
            if began.elapsed() >= LONG && has_time() {
                break true;
            }
            let now = Instant::now();
            if now < ramp {
                pause(ramp - now);
                continue;
            }
            // It has this setting already, and answers at once.
            login.take_timed_round_trip();
            let request = Request::ConfigureHashing(policy);
            let mut time = login.send_timing_ok(request, "configure hashing")?;
            let round_trip = loop {
                time = time.or_else(|| login.take_timed_round_trip());
                if time.is_some() {
                    break time;
                }
                if login.is_dead() || now.elapsed() >= LONG {
                    // This says what is wrong with it.
                    configure_hashing(login, policy)?;
                    break Some(now.elapsed());
                }
                if !needed() {
                    break None;
                }
                pause(PAUSE);
            };
            let Some(round_trip) = round_trip else {
                break false;
            };
            if recent.len() == RECENT {
                recent.remove(0);
            }
            recent.push(round_trip);
            if self.has_room(&recent) {
                break true;
            }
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

    const fn ms(time: u64) -> Duration {
        Duration::from_millis(time)
    }

    fn line(round_trip: u64) -> QuietLine {
        QuietLine {
            round_trip: ms(round_trip),
            busy_since: Instant::now() - ms(round_trip) * RAMP,
        }
    }

    #[test]
    fn a_full_line_has_no_room_and_an_unsteady_one_may_have() {
        let has_room = |times: &[u64]| {
            let times: Vec<_> = times.iter().copied().map(ms).collect();
            line(30).has_room(&times)
        };
        assert!(has_room(&[30, 31, 30, 33]));
        assert!(!has_room(&[30, 31, 30]));
        assert!(!has_room(&[30, 31, 30, 40]));
        assert!(has_room(&[47, 46, 31, 30, 30, 30]));
        // Full, also as a file ends.
        assert!(!has_room(&[46, 46, 47, 46, 45, 46, 46, 47]));
        assert!(!has_room(&[46, 46, 30, 30, 45, 46, 46, 47]));
        // These take longer now and then, or never as little as the first.
        assert!(has_room(&[30, 48, 36, 41, 33, 55, 39, 44]));
        assert!(has_room(&[36, 48, 38, 41, 39, 55, 39, 44]));
        assert!(!has_room(&[36, 48, 38, 41, 39, 55, 39]));
    }

    #[test]
    fn only_a_login_at_the_beginning_of_a_copy_waits() {
        let waits = |round_trip: u64, ready: u64| {
            QuietLine::of(ms(round_trip), Instant::now() - ms(ready)).is_some()
        };
        assert!(waits(1000, 5000));
        // Ready with the first one, or late, or not far away.
        assert!(!waits(1000, 0));
        assert!(!waits(1000, 500));
        assert!(!waits(1000, 8000));
        assert!(!waits(1, 5));
    }

    /// Takes these times to reply, and is lost after the last.
    struct Login<'a> {
        times: std::iter::Copied<std::slice::Iter<'a, u64>>,
        asked: usize,
        time: Option<Duration>,
        lost: bool,
    }

    impl Conn for Login<'_> {
        fn send(&mut self, _request: Request) -> Result<()> {
            Ok(())
        }
        fn recv(&mut self) -> Result<Response> {
            assert!(self.lost, "waited for a reply");
            bail!("lost")
        }
        fn send_timing_ok(
            &mut self,
            request: Request,
            _what: &'static str,
        ) -> Result<Option<Duration>> {
            assert!(matches!(request, Request::ConfigureHashing(_)));
            self.asked += 1;
            self.time = self.times.next().map(ms);
            self.lost = self.time.is_none();
            Ok(None)
        }
        fn take_timed_round_trip(&mut self) -> Option<Duration> {
            self.time.take()
        }
        fn is_dead(&self) -> bool {
            self.lost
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

    /// What comes of the wait, and how many requests it takes, for a copy of
    /// ten files of this size that needs the login for so many of them.
    fn wait(times: &[u64], size: u64, needed: usize) -> (Result<bool>, usize) {
        let mut login = Login {
            times: times.iter().copied(),
            asked: 0,
            time: None,
            lost: false,
        };
        let progress = Progress::new(false, false, None);
        progress.files_total.store(10, Relaxed);
        progress.bytes_total.store(10 * size, Relaxed);
        let setups = crate::conn::WorkerSetups::default();
        let calls = std::cell::Cell::new(0);
        // It is asked before every request.
        let is_needed = || {
            calls.set(calls.get() + 1);
            calls.get() <= needed
        };
        let result = line(30).wait(
            &mut login,
            (Default::default(), &setups),
            &progress,
            is_needed,
        );
        (result, login.asked)
    }

    #[test]
    fn a_login_waits_for_large_files_while_it_is_needed() {
        let full = [46; 20];
        assert!(matches!(wait(&[30; 4], LARGE, 100), (Ok(true), 4)));
        assert!(matches!(wait(&full, LARGE - 1, 100), (Ok(true), 0)));
        assert!(matches!(wait(&full, LARGE, 10), (Ok(false), 10)));
        assert!(matches!(wait(&[46; 3], LARGE, 100), (Err(_), 4)));
    }
}
