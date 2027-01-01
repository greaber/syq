//! Files of `SentAhead` that come over a UDP connection of their own.
//!
//! The login of a copy begins with some 14 KB and waits a round trip for more. A UDP
//! connection begins with much more than that. So the sender lets the request that
//! prepares the destination go over the login, and the files that belong to it over UDP at
//! the same moment. Whoever handles that request takes them from here, and publishes them
//! just as if they had come with it.
//!
//! Nothing tells the sender beforehand whether UDP gets through. If nothing of this has come
//! when the request has, or if it stops coming, the request is answered without them
//! (`Patience`). Then the sender does what it would have done without all this.

use crate::proto::{FileAhead, FilesArriving, NamesAhead};
use crate::wire_budget::Hold;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// How much may wait here. Beyond that, the connection does not read on.
const MOST_WAITING: usize = 4 << 20;
/// How often to look whether more has arrived of something large.
const LOOK: Duration = Duration::from_millis(20);

/// How long to wait.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Patience {
    /// For a sign of the connection. It left before the request did, so this is for a
    /// network that changes their order and for a busy machine.
    begin: Duration,
    /// For more of it. What was lost is sent again in less.
    more: Duration,
    /// In all. The sender ends long before that, unless its line is very slow.
    all: Duration,
}

impl Patience {
    pub(crate) fn of(arriving: &FilesArriving) -> Self {
        let round_trip = arriving.round_trip.min(Duration::from_secs(1));
        let usual = Self {
            begin: (round_trip / 8).clamp(Duration::from_millis(4), Duration::from_millis(20)),
            more: (4 * round_trip).max(Duration::from_millis(200)),
            all: (8 * round_trip).max(Duration::from_secs(30)),
        };
        #[cfg(debug_assertions)]
        if let Some(how) = test_arrives() {
            // However busy the machine is.
            let long = Duration::from_secs(30);
            return match how.to_str() {
                Some("lost") => usual,
                Some("some") => Self {
                    begin: long,
                    all: long,
                    ..usual
                },
                _ => Self {
                    begin: long,
                    more: long,
                    all: long,
                },
            };
        }
        usual
    }
}

/// Tests over loopback, which is too near otherwise: whether all files arrive, only `some`,
/// or all are `lost`.
#[cfg(debug_assertions)]
pub(crate) fn test_arrives() -> Option<std::ffi::OsString> {
    std::env::var_os("SYQ_TEST_FILES_ARRIVE")
}

/// What is on the way from the connection to the request.
#[derive(Default)]
pub(crate) struct Arriving {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    /// Tells how much has arrived so far, once the connection has shown who it is.
    arrived: Option<Box<dyn Fn() -> u64 + Send>>,
    names: Option<(Box<NamesAhead>, Hold)>,
    files: VecDeque<(Vec<FileAhead>, Hold)>,
    waiting: usize,
    /// No more come.
    ended: bool,
    /// Nobody wants them any more.
    unwanted: bool,
}

fn size(files: &[FileAhead]) -> usize {
    files.iter().map(|file| file.data.len()).sum()
}

impl Arriving {
    /// The connection is there, and `arrived` tells how much came over it. False if it is
    /// not the first one, or comes too late.
    pub(crate) fn begin(&self, arrived: impl Fn() -> u64 + Send + 'static) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.arrived.is_some() || state.ended || state.unwanted {
            return false;
        }
        state.arrived = Some(Box::new(arrived));
        self.changed.notify_all();
        true
    }

    /// What the copy has there. False if nobody wants the files any more.
    pub(crate) fn tell(&self, names: Box<NamesAhead>, hold: Hold) -> bool {
        let mut state = self.state.lock().unwrap();
        state.names = Some((names, hold));
        self.changed.notify_all();
        !state.unwanted
    }

    /// Pass these on, once there is room. False if nobody wants them any more.
    pub(crate) fn add(&self, files: Vec<FileAhead>, hold: Hold) -> bool {
        let bytes = size(&files);
        let is_full = |state: &mut State| {
            !state.unwanted && state.waiting > 0 && state.waiting + bytes > MOST_WAITING
        };
        let state = self.state.lock().unwrap();
        let mut state = self.changed.wait_while(state, is_full).unwrap();
        if state.unwanted {
            return false;
        }
        state.waiting += bytes;
        state.files.push_back((files, hold));
        self.changed.notify_all();
        true
    }

    /// The connection has ended.
    pub(crate) fn end(&self) {
        self.state.lock().unwrap().ended = true;
        self.changed.notify_all();
    }

    /// Take what the copy has there. None as for `next`.
    pub(crate) fn names(
        &self,
        began: Instant,
        patience: Patience,
        is_over: &dyn Fn() -> bool,
    ) -> Option<(Box<NamesAhead>, Hold)> {
        self.wait(began, patience, is_over, |state| state.names.take())
    }

    /// Take the files that have come, in the order in which they did. None once there is no
    /// use in waiting any longer since it `began`, or once `is_over`.
    pub(crate) fn next(
        &self,
        began: Instant,
        patience: Patience,
        is_over: &dyn Fn() -> bool,
    ) -> Option<Vec<(Vec<FileAhead>, Hold)>> {
        let files = self.wait(began, patience, is_over, |state| {
            state.waiting = 0;
            let files: Vec<_> = state.files.drain(..).collect();
            Some(files).filter(|files| !files.is_empty())
        });
        self.changed.notify_all();
        files
    }

    fn wait<T>(
        &self,
        began: Instant,
        patience: Patience,
        is_over: &dyn Fn() -> bool,
        mut take: impl FnMut(&mut State) -> Option<T>,
    ) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        let mut last = (Instant::now(), None);
        loop {
            if let Some(taken) = take(&mut state) {
                return Some(taken);
            }
            if state.ended || is_over() {
                return None;
            }
            let now = Instant::now();
            let until = match &state.arrived {
                None => began + patience.begin,
                Some(arrived) => {
                    let arrived = Some(arrived());
                    if arrived != last.1 {
                        last = (now, arrived);
                    }
                    (last.0 + patience.more).min(began + patience.all)
                }
            };
            let left = until.saturating_duration_since(now);
            if left.is_zero() {
                return None;
            }
            state = self.changed.wait_timeout(state, left.min(LOOK)).unwrap().0;
        }
    }

    /// Nobody takes any more.
    pub(crate) fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.unwanted = true;
        state.files.clear();
        self.changed.notify_all();
    }
}

/// Ends the wait of the connection once nobody takes the files any more.
pub(crate) struct Taken(pub(crate) Arc<Arriving>);

impl Drop for Taken {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Ends the wait of whoever takes the files when their connection ends in any way.
pub(crate) struct Connection(pub(crate) Arc<Arriving>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SHORT: Patience = Patience {
        begin: Duration::from_millis(30),
        more: Duration::from_millis(60),
        all: Duration::from_millis(400),
    };

    fn files(count: usize, size: usize) -> Vec<FileAhead> {
        let file = |index| FileAhead {
            index,
            data: vec![1; size],
            hash: [0; 32],
            meta: crate::proto::Meta::default(),
        };
        (0..count as u32).map(file).collect()
    }

    fn next(arriving: &Arriving, patience: Patience) -> Option<usize> {
        let taken = arriving.next(Instant::now(), patience, &|| false)?;
        Some(taken.iter().map(|(files, _)| files.len()).sum())
    }

    #[test]
    fn nobody_waits_long_for_a_connection_that_does_not_come() {
        let arriving = Arriving::default();
        let began = Instant::now();
        assert_eq!(next(&arriving, SHORT), None);
        assert!(began.elapsed() >= SHORT.begin);
        assert!(began.elapsed() < SHORT.all);
    }

    #[test]
    fn what_goes_on_arriving_is_waited_for_but_not_for_good() {
        let arriving = Arriving::default();
        let arrived = Arc::new(AtomicU64::new(0));
        let of = arrived.clone();
        // Something has arrived whenever somebody looks.
        assert!(arriving.begin(move || of.fetch_add(1, Ordering::Relaxed)));
        let began = Instant::now();
        assert_eq!(next(&arriving, SHORT), None);
        assert!(began.elapsed() >= SHORT.all);
        // Nothing comes any more.
        let arriving = Arriving::default();
        assert!(arriving.begin(|| 7));
        let began = Instant::now();
        assert_eq!(next(&arriving, SHORT), None);
        assert!(began.elapsed() >= SHORT.more);
        assert!(began.elapsed() < SHORT.all);
    }

    #[test]
    fn files_arrive_in_order_until_the_connection_ends() {
        let arriving = Arc::new(Arriving::default());
        assert!(arriving.begin(|| 0));
        // A copy has only one of these.
        assert!(!arriving.begin(|| 0));
        let connection = Connection(arriving.clone());
        assert!(connection.0.add(files(2, 10), Default::default()));
        assert!(connection.0.add(files(3, 10), Default::default()));
        assert_eq!(next(&arriving, SHORT), Some(5));
        drop(connection);
        let began = Instant::now();
        assert_eq!(next(&arriving, SHORT), None);
        assert!(began.elapsed() < SHORT.more);
    }

    #[test]
    fn a_connection_does_not_read_ahead_without_end_or_for_nobody() {
        let arriving = Arc::new(Arriving::default());
        assert!(arriving.begin(|| 0));
        // One that is larger than all that may wait goes through by itself.
        assert!(arriving.add(files(1, MOST_WAITING + 1), Default::default()));
        let adds = arriving.clone();
        let adding = std::thread::spawn(move || {
            (
                adds.add(files(1, 1), Default::default()),
                adds.add(files(1, MOST_WAITING), Default::default()),
            )
        });
        std::thread::sleep(Duration::from_millis(20));
        assert!(!adding.is_finished());
        assert_eq!(next(&arriving, SHORT), Some(1));
        std::thread::sleep(Duration::from_millis(20));
        arriving.close();
        assert_eq!(adding.join().unwrap(), (true, false));
        assert!(!arriving.add(files(1, 1), Default::default()));
        assert!(!Arriving::default().begin(|| 0) || !arriving.begin(|| 0));
    }
}
