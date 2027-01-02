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

use crate::proto::{FileAhead, FilesArriving};
use crate::wire_budget::Hold;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The most files that come this way, and the most that is in them. One connection brings
/// them, and one thread at each end reads and publishes them, in place of a copy's workers.
/// With more than this, what several do at once saves as much as the round trips.
pub(crate) const MOST_FILES: usize = 2048;
pub(crate) const MOST_BYTES: u64 = 8 << 20;
/// How much may wait here. Beyond that, the connection does not read on.
const MOST_WAITING: usize = 4 << 20;
/// The most that comes together. It is far less, unless files have large attributes.
pub(crate) const MOST_TOGETHER: usize = 4 << 20;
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
    /// In all. Before that, the sender ends by itself what would take this long
    /// (`transfer::ahead::Feeding::watch`).
    all: Duration,
}

impl Patience {
    fn of(arriving: &FilesArriving) -> Self {
        let round_trip = arriving.round_trip.min(Duration::from_secs(1));
        let usual = Self {
            begin: (round_trip / 8).clamp(Duration::from_millis(4), Duration::from_millis(20)),
            more: (4 * round_trip).max(Duration::from_millis(200)),
            all: (12 * round_trip).max(Duration::from_secs(15)),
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
                Some("slowly") => Self {
                    begin: long,
                    more: long,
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
/// all of them but `slowly`, or all are `lost`.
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
    /// When something came over UDP from somebody who knows the secret, even if what it
    /// begins with was lost.
    opened: Option<Instant>,
    connection: Option<Brings>,
    files: VecDeque<(Vec<FileAhead>, Hold)>,
    waiting: usize,
    /// How many files have come, and how much in them.
    come: (usize, u64),
    /// No more come.
    ended: bool,
    /// Nobody wants them any more.
    unwanted: bool,
}

/// The connection that brings the files.
struct Brings {
    /// How much has arrived so far.
    arrived: Box<dyn Fn() -> u64 + Send>,
    /// Ends it at once.
    stop: Box<dyn FnOnce() + Send>,
}

impl Arriving {
    /// Something came over UDP.
    pub(crate) fn open(&self) {
        let mut state = self.state.lock().unwrap();
        state.opened.get_or_insert_with(Instant::now);
        self.changed.notify_all();
    }

    /// The connection is there. `arrived` tells how much came over it, and `stop` ends it.
    /// False if it is not the first one, or comes too late.
    pub(crate) fn begin(
        &self,
        arrived: impl Fn() -> u64 + Send + 'static,
        stop: impl FnOnce() + Send + 'static,
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.connection.is_some() || state.ended || state.unwanted {
            return false;
        }
        let (arrived, stop) = (Box::new(arrived), Box::new(stop));
        state.connection = Some(Brings { arrived, stop });
        self.changed.notify_all();
        true
    }

    /// Pass these on, once there is room. False if nobody wants them any more, or if there
    /// are more than may come.
    pub(crate) fn add(&self, files: Vec<FileAhead>, hold: Hold) -> bool {
        let bytes: usize = files.iter().map(|file| file.data.len()).sum();
        let is_full = |state: &mut State| {
            !state.unwanted && state.waiting > 0 && state.waiting + bytes > MOST_WAITING
        };
        let mut state = self.state.lock().unwrap();
        state.come.0 += files.len();
        state.come.1 += bytes as u64;
        if state.come.0 > MOST_FILES || state.come.1 > MOST_BYTES {
            return false;
        }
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
    fn end(&self) {
        let mut state = self.state.lock().unwrap();
        state.ended = true;
        state.connection = None;
        self.changed.notify_all();
    }

    /// Nobody takes any more. Whoever brings them need not hear that from the other end.
    fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.unwanted = true;
        state.files.clear();
        let connection = state.connection.take();
        self.changed.notify_all();
        drop(state);
        if let Some(connection) = connection {
            (connection.stop)();
        }
    }
}

/// Takes the files that come for a request.
pub(crate) struct Taking {
    from: Arc<Arriving>,
    began: Instant,
    patience: Patience,
    /// What is there already is the last that it takes.
    is_late: bool,
}

impl Taking {
    pub(crate) fn new(from: Arc<Arriving>, what: &FilesArriving) -> Self {
        Self::with(from, Patience::of(what))
    }

    fn with(from: Arc<Arriving>, patience: Patience) -> Self {
        let began = Instant::now();
        Self {
            from,
            began,
            patience,
            is_late: false,
        }
    }

    /// The files that have come, in the order in which they did. None once there is no use in
    /// waiting any longer, or once `is_over`.
    pub(crate) fn next(
        &mut self,
        is_over: &dyn Fn() -> bool,
    ) -> Option<Vec<(Vec<FileAhead>, Hold)>> {
        if self.is_late {
            return None;
        }
        self.is_late = self.began.elapsed() >= self.patience.all;
        let mut state = self.from.state.lock().unwrap();
        let mut last = (Instant::now(), None);
        loop {
            if !state.files.is_empty() {
                state.waiting = 0;
                let files = state.files.drain(..).collect();
                self.from.changed.notify_all();
                return Some(files);
            }
            if state.ended || is_over() {
                return None;
            }
            let now = Instant::now();
            let until = match (&state.connection, state.opened) {
                (None, None) => self.began + self.patience.begin,
                (None, Some(opened)) => opened.max(self.began) + self.patience.more,
                (Some(connection), _) => {
                    let arrived = Some((connection.arrived)());
                    if arrived != last.1 {
                        last = (now, arrived);
                    }
                    last.0 + self.patience.more
                }
            };
            let until = until.min(self.began + self.patience.all);
            let left = until.saturating_duration_since(now);
            if left.is_zero() {
                return None;
            }
            let waited = self.from.changed.wait_timeout(state, left.min(LOOK));
            state = waited.unwrap().0;
        }
    }

    /// Whether nothing has come over UDP.
    pub(crate) fn is_unheard(&self) -> bool {
        self.from.state.lock().unwrap().opened.is_none()
    }
}

/// Ends the connection once nobody takes the files any more.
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

    // So far apart that a busy machine which wakes up late does not take one for another.
    const SHORT: Patience = Patience {
        begin: Duration::from_millis(20),
        more: Duration::from_millis(600),
        all: Duration::from_millis(2500),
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

    fn add(arriving: &Arriving, count: usize, size: usize) -> bool {
        arriving.add(files(count, size), Default::default())
    }

    /// How many files come next, and how long that takes.
    fn next(taking: &mut Taking) -> (Option<usize>, Duration) {
        let began = Instant::now();
        let taken = taking.next(&|| false);
        let count = |taken: Vec<(Vec<_>, _)>| taken.iter().map(|(files, _)| files.len()).sum();
        (taken.map(count), began.elapsed())
    }

    fn take(arriving: &Arc<Arriving>) -> Taking {
        Taking::with(arriving.clone(), SHORT)
    }

    #[test]
    fn nobody_waits_long_for_a_connection_that_does_not_come() {
        let arriving = Arc::new(Arriving::default());
        let mut taking = take(&arriving);
        let (taken, time) = next(&mut taking);
        assert!(taken.is_none() && time >= SHORT.begin && time < SHORT.more);
        assert!(taking.is_unheard());
        // One whose first packet was lost sends it again.
        arriving.open();
        let mut taking = take(&arriving);
        let (taken, time) = next(&mut taking);
        assert!(taken.is_none() && time >= SHORT.more && time < SHORT.all);
        assert!(!taking.is_unheard());
    }

    #[test]
    fn what_goes_on_arriving_is_waited_for_but_not_for_good() {
        let arriving = Arc::new(Arriving::default());
        let arrived = Arc::new(AtomicU64::new(0));
        // Something has arrived whenever somebody looks.
        assert!(arriving.begin(move || arrived.fetch_add(1, Ordering::Relaxed), || ()));
        let mut taking = take(&arriving);
        let (taken, time) = next(&mut taking);
        assert!(taken.is_none() && time >= SHORT.all);
        // What is there by then is still of use, but not what comes meanwhile.
        for taken in [Some(1), None] {
            assert!(add(&arriving, 1, 1));
            assert_eq!(next(&mut taking).0, taken);
        }
        // Nothing comes any more.
        let arriving = Arc::new(Arriving::default());
        assert!(arriving.begin(|| 7, || ()));
        let (taken, time) = next(&mut take(&arriving));
        assert!(taken.is_none() && time >= SHORT.more && time < SHORT.all);
    }

    #[test]
    fn files_arrive_in_order_until_the_connection_ends() {
        let arriving = Arc::new(Arriving::default());
        assert!(arriving.begin(|| 0, || ()));
        // A copy has only one of these.
        assert!(!arriving.begin(|| 0, || ()));
        let connection = Connection(arriving.clone());
        assert!(add(&arriving, 2, 10) && add(&arriving, 3, 10));
        let mut taking = take(&arriving);
        assert_eq!(next(&mut taking).0, Some(5));
        drop(connection);
        let (taken, time) = next(&mut taking);
        assert!(taken.is_none() && time < SHORT.more);
        assert!(!arriving.begin(|| 0, || ()));
    }

    #[test]
    fn a_connection_does_not_read_ahead_without_end_or_for_nobody() {
        let arriving = Arc::new(Arriving::default());
        let stopped = Arc::new(AtomicU64::new(0));
        let stop = stopped.clone();
        assert!(arriving.begin(|| 0, move || stop.store(1, Ordering::Relaxed)));
        // One that is larger than all that may wait goes through by itself.
        assert!(add(&arriving, 1, MOST_WAITING + 1));
        let adds = arriving.clone();
        let adding = std::thread::spawn(move || (add(&adds, 1, 1), add(&adds, 1, MOST_WAITING)));
        std::thread::sleep(Duration::from_millis(20));
        assert!(!adding.is_finished());
        assert_eq!(next(&mut take(&arriving)).0, Some(1));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(stopped.load(Ordering::Relaxed), 0);
        arriving.close();
        assert_eq!(stopped.load(Ordering::Relaxed), 1);
        assert_eq!(adding.join().unwrap(), (true, false));
        assert!(!add(&arriving, 1, 1));
        assert!(arriving.state.lock().unwrap().files.is_empty());
        // The same before the connection was there.
        let arriving = Arriving::default();
        arriving.close();
        assert!(!arriving.begin(|| 0, || ()));
    }

    #[test]
    fn no_more_comes_than_a_copy_may_send_this_way() {
        for (count, size) in [(MOST_FILES / 4, 1), (1, MOST_BYTES as usize / 4)] {
            let arriving = Arc::new(Arriving::default());
            for _ in 0..4 {
                assert!(add(&arriving, count, size));
                assert_eq!(next(&mut take(&arriving)).0, Some(count));
            }
            assert!(!add(&arriving, 1, 1));
        }
    }
}
