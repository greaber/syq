//! Notices that a copy can never end, since all its parts wait for each other.
//!
//! They do that in many ways, and nothing can tell from one wait alone whether what it is
//! for still comes. But only a few things can set a copy going again once all its threads
//! sleep: the answer to a request, work on a thread of its own, such as reading a file, and
//! what syq waits for on purpose, such as the next line of a mapping or its turn under a
//! bandwidth limit. While there is none of these, nothing will happen any more, whatever the
//! copy waits for. That takes a mistake in syq.
//!
//! Shorter timers could still do something, and a thread that was just told to wake up still
//! looks asleep. So this takes many looks, over a long time.
use super::stall;
use std::{
    future::Future as _,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Duration,
};

const OFTEN: Duration = Duration::from_secs(1);
/// How many looks in a row have to find nothing. Count looks rather than time, which also
/// passes while the process is suspended.
const LOOKS: u32 = 60;

/// The threads of the runtime, with those that do blocking work. The latter end when they
/// have had nothing to do for some seconds. Others count while they are [at work](at_work).
static THREADS: AtomicUsize = AtomicUsize::new(0);

/// Another thread does something that can take its time, such as reading a file, as long as this
/// exists.
pub(super) struct AtWork(());
pub(super) fn at_work() -> AtWork {
    THREADS.fetch_add(1, Relaxed);
    AtWork(())
}
impl Drop for AtWork {
    fn drop(&mut self) {
        THREADS.fetch_sub(1, Relaxed);
    }
}
#[cfg(test)]
pub(super) fn is_any_at_work() -> bool {
    THREADS.load(Relaxed) > 0
}

/// Count the threads of a runtime that [`nothing_can_happen`] is to look at.
pub(super) fn count_threads(runtime: &mut tokio::runtime::Builder) -> &mut tokio::runtime::Builder {
    #[cfg(debug_assertions)]
    if often() != OFTEN {
        runtime.thread_keep_alive(Duration::from_millis(20));
    }
    runtime
        .on_thread_start(|| _ = THREADS.fetch_add(1, Relaxed))
        .on_thread_stop(|| _ = THREADS.fetch_sub(1, Relaxed))
}

/// Returns once nothing will happen any more, and `progress` has stayed the same for as long.
/// The task that polls the copy has to poll this as well, each time it is woken. So this does
/// not look while that task is at work, and knows when it was.
pub(super) async fn nothing_can_happen(progress: impl Fn() -> u64) {
    let runtime = tokio::runtime::Handle::current().metrics();
    let so_far = || (stall::requests(), progress());
    let (mut idle, mut before) = (0, so_far());
    let often = often();
    while idle < LOOKS {
        let mut polls = 0;
        let mut pause = std::pin::pin!(tokio::time::sleep(often));
        std::future::poll_fn(|context| {
            polls += 1;
            pause.as_mut().poll(context)
        })
        .await;
        let now = so_far();
        // The pause takes two polls: one begins it, and it wakes the task for the other.
        let woken = polls > 2;
        let goes_on = woken || std::mem::replace(&mut before, now) != now || stall::waits();
        // One more or less in a runtime that does not count its threads.
        let works = THREADS.load(Relaxed) != runtime.num_workers();
        idle = if goes_on || works || !all_sleep(&runtime) {
            0
        } else {
            idle + 1
        };
    }
}

/// Whether all threads of the runtime sleep at one moment. The timer has just woken one, which
/// may take a while to go back to sleep where the processors are busy.
///
/// This holds up the task that gives the threads their work, so they can all run out of it in a
/// healthy copy as well. But that task was then woken since the last look.
fn all_sleep(runtime: &tokio::runtime::RuntimeMetrics) -> bool {
    // A thread is awake while this is even.
    let counts = || (0..runtime.num_workers()).map(|n| runtime.worker_park_unpark_count(n));
    (0..10).any(|_| {
        std::thread::sleep(Duration::from_millis(1));
        let before: Vec<_> = counts().collect();
        // If one woke another and went to sleep in the meantime, they have changed.
        before.iter().all(|count| count % 2 == 1) && counts().eq(before)
    })
}

/// Tests make a copy forget the object at `key`: what this returns never ends.
#[cfg(debug_assertions)]
pub(super) async fn forgets(key: &str) {
    if std::env::var("SYQ_TEST_S3_FORGETS").is_ok_and(|forgotten| forgotten == key) {
        std::future::pending().await
    }
}

fn often() -> Duration {
    #[cfg(debug_assertions)]
    if let Ok(often) = std::env::var("SYQ_TEST_S3_STUCK_EVERY_MS") {
        return Duration::from_millis(often.parse().expect("SYQ_TEST_S3_STUCK_EVERY_MS"));
    }
    OFTEN
}
