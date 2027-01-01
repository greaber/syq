//! Notices that a copy can never end, since all its parts wait for each other.
//!
//! They do that in many ways, and nothing can tell from one wait alone whether what it is
//! for still comes. But only a few things can set a copy going again once all its threads
//! sleep: the answer to a request, work on a thread of its own, such as reading a file, and
//! what syq waits for on purpose, such as the next line of a mapping or its turn under a
//! bandwidth limit. While there is none of these, nothing will happen any more, whatever the
//! copy waits for. That takes a mistake in syq.
//!
//! Other timers could still do something, so this looks for a long time. All the longer ones
//! belong to requests or to waits on purpose.
use super::stall;
use std::{
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Duration,
};

const OFTEN: Duration = Duration::from_secs(1);
/// How many looks in a row have to find nothing. Count looks rather than time, which also
/// passes while the process is suspended.
const LOOKS: u32 = 60;

/// The threads of the runtime, with those that do blocking work. The latter end when they
/// have had nothing to do for some seconds.
static THREADS: AtomicUsize = AtomicUsize::new(0);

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

/// Returns once nothing will happen any more. The task that polls the copy has to poll this
/// as well, so that it does not look while that task is at work.
pub(super) async fn nothing_can_happen() {
    let runtime = tokio::runtime::Handle::current().metrics();
    let mut counts = vec![0; runtime.num_workers()];
    let (mut idle, mut requests) = (0, 0);
    let often = often();
    while idle < LOOKS {
        tokio::time::sleep(often).await;
        let before = std::mem::replace(&mut requests, stall::requests());
        let waits = requests != before || stall::waits();
        // One more or less in a runtime that does not count its threads.
        let works = THREADS.load(Relaxed) != counts.len();
        // A thread is awake while this is even. If it has not slept since the last look, it
        // is at work. This timer can have woken another one.
        let mut awake = false;
        for (worker, count) in counts.iter_mut().enumerate() {
            let now = runtime.worker_park_unpark_count(worker);
            awake |= std::mem::replace(count, now) == now && now.is_multiple_of(2);
        }
        idle = if waits || works || awake { 0 } else { idle + 1 };
    }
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
