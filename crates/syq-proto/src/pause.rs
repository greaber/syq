//! Waiting for a short time.

use std::time::{Duration, Instant};

/// Let so much time pass, or a little more.
pub fn pause(time: Duration) {
    let began = Instant::now();
    let left = || time.checked_sub(began.elapsed());
    while let Some(left) = left().filter(|left| !left.is_zero()) {
        wait(left);
    }
}

#[cfg(not(target_os = "macos"))]
fn wait(time: Duration) {
    std::thread::sleep(time);
}

/// macOS can wake threads that sleep several times as late as they asked for, but hardly
/// those that wait for an event. Here none ever comes.
#[cfg(target_os = "macos")]
fn wait(time: Duration) {
    static EVENTS: std::sync::OnceLock<libc::c_int> = std::sync::OnceLock::new();
    // SAFETY: this only opens a new file, or returns -1.
    let events = *EVENTS.get_or_init(|| unsafe { libc::kqueue() });
    let limit = libc::timespec {
        tv_sec: time.as_secs() as _,
        tv_nsec: time.subsec_nanos() as _,
    };
    // SAFETY: there is room for one event, for which zeros are valid.
    let result = unsafe {
        let mut event: libc::kevent = std::mem::zeroed();
        libc::kevent(events, std::ptr::null(), 0, &mut event, 1, &limit)
    };
    let interrupted = || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR);
    if result < 0 && !interrupted() {
        std::thread::sleep(time);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_takes_no_less_time() {
        // Several threads can wait at once.
        std::thread::scope(|scope| {
            for time in [0, 1, 300, 1000, 1001, 20_000].map(Duration::from_micros) {
                scope.spawn(move || {
                    let began = Instant::now();
                    pause(time);
                    assert!(began.elapsed() >= time, "{time:?}");
                });
            }
        });
    }
}
