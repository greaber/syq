//! Waiting for a short time.

use std::time::Duration;

/// Let so much time pass, or a little more.
///
/// macOS wakes the threads of a background job up to several times as late as they asked for,
/// but not if they wait for a file.
pub fn pause(time: Duration) {
    if cfg!(target_os = "macos") {
        let milliseconds = time.as_nanos().div_ceil(1_000_000);
        let milliseconds = milliseconds.min(i32::MAX as u128) as i32;
        // SAFETY: without files, the address is not used.
        unsafe { libc::poll(std::ptr::null_mut(), 0, milliseconds) };
    } else {
        std::thread::sleep(time);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn it_takes_no_less_time() {
        for time in [0, 1, 300, 1000, 1001, 20_000].map(Duration::from_micros) {
            let started = Instant::now();
            pause(time);
            assert!(started.elapsed() >= time, "{time:?}");
        }
    }
}
