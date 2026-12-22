//! Aggregate transfer-rate limiting shared by all copy workers.

pub(crate) mod activity;
pub(crate) mod transport;

use anyhow::{bail, Result};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Parse an rsync-style `bandwidth` rate into bytes per second.
///
/// A bare value is in KiB/s. Single-letter and IEC suffixes use powers of
/// 1024 (`M`, `MiB`); SI `KB`/`MB`/etc. suffixes use powers of 1000. A final
/// `+1` or `-1` adjusts the scaled value by one byte. Rsync then rounds the
/// result to the nearest KiB/s and treats zero as unlimited.
pub fn parse_rate(value: &str) -> Result<u64> {
    let value = value.trim();
    if value.is_empty() {
        bail!("empty bandwidth rate");
    }

    let (scaled, adjustment) = if let Some(s) = value.strip_suffix("+1") {
        (s, 1.0)
    } else if let Some(s) = value.strip_suffix("-1") {
        (s, -1.0)
    } else {
        (value, 0.0)
    };

    let suffix_at = scaled
        .char_indices()
        .find_map(|(i, c)| c.is_ascii_alphabetic().then_some(i))
        .unwrap_or(scaled.len());
    let (number, suffix) = scaled.split_at(suffix_at);
    let number: f64 = number
        .parse()
        .map_err(|_| anyhow::anyhow!("bad bandwidth rate {value:?}"))?;
    if !number.is_finite() || number < 0.0 {
        bail!("bad bandwidth rate {value:?}");
    }

    let multiplier = match suffix.to_ascii_lowercase().as_str() {
        // No suffix follows rsync's historical KiB/s default.
        "" | "k" | "kib" => 1u64 << 10,
        "b" => 1,
        "kb" => 1_000,
        "m" | "mib" => 1u64 << 20,
        "mb" => 1_000_000,
        "g" | "gib" => 1u64 << 30,
        "gb" => 1_000_000_000,
        "t" | "tib" => 1u64 << 40,
        "tb" => 1_000_000_000_000,
        "p" | "pib" => 1u64 << 50,
        "pb" => 1_000_000_000_000_000,
        _ => bail!("bad bandwidth suffix in {value:?}"),
    };
    let bytes = number * multiplier as f64 + adjustment;
    if !bytes.is_finite() || bytes < 0.0 {
        bail!("bad bandwidth rate {value:?}");
    }
    if bytes > u64::MAX as f64 {
        bail!("bandwidth rate is too large: {value:?}");
    }
    if bytes == 0.0 {
        return Ok(0);
    }
    if bytes < 512.0 {
        bail!("bandwidth rate must be 0 or at least 512 bytes/s");
    }

    // Match rsync's nearest-KiB compatibility rounding.
    let whole_bytes = bytes.round() as u128;
    let kib = (whole_bytes + 512) / 1024;
    let rate = kib
        .checked_mul(1024)
        .filter(|n| *n <= u64::MAX as u128)
        .ok_or_else(|| anyhow::anyhow!("bandwidth rate is too large: {value:?}"))?;
    Ok(rate as u64)
}

/// The credit a capped copy may build up while idle or busy with I/O, and
/// the size of its filesystem requests.
const BURST: Duration = Duration::from_millis(125);

/// A virtual-clock pacer. Each caller reserves the next interval under one
/// mutex, then sleeps without holding the lock. Sharing one instance makes the
/// cap aggregate across all worker threads.
pub struct BandwidthLimit {
    bytes_per_sec: u64,
    next: Mutex<Option<Instant>>,
    local_writes: Mutex<Option<Instant>>,
    #[cfg(test)]
    pub(crate) reservations: std::sync::atomic::AtomicUsize,
}

impl BandwidthLimit {
    pub fn new(bytes_per_sec: u64) -> Self {
        assert!(bytes_per_sec > 0);
        Self {
            bytes_per_sec,
            next: Mutex::new(None),
            local_writes: Mutex::new(None),
            #[cfg(test)]
            reservations: Default::default(),
        }
    }

    /// Idle credit, without the minimum request size for a single file.
    pub(crate) fn burst_bytes(&self) -> u64 {
        (self.bytes_per_sec as u128 * BURST.as_millis() / 1000).min(u64::MAX as u128) as u64
    }

    /// The largest request a capped local or filesystem descriptor copy
    /// sends: `BURST` of the rate, at least 512 bytes. This sizes requests; it does not bound
    /// bytes on the network.
    pub fn request_bytes(&self) -> u64 {
        self.burst_bytes().max(512)
    }

    /// Reserve `bytes` of the shared budget and return when the caller may
    /// send them: once the clock has passed their cost. The clock may lag
    /// `now` by up to `BURST`, so a caller that spends time on I/O or wakes
    /// late between requests keeps the full rate, and after an idle period
    /// at most `BURST` of the rate goes out early, however large the
    /// request. Synchronous callers sleep until the returned instant;
    /// asynchronous ones use their runtime's sleep.
    pub(crate) fn reserve(&self, now: Instant, bytes: u64) -> Instant {
        #[cfg(test)]
        self.reservations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.reserve_on(&self.next, now, bytes)
    }

    /// A slow local read can hold a whole burst while the shared allowance
    /// refills. Bound submissions across local workers too, without charging
    /// the copy twice. At low rates even a minimum-size request can exceed
    /// one burst. Its excess was already waited out before reading.
    pub(crate) fn reserve_local_write(&self, now: Instant, bytes: u64) -> Instant {
        self.reserve_on(&self.local_writes, now, bytes.min(self.burst_bytes()))
    }

    fn reserve_on(&self, clock: &Mutex<Option<Instant>>, now: Instant, bytes: u64) -> Instant {
        let duration = Duration::from_secs_f64(bytes as f64 / self.bytes_per_sec as f64);
        let floor = now.checked_sub(BURST).unwrap_or(now);
        let mut next = clock.lock().unwrap();
        let at = next.map_or(floor, |n| n.max(floor)) + duration;
        *next = Some(at);
        at
    }

    /// Reserve `bytes` and sleep this thread until they may be sent.
    pub fn wait(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        let at = self.reserve(now, bytes);
        if at > now {
            std::thread::sleep(at - now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rsync_rates() {
        assert_eq!(parse_rate("0").unwrap(), 0);
        assert_eq!(parse_rate("1").unwrap(), 1 << 10);
        assert_eq!(parse_rate("1.5M").unwrap(), 3 << 19);
        assert_eq!(parse_rate("2MiB").unwrap(), 2 << 20);
        assert_eq!(parse_rate("1MB").unwrap(), 977 * 1024);
        assert_eq!(parse_rate("512B").unwrap(), 1024);
        assert_eq!(parse_rate("1m+1").unwrap(), 1 << 20);
        assert_eq!(parse_rate("1g-1").unwrap(), 1 << 30);
        assert_eq!(parse_rate("511B+1").unwrap(), 1024);
        assert_eq!(parse_rate("1B-1").unwrap(), 0);
    }

    #[test]
    fn rejects_bad_rates() {
        for value in ["", "-1", "1XB", "511B", "nan", "1M/s", "1M+2", "0-1"] {
            assert!(parse_rate(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn reservations_are_aggregate_and_bound_idle_credit_to_one_burst() {
        let limit = BandwidthLimit::new(1 << 20);
        let now = Instant::now() + Duration::from_secs(1);
        // A large first request waits for all but one burst of its cost.
        assert_eq!(
            limit.reserve(now, 4 << 20),
            now + Duration::from_millis(3875)
        );
        assert_eq!(
            limit.reserve(now, 1 << 19),
            now + Duration::from_millis(4375)
        );
        // After idle time, only one burst of credit remains.
        let later = now + Duration::from_secs(10);
        assert_eq!(
            limit.reserve(later, 1 << 20),
            later + Duration::from_millis(875)
        );
        // A caller back from I/O within one burst keeps the full rate.
        let back = later + Duration::from_millis(875) + Duration::from_millis(100);
        assert_eq!(
            limit.reserve(back, 128 << 10),
            later + Duration::from_secs(1)
        );
    }

    #[test]
    fn a_stalled_local_batch_cannot_release_two_bursts_together() {
        let limit = BandwidthLimit::new(1024);
        let start = Instant::now() + Duration::from_secs(1);
        let ready = start + Duration::from_secs(1);
        // Two workers each read half the allowance, then both stall.
        for _ in 0..2 {
            assert!(limit.reserve(start, 64) <= start);
        }
        for _ in 0..2 {
            assert!(limit.reserve_local_write(ready, 64) <= ready);
        }
        // Another burst can be read now, but leaves at the shared rate.
        assert_eq!(limit.reserve(ready, 128), ready);
        assert_eq!(limit.reserve_local_write(ready, 128), ready + BURST);
        // A 512-byte singleton pays the extra 375 ms only once.
        let later = ready + Duration::from_secs(1);
        let at = limit.reserve(later, 512);
        assert_eq!(at, later + Duration::from_millis(375));
        assert_eq!(limit.reserve_local_write(at, 512), at);
    }

    #[test]
    fn request_budget_handles_rounding_and_large_rates() {
        assert_eq!(BandwidthLimit::new(1024).request_bytes(), 512);
        assert_eq!(BandwidthLimit::new(1 << 20).request_bytes(), 128 << 10);
        assert_eq!(BandwidthLimit::new(u64::MAX).request_bytes(), u64::MAX / 8);
    }
}
