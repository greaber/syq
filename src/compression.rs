//! Per-channel transport compression. Codec selection weighs observed wire
//! drain rate against measured compression savings and CPU time, and skips
//! bulk compression with exponential byte-budget backoff on incompressible or
//! CPU-unprofitable streams.

use std::io;
use std::time::{Duration, Instant};

pub(crate) const ZSTD: u8 = 1;
pub(crate) const LZ4: u8 = 2;
pub(crate) const COMPRESS_MIN: usize = 512;

const REUSE_LIMIT: usize = 8 << 20;
const MIN_SAMPLE_BYTES: usize = 64 << 10;
const SAMPLE_BYTES: usize = 4 << 20;
const SAMPLE_TIME: Duration = Duration::from_millis(100);

/// Consecutive low-gain bulk frames (`< 1%` savings) or unprofitable LZ4
/// windows required before skipping compression.
const LOW_GAIN_THRESHOLD: u8 = 2;
/// Initial and maximum skipped byte budgets between single-frame reprobes.
const INITIAL_SKIP_BYTES: usize = 4 << 20;
const MAX_SKIP_BYTES: usize = 64 << 20;
/// Frames smaller than this bypass skip backoff so control, metadata, and
/// small-file batches stay compressed and trigger prompt recovery on file
/// transitions.
const BACKOFF_MIN_FRAME: usize = 64 << 10;

/// Hysteresis thresholds on `benefit = (saved_bytes / wire_rate) / compress_time`.
/// Wide step-up margins reflect the ~2-3x CPU step between adjacent codecs so
/// borderline streams do not flap.
const STEP_DOWN_BENEFIT: f64 = 0.8;
const RESUME_BENEFIT: f64 = 1.25;
const STEP_UP_BENEFIT: f64 = 2.0;
const STEP_UP_TWO_BENEFIT: f64 = 4.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Skip,
    Lz4,
    Zstd1,
    Zstd3,
}

fn rate_target(current: Mode, rate_mib: f64) -> Mode {
    // Per-channel MiB/s thresholds with hysteresis. Favor Zstd on
    // intermediate-speed paths. Writes include encryption and receiver pressure;
    // this is an effective drain rate, not the physical interface speed.
    match current {
        _ if rate_mib < 6.0 => Mode::Zstd3,
        _ if rate_mib > 200.0 => Mode::Lz4,
        Mode::Skip | Mode::Lz4 if rate_mib < 150.0 => Mode::Zstd1,
        Mode::Zstd3 if rate_mib > 10.0 => Mode::Zstd1,
        mode => mode,
    }
}

fn save_rate(saved_bytes: usize, elapsed: Duration) -> f64 {
    if saved_bytes == 0 {
        0.0
    } else if elapsed.is_zero() {
        f64::INFINITY
    } else {
        saved_bytes as f64 / elapsed.as_secs_f64()
    }
}

struct Policy {
    mode: Mode,
    reported_mode: Mode,
    wire_bytes: usize,
    wire_elapsed: Duration,
    last_wire_rate: Option<f64>,
    compress_bytes: usize,
    saved_bytes: usize,
    compress_elapsed: Duration,
    /// Bytes saved per CPU second from the most recent bulk compression sample,
    /// allowing `Mode::Skip` to resume early if the wire slows down.
    last_save_rate: Option<f64>,
    low_gain_streak: u8,
    unprofitable_windows: u8,
    skip_window: usize,
    skip_remaining: usize,
}

impl Policy {
    fn new() -> Self {
        Self {
            mode: Mode::Lz4,
            reported_mode: Mode::Lz4,
            wire_bytes: 0,
            wire_elapsed: Duration::ZERO,
            last_wire_rate: None,
            compress_bytes: 0,
            saved_bytes: 0,
            compress_elapsed: Duration::ZERO,
            last_save_rate: None,
            low_gain_streak: 0,
            unprofitable_windows: 0,
            skip_window: 0,
            skip_remaining: 0,
        }
    }

    fn encode_mode(&self) -> Mode {
        match self.mode {
            Mode::Skip => Mode::Lz4,
            mode => mode,
        }
    }

    fn is_skipping(&self) -> bool {
        self.skip_remaining > 0
    }

    fn try_skip(&mut self, input_len: usize) -> bool {
        if input_len < BACKOFF_MIN_FRAME || self.skip_remaining == 0 {
            return false;
        }
        self.skip_remaining = self.skip_remaining.saturating_sub(input_len);
        true
    }

    fn is_profitable(&self, saved_bytes: usize, elapsed: Duration, min_benefit: f64) -> bool {
        let Some(wire_rate) = self.last_wire_rate else {
            return saved_bytes > 0;
        };
        save_rate(saved_bytes, elapsed) / wire_rate >= min_benefit
    }

    fn reset_backoff(&mut self) {
        self.low_gain_streak = 0;
        self.unprofitable_windows = 0;
        self.skip_window = 0;
        self.skip_remaining = 0;
    }

    fn advance_backoff(&mut self) {
        if self.skip_window > 0 {
            self.skip_window = self.skip_window.saturating_mul(2).min(MAX_SKIP_BYTES);
            self.skip_remaining = self.skip_window;
        } else {
            self.low_gain_streak = self.low_gain_streak.saturating_add(1);
            if self.low_gain_streak >= LOW_GAIN_THRESHOLD {
                self.skip_window = INITIAL_SKIP_BYTES;
                self.skip_remaining = INITIAL_SKIP_BYTES;
            }
        }
    }

    fn take_mode_change(&mut self) -> bool {
        let changed = self.mode != self.reported_mode;
        self.reported_mode = self.mode;
        changed
    }

    fn observe_encode(
        &mut self,
        input_len: usize,
        saved_bytes: usize,
        elapsed: Duration,
        kept: bool,
    ) {
        if input_len < BACKOFF_MIN_FRAME {
            if kept {
                self.low_gain_streak = 0;
                if self.skip_remaining > 0
                    && (self.mode != Mode::Skip
                        || self.is_profitable(saved_bytes, elapsed, RESUME_BENEFIT))
                {
                    // Arm an immediate reprobe on the next bulk frame so
                    // switching past an incompressible file recovers promptly.
                    self.skip_remaining = 0;
                }
            }
            if self.mode != Mode::Skip {
                self.compress_bytes = self.compress_bytes.saturating_add(input_len);
                self.saved_bytes = self.saved_bytes.saturating_add(saved_bytes);
                self.compress_elapsed = self.compress_elapsed.saturating_add(elapsed);
            }
            return;
        }

        if self.mode == Mode::Skip {
            self.last_save_rate = Some(save_rate(saved_bytes, elapsed));
            if kept && self.is_profitable(saved_bytes, elapsed, RESUME_BENEFIT) {
                self.mode = Mode::Lz4;
                self.reset_backoff();
                self.compress_bytes = input_len;
                self.saved_bytes = saved_bytes;
                self.compress_elapsed = elapsed;
            } else {
                self.advance_backoff();
            }
            return;
        }

        self.compress_bytes = self.compress_bytes.saturating_add(input_len);
        self.saved_bytes = self.saved_bytes.saturating_add(saved_bytes);
        self.compress_elapsed = self.compress_elapsed.saturating_add(elapsed);
        if kept {
            self.low_gain_streak = 0;
            self.skip_window = 0;
            self.skip_remaining = 0;
        } else {
            self.advance_backoff();
        }
    }

    fn observe(&mut self, bytes: usize, elapsed: Duration) -> bool {
        if elapsed.is_zero() {
            return self.take_mode_change();
        }
        self.wire_bytes = self.wire_bytes.saturating_add(bytes);
        self.wire_elapsed = self.wire_elapsed.saturating_add(elapsed);
        if self.wire_bytes < MIN_SAMPLE_BYTES
            || (self.wire_bytes < SAMPLE_BYTES && self.wire_elapsed < SAMPLE_TIME)
        {
            return self.take_mode_change();
        }
        let wire_rate = self.wire_bytes as f64 / self.wire_elapsed.as_secs_f64();
        let rate_mib = wire_rate / (1 << 20) as f64;
        self.wire_bytes = 0;
        self.wire_elapsed = Duration::ZERO;
        self.last_wire_rate = Some(wire_rate);

        let compress_bytes = self.compress_bytes;
        let saved_bytes = self.saved_bytes;
        let compress_elapsed = self.compress_elapsed;
        self.compress_bytes = 0;
        self.saved_bytes = 0;
        self.compress_elapsed = Duration::ZERO;

        if self.mode == Mode::Skip {
            if self
                .last_save_rate
                .is_some_and(|rate| rate / wire_rate >= RESUME_BENEFIT)
            {
                self.mode = Mode::Lz4;
                self.reset_backoff();
            }
            return self.take_mode_change();
        }

        let rate_mode = rate_target(self.mode, rate_mib);
        if compress_bytes < MIN_SAMPLE_BYTES {
            // Without bulk compression observations in this window, keep pure
            // wire-rate selection except never step up while backing off.
            self.mode = if self.skip_window > 0 && rate_mode > self.mode {
                self.mode
            } else {
                rate_mode
            };
            return self.take_mode_change();
        }

        let current_save_rate = save_rate(saved_bytes, compress_elapsed);
        self.last_save_rate = Some(current_save_rate);
        let benefit = current_save_rate / wire_rate;
        if benefit >= STEP_DOWN_BENEFIT {
            self.unprofitable_windows = 0;
        }

        self.mode = match self.mode {
            Mode::Skip => unreachable!("handled above"),
            Mode::Zstd3 => {
                if rate_mode == Mode::Lz4 {
                    Mode::Lz4
                } else if rate_mode == Mode::Zstd1 || benefit < STEP_DOWN_BENEFIT {
                    Mode::Zstd1
                } else {
                    Mode::Zstd3
                }
            }
            Mode::Zstd1 => {
                if rate_mode == Mode::Lz4 || benefit < STEP_DOWN_BENEFIT {
                    Mode::Lz4
                } else if rate_mode == Mode::Zstd3
                    && self.skip_window == 0
                    && benefit >= STEP_UP_BENEFIT
                {
                    Mode::Zstd3
                } else {
                    Mode::Zstd1
                }
            }
            Mode::Lz4 => {
                if benefit < STEP_DOWN_BENEFIT {
                    if saved_bytes == 0 {
                        if self.skip_window > 0 {
                            Mode::Skip
                        } else {
                            Mode::Lz4
                        }
                    } else {
                        self.unprofitable_windows = self.unprofitable_windows.saturating_add(1);
                        if self.unprofitable_windows >= LOW_GAIN_THRESHOLD {
                            self.skip_window = self.skip_window.max(INITIAL_SKIP_BYTES);
                            self.skip_remaining = self.skip_window;
                            Mode::Skip
                        } else {
                            Mode::Lz4
                        }
                    }
                } else if self.skip_window > 0 {
                    Mode::Lz4
                } else {
                    match rate_mode {
                        Mode::Zstd3 if benefit >= STEP_UP_TWO_BENEFIT => Mode::Zstd3,
                        Mode::Zstd3 | Mode::Zstd1 if benefit >= STEP_UP_BENEFIT => Mode::Zstd1,
                        _ => Mode::Lz4,
                    }
                }
            }
        };
        self.take_mode_change()
    }
}

pub(crate) struct Compressor {
    policy: Policy,
    output: Vec<u8>,
    zstd: Option<(i32, zstd::bulk::Compressor<'static>)>,
}

impl Compressor {
    pub(crate) fn new() -> Self {
        Self {
            policy: Policy::new(),
            output: Vec::new(),
            zstd: None,
        }
    }

    /// True while bulk frames are being skipped under backoff.
    pub(crate) fn is_skipping(&self) -> bool {
        self.policy.is_skipping()
    }

    /// Consume `input_len` from the active skip budget if this frame should be
    /// sent uncompressed without encoding.
    pub(crate) fn try_skip(&mut self, input_len: usize) -> bool {
        self.policy.try_skip(input_len)
    }

    /// Compress `input` unless it is at or below `COMPRESS_MIN` or covered by
    /// active bulk-frame skip backoff. A compressed representation must save
    /// at least 1%, including its prefix.
    pub(crate) fn encode(&mut self, input: &[u8]) -> io::Result<Option<(u8, usize)>> {
        if input.len() <= COMPRESS_MIN || self.policy.try_skip(input.len()) {
            return Ok(None);
        }
        let codec_mode = self.policy.encode_mode();
        let bound = match codec_mode {
            Mode::Lz4 => lz4::block::compress_bound(input.len())? + 4,
            Mode::Zstd1 | Mode::Zstd3 => zstd::zstd_safe::compress_bound(input.len()),
            Mode::Skip => unreachable!("encode_mode maps Skip to Lz4"),
        };
        if self.output.len() < bound {
            self.output
                .try_reserve_exact(bound - self.output.len())
                .map_err(io::Error::other)?;
            self.output.resize(bound, 0);
        }
        let (flag, len, elapsed) = match codec_mode {
            Mode::Lz4 => {
                let start = Instant::now();
                let len = lz4::block::compress_to_buffer(
                    input,
                    Some(lz4::block::CompressionMode::FAST(4)),
                    true,
                    &mut self.output[..bound],
                )?;
                (LZ4, len, start.elapsed())
            }
            Mode::Zstd1 | Mode::Zstd3 => {
                let level = if codec_mode == Mode::Zstd3 { 3 } else { 1 };
                if self.zstd.is_none() {
                    self.zstd = Some((level, zstd::bulk::Compressor::new(level)?));
                }
                let (previous, compressor) = self.zstd.as_mut().expect("initialized above");
                if *previous != level {
                    compressor.set_compression_level(level)?;
                    *previous = level;
                }
                let start = Instant::now();
                let len = compressor.compress_to_buffer(input, &mut self.output[..bound])?;
                (ZSTD, len, start.elapsed())
            }
            Mode::Skip => unreachable!("encode_mode maps Skip to Lz4"),
        };
        let kept = len <= input.len().saturating_sub(input.len().div_ceil(100));
        let saved = if kept { input.len() - len } else { 0 };
        self.policy
            .observe_encode(input.len(), saved, elapsed, kept);
        Ok(kept.then_some((flag, len)))
    }

    pub(crate) fn output(&self, len: usize) -> &[u8] {
        &self.output[..len]
    }

    pub(crate) fn finish_frame(&mut self) {
        // A one-off large request must not keep tens of MiB on every channel.
        if self.output.capacity() > REUSE_LIMIT {
            self.output = Vec::new();
        }
    }

    pub(crate) fn observe_write(&mut self, bytes: usize, elapsed: Duration) -> bool {
        self.policy.observe(bytes, elapsed)
    }

    pub(crate) fn name(&self) -> &'static str {
        match self.policy.mode {
            Mode::Skip => "none",
            Mode::Lz4 => "lz4",
            Mode::Zstd1 => "zstd level 1",
            Mode::Zstd3 => "zstd level 3",
        }
    }
}

/// An LZ4 block decodes to at most this many bytes for each byte it holds:
/// each further byte of a match length adds 255 to the match.
const LZ4_MAX_RATIO: usize = 255;

/// The decoded size an LZ4 frame declares, once it is known to fit `limit`
/// and to be no more than the block could hold.
pub(crate) fn lz4_decoded_size(body: &[u8], limit: usize) -> io::Result<usize> {
    let prefix = body
        .get(..4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing lz4 size prefix"))?;
    let size = u32::from_le_bytes(prefix.try_into().expect("four bytes")) as usize;
    // Check before allocating or asking the C decoder to interpret the block.
    if size >= limit || size > i32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decompressed frame exceeds limit",
        ));
    }
    if size > (body.len() - prefix.len()).saturating_mul(LZ4_MAX_RATIO) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lz4 frame declares more data than its block can hold",
        ));
    }
    Ok(size)
}

pub(crate) fn decode_lz4(body: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let size = lz4_decoded_size(body, limit)?;
    let mut output = Vec::new();
    output.try_reserve_exact(size).map_err(io::Error::other)?;
    output.resize(size, 0);
    let decoded = lz4::block::decompress_to_buffer(body, None, &mut output)?;
    if decoded != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lz4 decoded size does not match its prefix",
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(policy: &mut Policy, mib_per_second: u64) -> bool {
        let bytes = (mib_per_second as usize) << 20;
        policy.observe(bytes, Duration::from_secs(1))
    }

    fn observe_window(
        policy: &mut Policy,
        wire_mib_per_s: u64,
        input_mib: usize,
        saved_fraction: f64,
        compress_mib_per_s: f64,
    ) -> bool {
        let input = input_mib << 20;
        let saved = (input as f64 * saved_fraction).round() as usize;
        let kept = saved >= input.div_ceil(100);
        let elapsed = Duration::from_secs_f64(input_mib as f64 / compress_mib_per_s);
        policy.observe_encode(input, if kept { saved } else { 0 }, elapsed, kept);
        observe(policy, wire_mib_per_s)
    }

    fn deterministic_random(len: usize, mut state: u64) -> Vec<u8> {
        let mut buf = vec![0; len];
        for b in &mut buf {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
        buf
    }

    #[test]
    fn transport_rate_selects_codecs_in_both_directions_with_hysteresis() {
        let mut policy = Policy::new();
        assert_eq!(policy.mode, Mode::Lz4);
        for rate in [256, 200, 175, 150] {
            observe(&mut policy, rate);
            assert_eq!(policy.mode, Mode::Lz4);
        }
        observe(&mut policy, 149);
        assert_eq!(policy.mode, Mode::Zstd1);
        for rate in [150, 175, 199, 200] {
            observe(&mut policy, rate);
            assert_eq!(policy.mode, Mode::Zstd1);
        }
        observe(&mut policy, 201);
        assert_eq!(policy.mode, Mode::Lz4);
        for rate in [64, 100, 112] {
            let mut intermediate = Policy::new();
            assert_eq!(intermediate.mode, Mode::Lz4);
            observe(&mut intermediate, rate);
            assert_eq!(intermediate.mode, Mode::Zstd1);
        }
        observe(&mut policy, 4);
        assert_eq!(policy.mode, Mode::Zstd3);
        for rate in [6, 9, 10] {
            observe(&mut policy, rate);
            assert_eq!(policy.mode, Mode::Zstd3);
        }
        observe(&mut policy, 11);
        assert_eq!(policy.mode, Mode::Zstd1);
        observe(&mut policy, 6);
        assert_eq!(policy.mode, Mode::Zstd1);
        observe(&mut policy, 256);
        assert_eq!(policy.mode, Mode::Lz4);
    }

    #[test]
    fn small_writes_accumulate_without_treating_a_tiny_reply_as_a_rate_probe() {
        let mut policy = Policy::new();
        policy.observe(100, Duration::from_secs(1));
        assert_eq!(policy.mode, Mode::Lz4);
        policy.observe(64 << 10, Duration::from_millis(100));
        assert_eq!(policy.mode, Mode::Zstd3);
    }

    #[test]
    fn all_modes_recover_immediately_after_random_data_and_bound_buffer_reuse() {
        let random = deterministic_random(128 << 10, 0x123456789abcdef);
        let text = b"the next block is compressible\n".repeat(8192);
        let mut compressor = Compressor::new();
        for mode in [Mode::Lz4, Mode::Zstd1, Mode::Zstd3, Mode::Lz4] {
            compressor.policy.mode = mode;
            assert!(compressor.encode(&random).unwrap().is_none());
            let (flag, len) = compressor.encode(&text).unwrap().unwrap();
            let decoded = if flag == LZ4 {
                decode_lz4(compressor.output(len), text.len() + 1).unwrap()
            } else {
                zstd::bulk::decompress(compressor.output(len), text.len()).unwrap()
            };
            assert_eq!(decoded, text);
        }
        compressor.encode(&vec![0; REUSE_LIMIT + 1]).unwrap();
        compressor.finish_frame();
        assert_eq!(compressor.output.capacity(), 0);
    }

    #[test]
    fn incompressible_backoff_grows_exponentially_caps_and_resets_on_probe() {
        let mut policy = Policy::new();
        let frame = 1 << 20;

        // First low-gain frame does not activate backoff.
        assert!(!policy.try_skip(frame));
        policy.observe_encode(frame, 0, Duration::from_millis(1), false);
        assert!(!policy.is_skipping());
        assert_eq!(policy.skip_window, 0);

        // Second consecutive low-gain frame starts backoff at 4 MiB.
        assert!(!policy.try_skip(frame));
        policy.observe_encode(frame, 0, Duration::from_millis(1), false);
        assert_eq!(policy.skip_window, 4 << 20);
        assert_eq!(policy.skip_remaining, 4 << 20);

        for expected_mib in [4usize, 8, 16, 32, 64, 64] {
            assert_eq!(policy.skip_window, expected_mib << 20);
            for _ in 0..expected_mib {
                assert!(policy.try_skip(frame));
            }
            // One reprobe frame runs as soon as the byte budget drains.
            assert!(!policy.try_skip(frame));
            policy.observe_encode(frame, 0, Duration::from_millis(1), false);
        }
        assert_eq!(policy.skip_window, MAX_SKIP_BYTES);

        // Drain the capped window, then succeed on the reprobe.
        for _ in 0..64 {
            assert!(policy.try_skip(frame));
        }
        assert!(!policy.try_skip(frame));
        policy.observe_encode(frame, frame / 2, Duration::from_millis(1), true);
        assert!(!policy.is_skipping());
        assert_eq!(policy.skip_window, 0);
        assert_eq!(policy.low_gain_streak, 0);

        // A single low-gain frame after recovery must not skip again.
        policy.observe_encode(frame, 0, Duration::from_millis(1), false);
        assert!(!policy.is_skipping());
    }

    #[test]
    fn compressor_encode_skips_during_backoff_and_recovers_on_reprobe() {
        let random = deterministic_random(1 << 20, 0xfedcba9876543210);
        let line = b"{\"event\":\"transfer\",\"status\":\"ok\",\"path\":\"/data/shard.json\"}\n";
        let mut text = line.repeat((1usize << 20).div_ceil(line.len()));
        text.truncate(1 << 20);
        assert_eq!(text.len(), 1 << 20);
        let mut compressor = Compressor::new();

        assert!(compressor.encode(&random).unwrap().is_none());
        assert!(!compressor.is_skipping());
        assert!(compressor.encode(&random).unwrap().is_none());
        assert!(compressor.is_skipping());
        assert_eq!(compressor.policy.skip_remaining, INITIAL_SKIP_BYTES);

        // 4 x 1 MiB frames are skipped without compressing, even though text is compressible.
        for _ in 0..4 {
            assert!(compressor.encode(&text).unwrap().is_none());
        }
        assert!(!compressor.is_skipping());

        // The 5th frame reprobes, compresses, decodes cleanly, and clears backoff.
        let (flag, len) = compressor.encode(&text).unwrap().unwrap();
        assert_eq!(flag, LZ4);
        assert_eq!(
            decode_lz4(compressor.output(len), text.len() + 1).unwrap(),
            text
        );
        assert_eq!(compressor.policy.skip_window, 0);
        assert!(compressor.encode(&text).unwrap().is_some());
    }

    #[test]
    fn small_frames_bypass_backoff_and_arm_prompt_bulk_recovery() {
        let mut policy = Policy::new();
        let bulk = 1 << 20;
        let small = 8 << 10;

        // Small incompressible frames never initiate backoff.
        for _ in 0..10 {
            assert!(!policy.try_skip(small));
            policy.observe_encode(small, 0, Duration::from_micros(5), false);
        }
        assert!(!policy.is_skipping());
        assert_eq!(policy.low_gain_streak, 0);

        // Drive bulk backoff to the 64 MiB cap.
        policy.skip_window = MAX_SKIP_BYTES;
        policy.skip_remaining = MAX_SKIP_BYTES;
        policy.low_gain_streak = LOW_GAIN_THRESHOLD;

        // A small incompressible frame is still attempted and does not disrupt backoff.
        assert!(!policy.try_skip(small));
        policy.observe_encode(small, 0, Duration::from_micros(5), false);
        assert_eq!(policy.skip_remaining, MAX_SKIP_BYTES);

        // A small compressible metadata batch arms an immediate bulk reprobe.
        assert!(!policy.try_skip(small));
        policy.observe_encode(small, 6 << 10, Duration::from_micros(5), true);
        assert_eq!(policy.skip_remaining, 0);
        assert_eq!(policy.skip_window, MAX_SKIP_BYTES);

        // If the next bulk frame is still incompressible, backoff stays at 64 MiB.
        assert!(!policy.try_skip(bulk));
        policy.observe_encode(bulk, 0, Duration::from_millis(1), false);
        assert_eq!(policy.skip_remaining, MAX_SKIP_BYTES);

        // In Mode::Skip on a medium link (50 MiB/s), a profitable small frame arms reprobe.
        policy.mode = Mode::Skip;
        policy.last_wire_rate = Some((50 << 20) as f64);
        policy.observe_encode(small, 6 << 10, Duration::from_micros(5), true);
        assert_eq!(policy.skip_remaining, 0);

        // Next bulk compressible frame resumes Mode::Lz4 immediately.
        policy.observe_encode(bulk, 768 << 10, Duration::from_millis(1), true);
        assert_eq!(policy.mode, Mode::Lz4);
        assert_eq!(policy.skip_window, 0);

        // In Mode::Skip on a 2 GiB/s link, an unprofitable small frame does not clear skip budget.
        policy.mode = Mode::Skip;
        policy.last_wire_rate = Some((2000 << 20) as f64);
        policy.skip_window = MAX_SKIP_BYTES;
        policy.skip_remaining = MAX_SKIP_BYTES;
        policy.observe_encode(small, 4 << 10, Duration::from_micros(20), true);
        assert_eq!(policy.skip_remaining, MAX_SKIP_BYTES);
    }

    #[test]
    fn codec_selection_weighs_ratio_and_cpu_across_link_speeds() {
        // Highly compressible text/JSON (70-80% saved).
        let mut slow = Policy::new();
        observe_window(&mut slow, 4, 4, 0.70, 1200.0);
        assert_eq!(slow.mode, Mode::Zstd3);
        observe_window(&mut slow, 4, 4, 0.80, 200.0);
        assert_eq!(slow.mode, Mode::Zstd3);

        let mut medium = Policy::new();
        observe_window(&mut medium, 80, 4, 0.70, 1200.0);
        assert_eq!(medium.mode, Mode::Zstd1);
        observe_window(&mut medium, 80, 4, 0.75, 450.0);
        assert_eq!(medium.mode, Mode::Zstd1);

        let mut fast = Policy::new();
        observe_window(&mut fast, 250, 4, 0.70, 1200.0);
        assert_eq!(fast.mode, Mode::Lz4);

        // Ultra-fast link faster than LZ4 savings rate: enters Mode::Skip after 2 windows,
        // then resumes immediately when the wire slows down.
        let mut ultrafast = Policy::new();
        observe_window(&mut ultrafast, 2000, 4, 0.70, 1000.0);
        assert_eq!(ultrafast.mode, Mode::Lz4);
        observe_window(&mut ultrafast, 2000, 4, 0.70, 1000.0);
        assert_eq!(ultrafast.mode, Mode::Skip);
        assert_eq!(ultrafast.skip_window, INITIAL_SKIP_BYTES);
        assert!(observe(&mut ultrafast, 100));
        assert_eq!(ultrafast.mode, Mode::Lz4);
        assert_eq!(ultrafast.skip_window, 0);

        // Barely compressible (2% saved) on a slow link (4 MiB/s): LZ4 benefit = 3.0
        // (between STEP_UP_BENEFIT and STEP_UP_TWO_BENEFIT) -> steps to Zstd1, not Zstd3.
        let mut slow_barely = Policy::new();
        observe_window(&mut slow_barely, 4, 4, 0.02, 600.0);
        assert_eq!(slow_barely.mode, Mode::Zstd1);
        // Zstd1 benefit = 0.02 * 300 / 4 = 1.5 -> stays in Zstd1 without flapping.
        observe_window(&mut slow_barely, 4, 4, 0.02, 300.0);
        assert_eq!(slow_barely.mode, Mode::Zstd1);

        // Barely compressible (2% saved) on a medium link (80 MiB/s): Zstd3 steps down
        // Zstd3 -> Zstd1 -> Lz4 -> Skip instead of burning CPU.
        let mut med_barely = Policy::new();
        med_barely.mode = Mode::Zstd3;
        med_barely.reported_mode = Mode::Zstd3;
        observe_window(&mut med_barely, 80, 4, 0.02, 200.0);
        assert_eq!(med_barely.mode, Mode::Zstd1);
        observe_window(&mut med_barely, 80, 4, 0.02, 400.0);
        assert_eq!(med_barely.mode, Mode::Lz4);
        observe_window(&mut med_barely, 80, 4, 0.02, 800.0);
        assert_eq!(med_barely.mode, Mode::Lz4);
        observe_window(&mut med_barely, 80, 4, 0.02, 800.0);
        assert_eq!(med_barely.mode, Mode::Skip);

        // Reprobe that is still barely compressible doubles backoff and stays in Skip.
        med_barely.skip_remaining = 0;
        med_barely.observe_encode(4 << 20, (4 << 20) / 50, Duration::from_millis(5), true);
        assert_eq!(med_barely.mode, Mode::Skip);
        assert_eq!(med_barely.skip_window, 8 << 20);

        // Profitable reprobe exits Skip -> Lz4 and reports the change on the next write.
        med_barely.skip_remaining = 0;
        med_barely.observe_encode(4 << 20, 3 << 20, Duration::from_millis(4), true);
        assert_eq!(med_barely.mode, Mode::Lz4);
        assert_eq!(med_barely.skip_window, 0);
        assert!(med_barely.observe(1024, Duration::from_millis(1)));
        assert!(!med_barely.observe(1024, Duration::from_millis(1)));
    }

    #[test]
    fn incompressible_data_stops_step_up_and_does_not_wake_on_slowdown() {
        let mut policy = Policy::new();
        // A single incompressible frame on a 4 MiB/s link blocks stepping up without skipping.
        observe_window(&mut policy, 4, 4, 0.0, 2000.0);
        assert_eq!(policy.mode, Mode::Lz4);
        assert!(!policy.is_skipping());

        // Second consecutive incompressible frame enters backoff and Mode::Skip.
        observe_window(&mut policy, 4, 4, 0.0, 2000.0);
        assert_eq!(policy.mode, Mode::Skip);
        assert_eq!(policy.skip_window, INITIAL_SKIP_BYTES);

        // Wire slowdown with last_save_rate == 0.0 must not wake Mode::Skip.
        assert!(!observe(&mut policy, 1));
        assert_eq!(policy.mode, Mode::Skip);

        // While backing off in Zstd1 with no encoded bytes in the window, slow wire
        // samples must not step up to Zstd3, while fast samples still step down to Lz4.
        let mut backing_off = Policy::new();
        backing_off.mode = Mode::Zstd1;
        backing_off.reported_mode = Mode::Zstd1;
        backing_off.skip_window = INITIAL_SKIP_BYTES;
        backing_off.skip_remaining = INITIAL_SKIP_BYTES;
        observe(&mut backing_off, 2);
        assert_eq!(backing_off.mode, Mode::Zstd1);
        observe(&mut backing_off, 250);
        assert_eq!(backing_off.mode, Mode::Lz4);
    }

    #[test]
    fn benefit_hysteresis_prevents_flapping_on_jittery_samples() {
        let mut lz4 = Policy::new();
        let mut zstd1 = Policy::new();
        zstd1.mode = Mode::Zstd1;
        zstd1.reported_mode = Mode::Zstd1;
        let mut zstd3 = Policy::new();
        zstd3.mode = Mode::Zstd3;
        zstd3.reported_mode = Mode::Zstd3;

        // Benefits inside [0.8, 2.0) hold steady across all active codecs.
        for benefit in [0.85, 1.9, 0.81, 1.75, 1.0, 1.99] {
            assert!(!observe_window(&mut lz4, 100, 4, 0.5, benefit * 200.0));
            assert_eq!(lz4.mode, Mode::Lz4);
            assert!(!observe_window(&mut zstd1, 4, 4, 0.5, benefit * 8.0));
            assert_eq!(zstd1.mode, Mode::Zstd1);
            assert!(!observe_window(&mut zstd3, 4, 4, 0.5, benefit * 8.0));
            assert_eq!(zstd3.mode, Mode::Zstd3);
        }

        // Single glitch window below STEP_DOWN_BENEFIT in Lz4 resets on recovery.
        assert!(!observe_window(&mut lz4, 100, 4, 0.5, 100.0)); // benefit = 0.5
        assert_eq!(lz4.mode, Mode::Lz4);
        assert_eq!(lz4.unprofitable_windows, 1);
        assert!(!observe_window(&mut lz4, 100, 4, 0.5, 300.0)); // benefit = 1.5
        assert_eq!(lz4.mode, Mode::Lz4);
        assert_eq!(lz4.unprofitable_windows, 0);

        // Benefits below RESUME_BENEFIT (1.25) keep Mode::Skip steady.
        let mut skipped = Policy::new();
        skipped.mode = Mode::Skip;
        skipped.reported_mode = Mode::Skip;
        skipped.last_wire_rate = Some((100 << 20) as f64);
        skipped.skip_window = INITIAL_SKIP_BYTES;
        for benefit in [0.9, 1.1, 1.24] {
            skipped.skip_remaining = 0;
            let elapsed = Duration::from_secs_f64(2.0 / (benefit * 100.0));
            skipped.observe_encode(4 << 20, 2 << 20, elapsed, true);
            assert_eq!(skipped.mode, Mode::Skip);
        }
    }

    #[test]
    fn compress_min_and_zero_elapsed_edge_cases() {
        let mut compressor = Compressor::new();
        for len in [0, 1, 256, COMPRESS_MIN] {
            let input = vec![b'a'; len];
            assert!(compressor.encode(&input).unwrap().is_none());
        }
        assert_eq!(compressor.output.capacity(), 0);
        assert_eq!(compressor.policy.compress_bytes, 0);

        let over = vec![b'a'; COMPRESS_MIN + 1];
        let (flag, len) = compressor.encode(&over).unwrap().unwrap();
        assert_eq!(flag, LZ4);
        assert_eq!(
            decode_lz4(compressor.output(len), over.len() + 1).unwrap(),
            over
        );

        // Zero write elapsed time is ignored without altering mode.
        let mut policy = Policy::new();
        assert!(!policy.observe(8 << 20, Duration::ZERO));
        assert_eq!(policy.mode, Mode::Lz4);
        assert!(policy.last_wire_rate.is_none());

        // Zero compression elapsed time with positive savings yields infinite benefit.
        policy.observe_encode(4 << 20, 2 << 20, Duration::ZERO, true);
        assert!(observe(&mut policy, 4));
        assert_eq!(policy.mode, Mode::Zstd3);

        // Zero compression elapsed time with zero savings yields 0.0 benefit (not NaN).
        let mut zero_saved = Policy::new();
        zero_saved.observe_encode(4 << 20, 0, Duration::ZERO, false);
        assert!(!observe(&mut zero_saved, 4));
        assert_eq!(zero_saved.mode, Mode::Lz4);
        assert_eq!(zero_saved.last_save_rate, Some(0.0));
        zero_saved.observe_encode(4 << 20, 0, Duration::ZERO, false);
        assert!(observe(&mut zero_saved, 4));
        assert_eq!(zero_saved.mode, Mode::Skip);

        // Zero-elapsed profitable reprobe exits Mode::Skip cleanly.
        zero_saved.skip_remaining = 0;
        zero_saved.observe_encode(4 << 20, 2 << 20, Duration::ZERO, true);
        assert_eq!(zero_saved.mode, Mode::Lz4);
        assert_eq!(zero_saved.skip_window, 0);
    }

    #[test]
    fn lz4_rejects_large_claims_truncation_and_false_lengths() {
        for body in [&[][..], &[0, 1, 2][..], &u32::MAX.to_le_bytes()[..]] {
            assert!(decode_lz4(body, 1024).is_err());
        }
        let data = vec![b'x'; 1024];
        let body = lz4::block::compress(&data, None, true).unwrap();
        assert!(decode_lz4(&body, 1024).is_err());
        assert_eq!(decode_lz4(&body, 1025).unwrap(), data);
        assert!(decode_lz4(&body[..body.len() - 1], 1025).is_err());
        let mut false_size = body;
        false_size[..4].copy_from_slice(&1025u32.to_le_bytes());
        assert!(decode_lz4(&false_size, 1026).is_err());
    }
}
