//! Per-channel transport compression. Near a peer, selection uses time spent
//! writing wire bytes, not the content's compression ratio or time spent
//! compressing it.
//!
//! Far from it, that time says little. Most of a small copy is written before
//! the first byte arrives, and later writes seldom wait either: a connection
//! has only a few requests on their way, which fit in its send buffer. So a
//! slow link looks fast. What is known early is how long a round trip takes,
//! and the links to distant machines are mostly slower than compression. There
//! a channel starts with a stronger codec, and changes to a faster one once
//! what gets through or its own work shows that it should.

use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub const ZSTD: u8 = 1;
pub const LZ4: u8 = 2;
const REUSE_LIMIT: usize = 8 << 20;
const MIN_SAMPLE_BYTES: usize = 64 << 10;
const SAMPLE_BYTES: usize = 4 << 20;
const SAMPLE_TIME: Duration = Duration::from_millis(100);
/// The shortest round trip that counts as far. Machines in one building or
/// data center answer sooner, even over SSH.
const FAR: Duration = Duration::from_millis(2);
/// The most of its time that a far channel may spend on compressing. Beyond
/// that a faster codec gets more through.
const MOST_WORK: f64 = 0.6;

/// How far the peer of some connections is, once one of them has found out.
/// Clones share it.
#[derive(Clone, Debug, Default)]
pub struct Distance(Arc<OnceLock<bool>>);

impl Distance {
    /// The first round trip decides: later ones may have waited behind data.
    pub fn measured(&self, round_trip: Duration) {
        self.set_far(round_trip >= FAR);
    }

    pub fn set_far(&self, far: bool) {
        let _ = self.0.set(far);
    }

    pub fn is_far(&self) -> bool {
        self.0.get().copied().unwrap_or(false)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Lz4,
    Zstd1,
    Zstd3,
}

struct Policy {
    mode: Mode,
    bytes: usize,
    elapsed: Duration,
}

impl Policy {
    fn new() -> Self {
        Self {
            mode: Mode::Lz4,
            bytes: 0,
            elapsed: Duration::ZERO,
        }
    }

    fn observe(&mut self, bytes: usize, elapsed: Duration) -> bool {
        if elapsed.is_zero() {
            return false;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.elapsed = self.elapsed.saturating_add(elapsed);
        if self.bytes < MIN_SAMPLE_BYTES
            || (self.bytes < SAMPLE_BYTES && self.elapsed < SAMPLE_TIME)
        {
            return false;
        }
        let rate = self.bytes as f64 / self.elapsed.as_secs_f64() / (1 << 20) as f64;
        self.bytes = 0;
        self.elapsed = Duration::ZERO;
        // Per-channel MiB/s thresholds with hysteresis. Favor Zstd on
        // intermediate-speed paths. Writes include encryption and receiver pressure;
        // this is an effective drain rate, not the physical interface speed.
        let next = match self.mode {
            _ if rate < 6.0 => Mode::Zstd3,
            _ if rate > 200.0 => Mode::Lz4,
            Mode::Lz4 if rate < 150.0 => Mode::Zstd1,
            Mode::Zstd3 if rate > 10.0 => Mode::Zstd1,
            current => current,
        };
        let changed = next != self.mode;
        self.mode = next;
        changed
    }
}

/// What a far channel sends with.
struct FarPolicy {
    mode: Mode,
    /// Since when `bytes` were sent and `work` was spent compressing them.
    since: Option<Instant>,
    bytes: usize,
    work: Duration,
}

impl FarPolicy {
    fn new() -> Self {
        Self {
            mode: Mode::Zstd3,
            since: None,
            bytes: 0,
            work: Duration::ZERO,
        }
    }

    /// Take a frame of `bytes` into account that took `work` to compress and
    /// was written by `now`. Whether the mode changed.
    fn observe(&mut self, bytes: usize, work: Duration, now: Instant) -> bool {
        self.bytes = self.bytes.saturating_add(bytes);
        self.work = self.work.saturating_add(work);
        let since = *self
            .since
            .get_or_insert_with(|| now.checked_sub(work).unwrap_or(now));
        let elapsed = now.saturating_duration_since(since);
        if elapsed < SAMPLE_TIME {
            return false;
        }
        let rate = self.bytes as f64 / elapsed.as_secs_f64() / (1 << 20) as f64;
        let work = self.work.as_secs_f64() / elapsed.as_secs_f64();
        (self.since, self.bytes, self.work) = (Some(now), 0, Duration::ZERO);
        let next = Self::choose(self.mode, rate, work);
        let changed = next != self.mode;
        self.mode = next;
        changed
    }

    /// The thresholds are those of `Policy`, but here `rate` is what got
    /// through in MiB/s, pauses included, and `work` the share of the time
    /// that compressing took.
    fn choose(mode: Mode, rate: f64, work: f64) -> Mode {
        // About how much more work the next stronger codec is, which has more
        // to read for as many bytes sent.
        let fits = |times: f64| work * times <= MOST_WORK;
        match mode {
            Mode::Zstd3 if work > MOST_WORK || rate > 10.0 => Mode::Zstd1,
            Mode::Zstd1 if work > MOST_WORK || rate > 200.0 => Mode::Lz4,
            Mode::Zstd1 if rate < 6.0 && fits(1.3) => Mode::Zstd3,
            Mode::Lz4 if rate < 150.0 && fits(2.6) => Mode::Zstd1,
            current => current,
        }
    }
}

pub struct Compressor {
    policy: Policy,
    distance: Distance,
    far: FarPolicy,
    /// How long the last frame took to compress.
    work: Duration,
    output: Vec<u8>,
    zstd: Option<(i32, zstd::bulk::Compressor<'static>)>,
}

impl Default for Compressor {
    fn default() -> Self {
        Self::new()
    }
}

impl Compressor {
    pub fn new() -> Self {
        Self::to(Distance::default())
    }

    /// For a channel to a peer at this distance, which may not be known yet.
    pub fn to(distance: Distance) -> Self {
        Self {
            policy: Policy::new(),
            distance,
            far: FarPolicy::new(),
            work: Duration::ZERO,
            output: Vec::new(),
            zstd: None,
        }
    }

    pub fn distance(&self) -> &Distance {
        &self.distance
    }

    fn mode(&self) -> Mode {
        if self.distance.is_far() {
            self.far.mode
        } else {
            self.policy.mode
        }
    }

    pub fn output_bound(&self, len: usize) -> io::Result<usize> {
        Self::bound(self.mode(), len)
    }

    fn bound(mode: Mode, len: usize) -> io::Result<usize> {
        match mode {
            Mode::Lz4 => Ok(lz4::block::compress_bound(len)? + 4),
            _ => Ok(zstd::zstd_safe::compress_bound(len)),
        }
    }

    /// Every eligible frame is attempted, including after incompressible data.
    /// A compressed representation must save at least 1%, including its prefix.
    pub fn encode(&mut self, input: &[u8]) -> io::Result<Option<(u8, usize)>> {
        let start = Instant::now();
        let encoded = self.encode_as(self.mode(), input);
        self.work = start.elapsed();
        encoded
    }

    fn encode_as(&mut self, mode: Mode, input: &[u8]) -> io::Result<Option<(u8, usize)>> {
        let bound = Self::bound(mode, input.len())?;
        if self.output.len() < bound {
            self.output
                .try_reserve_exact(bound - self.output.len())
                .map_err(io::Error::other)?;
            self.output.resize(bound, 0);
        }
        let (flag, len) = match mode {
            Mode::Lz4 => (
                LZ4,
                lz4::block::compress_to_buffer(
                    input,
                    Some(lz4::block::CompressionMode::FAST(4)),
                    true,
                    &mut self.output[..bound],
                )?,
            ),
            mode => {
                let level = if mode == Mode::Zstd3 { 3 } else { 1 };
                if self.zstd.is_none() {
                    self.zstd = Some((level, zstd::bulk::Compressor::new(level)?));
                }
                let (previous, compressor) = self.zstd.as_mut().expect("initialized above");
                if *previous != level {
                    compressor.set_compression_level(level)?;
                    *previous = level;
                }
                (
                    ZSTD,
                    compressor.compress_to_buffer(input, &mut self.output[..bound])?,
                )
            }
        };
        Ok((len <= input.len().saturating_sub(input.len().div_ceil(100))).then_some((flag, len)))
    }

    /// Lend the compressor an allocation whose original contents are no
    /// longer needed. Swap it back after writing the frame.
    pub fn swap_output(&mut self, buffer: &mut Vec<u8>) {
        std::mem::swap(&mut self.output, buffer);
    }

    pub fn output(&self, len: usize) -> &[u8] {
        &self.output[..len]
    }

    pub fn finish_frame(&mut self) {
        // A one-off large request must not keep tens of MiB on every channel.
        if self.output.capacity() > REUSE_LIMIT {
            self.output = Vec::new();
        }
    }

    /// The frame encoded last was written, in `elapsed`. Whether another codec
    /// follows.
    pub fn observe_write(&mut self, bytes: usize, elapsed: Duration) -> bool {
        if self.distance.is_far() {
            let work = std::mem::take(&mut self.work);
            return self.far.observe(bytes, work, Instant::now());
        }
        self.policy.observe(bytes, elapsed)
    }

    pub fn name(&self) -> &'static str {
        match self.mode() {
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
pub fn lz4_decoded_size(body: &[u8], limit: usize) -> io::Result<usize> {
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

pub fn decode_lz4(body: &[u8], limit: usize) -> io::Result<Vec<u8>> {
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

    fn observe(policy: &mut Policy, mib_per_second: u64) {
        let bytes = (mib_per_second as usize) << 20;
        policy.observe(bytes, Duration::from_secs(1));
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
    fn a_far_channel_stays_with_the_stronger_codec_unless_it_or_the_work_is_in_the_way() {
        use Mode::*;
        for (mode, rate, work, next) in [
            // A slow link, and one that carries more than the codec saves.
            (Zstd3, 0.1, 0.01, Zstd3),
            (Zstd3, 10.0, 0.5, Zstd3),
            (Zstd3, 11.0, 0.1, Zstd1),
            (Zstd1, 199.0, 0.1, Zstd1),
            (Zstd1, 201.0, 0.1, Lz4),
            // Compressing takes most of the time.
            (Zstd3, 3.0, 0.7, Zstd1),
            (Zstd1, 30.0, 0.7, Lz4),
            // Back, if there is time for it, and with some hysteresis.
            (Lz4, 100.0, 0.2, Zstd1),
            (Lz4, 100.0, 0.3, Lz4),
            (Lz4, 160.0, 0.1, Lz4),
            (Zstd1, 5.0, 0.4, Zstd3),
            (Zstd1, 5.0, 0.5, Zstd1),
            (Zstd1, 8.0, 0.1, Zstd1),
        ] {
            assert_eq!(
                FarPolicy::choose(mode, rate, work),
                next,
                "{mode:?} {rate} {work}"
            );
        }
    }

    #[test]
    fn a_far_channel_counts_what_gets_through_and_not_how_soon_a_buffer_takes_it() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let work = Duration::from_millis(1);
        // Each of 16 connections over 20 Mbit/s sends little, in writes that
        // take no time.
        let mut slow = FarPolicy::new();
        for i in 0..100 {
            assert!(!slow.observe(30 << 10, work, at(i * 200)));
        }
        assert_eq!(slow.mode, Mode::Zstd3);
        // 100 MiB/s, and compressing is the smaller part of it.
        let mut fast = FarPolicy::new();
        for i in 1..=30 {
            fast.observe(1 << 20, 3 * work, at(i * 10));
        }
        assert_eq!(fast.mode, Mode::Zstd1);
    }

    #[test]
    fn channels_learn_together_how_far_their_peer_is_and_the_first_time_counts() {
        let text = b"the next block is compressible\n".repeat(64);
        let distance = Distance::default();
        let mut channels = [0; 2].map(|_| Compressor::to(distance.clone()));
        let mut codecs = || {
            channels
                .each_mut()
                .map(|c| c.encode(&text).unwrap().unwrap().0)
        };
        assert_eq!(codecs(), [LZ4; 2], "it is not known yet");
        distance.measured(FAR);
        assert_eq!(codecs(), [ZSTD; 2]);
        distance.measured(Duration::from_micros(300));
        assert_eq!(codecs(), [ZSTD; 2]);

        let near = Distance::default();
        near.measured(FAR - Duration::from_nanos(1));
        // Behind data of its own.
        near.measured(Duration::from_secs(1));
        assert!(!near.is_far());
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
        let mut random = vec![0; 128 << 10];
        let mut state = 0x123456789abcdefu64;
        for b in &mut random {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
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
