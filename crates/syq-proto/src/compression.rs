//! Per-channel transport compression. Selection uses time spent writing wire
//! bytes, not the content's compression ratio or time spent compressing it.
//!
//! That finds out soon enough that a link is slow where large files are sent,
//! which fill the send buffers. Small ones seldom do: most of a small copy is
//! written before the first byte arrives, and later writes do not wait either,
//! as a connection has only a few requests on their way. What is known early is
//! how long a round trip takes, and links to distant machines are mostly slower
//! than compression. So the channels to one start with Zstd for all but large
//! files. They stop as soon as they get so much through together, or have so
//! much to do, that LZ4 is the better choice. Listings go out before even that
//! is known, and get Zstd wherever they go (`Content::Listing`).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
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
/// A link is fast if it gets this much through in this time. On slow ones, send
/// buffers alone took up to half of it at once.
const FAST_BYTES: usize = 8 << 20;
const FAST_TIME: Duration = Duration::from_millis(100);
/// So is one that keeps this share of the processors at work, whatever it could
/// get through otherwise.
const BUSY: f64 = 0.8;
/// The least time that shows it.
const BUSY_TIME: Duration = Duration::from_millis(50);

/// What the channels of a copy to one peer know about the way there. Clones
/// share it.
#[derive(Clone, Debug, Default)]
pub struct Link(Arc<LinkState>);

#[derive(Debug, Default)]
struct LinkState {
    far: OnceLock<bool>,
    fast: AtomicBool,
    sample: Mutex<Option<Sample>>,
}

/// What all the channels sent since some moment, and the time that this
/// process had used by then.
#[derive(Debug)]
struct Sample {
    since: Instant,
    used: Duration,
    bytes: usize,
}

impl Link {
    /// The first round trip decides: later ones may have waited behind data.
    pub fn measured(&self, round_trip: Duration) {
        self.set_far(round_trip >= FAR);
    }

    pub fn set_far(&self, far: bool) {
        let _ = self.0.far.set(far);
    }

    pub fn is_far(&self) -> bool {
        self.0.far.get().copied().unwrap_or(false)
    }

    /// Whether it is likely to be slower than compression. Once it was found
    /// to be fast, it stays so: a pause would look like a slow link.
    fn is_slow(&self) -> bool {
        self.is_far() && !self.0.fast.load(Ordering::Relaxed)
    }

    /// A frame is about to be compressed.
    fn begin(&self) {
        if self.is_slow() {
            self.begin_at(Instant::now(), processor_time);
        }
    }

    fn begin_at(&self, since: Instant, used: impl FnOnce() -> Duration) {
        self.sample().get_or_insert_with(|| Sample {
            since,
            used: used(),
            bytes: 0,
        });
    }

    /// A frame of `bytes` was written.
    fn sent(&self, bytes: usize) {
        if self.is_slow() {
            self.sent_at(bytes, Instant::now(), processor_time, processors());
        }
    }

    /// `used` gives the processor time of this process, once it can count.
    fn sent_at(
        &self,
        bytes: usize,
        now: Instant,
        used: impl FnOnce() -> Duration,
        processors: usize,
    ) {
        let mut current = self.sample();
        let Some(sample) = current.as_mut() else {
            return;
        };
        sample.bytes += bytes;
        let elapsed = now.saturating_duration_since(sample.since);
        let busy = || {
            let used = used().saturating_sub(sample.used);
            used.as_secs_f64() >= BUSY * elapsed.as_secs_f64() * processors as f64
        };
        if (sample.bytes >= FAST_BYTES && elapsed <= FAST_TIME) || (elapsed >= BUSY_TIME && busy())
        {
            self.0.fast.store(true, Ordering::Relaxed);
        } else if elapsed >= FAST_TIME {
            *current = None;
        }
    }

    fn sample(&self) -> MutexGuard<'_, Option<Sample>> {
        self.0.sample.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How many processors this process may use. Finding out reads files.
fn processors() -> usize {
    static PROCESSORS: OnceLock<usize> = OnceLock::new();
    *PROCESSORS.get_or_init(|| {
        // Tests of what is compressed how must not depend on how busy they are.
        #[cfg(debug_assertions)]
        if let Some(count) = std::env::var("SYQ_TEST_PROCESSORS")
            .ok()
            .and_then(|n| n.parse().ok())
        {
            return count;
        }
        std::thread::available_parallelism().map_or(1, usize::from)
    })
}

/// The processor time that this process has used.
fn processor_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec to write to.
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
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

/// What a message carries, which decides how it is compressed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Content {
    /// Part of one large file. Others like it follow and fill the send buffers,
    /// so what writing them shows is enough.
    PartOfFile,
    /// What an end finds in its file system, as it is asked for at the start of
    /// a copy. It goes out before anybody knows how far the peer is, and can be
    /// nearly all that a copy sends. Even where a network is fast, compressing it
    /// well takes no time to speak of: 0.1 ms more for a thousand entries.
    Listing,
    #[default]
    Other,
}

pub struct Compressor {
    policy: Policy,
    link: Link,
    content: Content,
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
        Self::over(Link::default())
    }

    /// For a channel over this link.
    pub fn over(link: Link) -> Self {
        Self {
            policy: Policy::new(),
            link,
            content: Content::default(),
            output: Vec::new(),
            zstd: None,
        }
    }

    pub fn link(&self) -> &Link {
        &self.link
    }

    /// What the frames that follow carry.
    pub fn set_content(&mut self, content: Content) {
        self.content = content;
    }

    fn mode(&self) -> Mode {
        match self.policy.mode {
            Mode::Lz4 if self.content == Content::Listing => Mode::Zstd1,
            Mode::Lz4 if self.content == Content::Other && self.link.is_slow() => Mode::Zstd1,
            // Writes that did take long can have led to an even stronger one.
            mode => mode,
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
        if self.content != Content::PartOfFile {
            self.link.begin();
        }
        // Another channel can find the link to be fast at any moment.
        let mode = self.mode();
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

    /// A frame was written, however long it took. Parts of large files do not
    /// count: they can fill all send buffers at once, also on a slow link.
    pub fn sent(&self, bytes: usize) {
        if self.content != Content::PartOfFile {
            self.link.sent(bytes);
        }
    }

    pub fn observe_write(&mut self, bytes: usize, elapsed: Duration) -> bool {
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

    /// Whether a link is fast after these frames, each with its bytes, when it
    /// was written, and the processor time used until then.
    fn is_fast(processors: usize, frames: &[(usize, u64, u64)]) -> bool {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let link = Link::default();
        link.set_far(true);
        for &(bytes, written, used) in frames {
            // The channels take turns: they share what they find out.
            let channel = link.clone();
            channel.begin_at(start + ms(written), || ms(used));
            channel.sent_at(bytes, start + ms(written), || ms(used), processors);
        }
        !link.is_slow()
    }

    #[test]
    fn a_link_is_fast_if_much_gets_through_in_a_short_time() {
        let mib = |n: usize| n << 20;
        assert!(!is_fast(4, &[(mib(4), 0, 0), (mib(3), 90, 9)]));
        assert!(is_fast(4, &[(mib(4), 0, 0), (mib(4), 90, 9)]));
        assert!(is_fast(4, &[(mib(4), 0, 0), (mib(4), 100, 9)]));
        // As much, but in a longer time: a write that had to wait.
        assert!(!is_fast(4, &[(mib(4), 0, 0), (mib(4), 101, 9)]));
        assert!(!is_fast(4, &[(mib(4), 0, 0), (mib(40), 1500, 9)]));
        // The next sample starts anew, and what is found out stays.
        let late = [(mib(4), 0, 0), (mib(4), 1500, 9), (mib(1), 1600, 9)];
        assert!(!is_fast(4, &late));
        assert!(is_fast(4, &[&late[..], &[(mib(7), 1650, 9)]].concat()));
        assert!(is_fast(4, &[(mib(8), 0, 0), (1, 5000, 9), (1, 9000, 9)]));
    }

    #[test]
    fn a_link_counts_as_fast_if_compressing_less_would_leave_time_for_the_rest() {
        let used =
            |processors, written, used| is_fast(processors, &[(1, 0, 0), (1, written, used)]);
        assert!(used(1, 50, 41));
        assert!(!used(1, 50, 39));
        assert!(!used(2, 50, 79));
        assert!(used(2, 100, 161));
        // Too soon to say.
        assert!(!used(1, 49, 49));
    }

    #[test]
    fn channels_learn_together_about_the_link_to_their_peer() {
        let text = b"the next block is compressible\n".repeat(64);
        let link = Link::default();
        let mut channels = [0; 2].map(|_| Compressor::over(link.clone()));
        fn codecs(channels: &mut [Compressor; 2], text: &[u8]) -> [u8; 2] {
            let codec = |c: &mut Compressor| c.encode(text).unwrap().unwrap().0;
            channels.each_mut().map(codec)
        }
        assert_eq!(codecs(&mut channels, &text), [LZ4; 2], "nothing is known");
        channels[1].set_content(Content::Listing);
        assert_eq!(codecs(&mut channels, &text), [LZ4, ZSTD]);
        channels[1].set_content(Content::Other);
        link.measured(FAR);
        assert_eq!(codecs(&mut channels, &text), [ZSTD; 2]);
        // It counts once. Later ones may have waited behind data.
        link.measured(Duration::from_micros(300));
        assert_eq!(codecs(&mut channels, &text), [ZSTD; 2]);
        // Large files are left to what their writes show.
        channels[0].set_content(Content::PartOfFile);
        assert_eq!(codecs(&mut channels, &text), [LZ4, ZSTD]);
        channels[0].set_content(Content::Other);
        // What its own writes showed counts if it is stronger.
        assert_eq!(channels[0].name(), "zstd level 1");
        channels[0].observe_write(MIN_SAMPLE_BYTES, SAMPLE_TIME);
        assert_eq!(channels[0].name(), "zstd level 3");
        channels[0].observe_write(1 << 30, Duration::from_millis(1));
        // Nor do they tell anything about the link.
        channels[0].set_content(Content::PartOfFile);
        channels[0].sent(FAST_BYTES);
        channels[0].set_content(Content::Other);
        assert_eq!(codecs(&mut channels, &text), [ZSTD; 2]);
        // Both change back once the link is found to be fast.
        let now = Instant::now();
        for channel in &channels {
            channel.link.begin_at(now, Duration::default);
            channel.link.sent_at(FAST_BYTES, now, Duration::default, 1);
        }
        assert_eq!(codecs(&mut channels, &text), [LZ4; 2]);

        let near = Link::default();
        near.measured(FAR - Duration::from_nanos(1));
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
