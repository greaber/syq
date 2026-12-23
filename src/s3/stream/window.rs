//! How much of its streams a session moves at once.
//!
//! The request limit of file copies (`tuning`) finds how many requests at once
//! pay. A stream's parts also take memory: an uploaded part until it is sent,
//! and a downloaded one until the reader has taken it and all before it. So a
//! stream holds only the parts that keep its share of the limit busy, and the
//! parts of all streams of a session together have to fit in its memory.
//!
//! The limit grows only while nearly all of it is in flight. That is not so
//! when a producer fills parts more slowly than they are sent, nor when parts
//! wait for a slow reader, as a stream then stops asking for more.
use crate::s3::{
    tuning::{Budget, MIN_DOWNLOAD_PART},
    Options, Route,
};
use anyhow::Result;
use bytes::Bytes;
use std::{
    future::Future,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// The most bytes in parts that a session holds for each stream it can run at
/// once, and for all of them. A session holds more only if the user chose
/// larger parts, of which there is always room for `PARTS`, or their number.
const MEMORY: u64 = 256 << 20;
const MEMORY_IN_ALL: u64 = 1 << 30;
const PARTS: usize = 4;
/// What the memory is counted in.
const UNIT: u64 = 64 << 10;
/// Requests in flight at the start for each stream, and the most in all, which
/// is as many as the smallest parts of one stream leave memory for.
const START: usize = 8;
const MOST: usize = (MEMORY / MIN_DOWNLOAD_PART) as usize;

/// The size of all parts of a stream but the last. Smaller parts allow more
/// requests in the same memory. That is of no use to an upload of unknown
/// length, which could then need more parts than S3 allows. Its parts cannot
/// grow on the way either: R2, for one, only accepts parts of one size, and
/// says so once all of them are there.
pub(crate) fn part_size(options: &Options) -> u64 {
    if options.automatic_part_size && options.route == Route::Download {
        MIN_DOWNLOAD_PART
    } else {
        options.part_size
    }
}

/// The most bytes in parts that `streams` hold together.
fn memory(options: &Options, streams: usize) -> u64 {
    let automatic = options.automatic_concurrency;
    let parts = if automatic {
        PARTS
    } else {
        options.concurrency
    };
    MEMORY
        .saturating_mul(streams as u64)
        .min(MEMORY_IN_ALL)
        .max(options.part_size.saturating_mul(parts as u64))
}
/// The most parts that a single stream holds.
pub(crate) fn most_parts(options: &Options) -> usize {
    let room = memory(options, 1) / part_size(options);
    options.concurrency.min(room as usize)
}

pub(super) struct Window {
    pub requests: Arc<Budget>,
    memory: Arc<Semaphore>,
    /// The streams that share them.
    streams: AtomicUsize,
    /// The most parts that one stream may hold.
    parts: usize,
    /// Buffers that parts have left, for the next ones. The allocator would
    /// keep freed ones in the heaps of several threads, beside those in use.
    buffers: Mutex<Vec<Vec<u8>>>,
}
impl Window {
    /// `streams` can run at once. `fixed` is a number of requests the user set,
    /// `ceiling` one the user capped.
    pub fn new(
        options: &Options,
        streams: usize,
        fixed: Option<usize>,
        ceiling: Option<usize>,
    ) -> Self {
        // A number of parts that the user set is also one of requests.
        let chosen = (!options.automatic_concurrency).then_some(options.concurrency);
        let fixed = fixed.or(chosen);
        let fixed = fixed.map(|fixed| fixed.min(ceiling.unwrap_or(usize::MAX)));
        let requests = Budget::new(fixed, ceiling).retries(options.retries);
        requests.configure(START.saturating_mul(streams), MOST, false);
        Self {
            requests: Arc::new(requests),
            memory: Arc::new(Semaphore::new(
                memory(options, streams).div_ceil(UNIT) as usize
            )),
            streams: AtomicUsize::new(0),
            parts: options.concurrency,
            buffers: Mutex::default(),
        }
    }
    /// Take part with one more stream.
    pub fn enter(self: &Arc<Self>) -> Share {
        self.streams.fetch_add(1, Relaxed);
        Share {
            limit: self.requests.subscribe(),
            window: self.clone(),
        }
    }
}

/// One stream's share of the window.
pub(super) struct Share {
    window: Arc<Window>,
    limit: watch::Receiver<usize>,
}
impl Drop for Share {
    fn drop(&mut self) {
        self.window.streams.fetch_sub(1, Relaxed);
    }
}
impl Share {
    fn requests(&self) -> usize {
        let streams = self.window.streams.load(Relaxed).max(1);
        self.limit.borrow().div_ceil(streams)
    }
    /// Whether an upload with `sending` parts may read another: one for each
    /// request, and one ahead.
    pub fn may_read(&self, sending: usize) -> bool {
        sending < (self.requests() + 1).min(self.window.parts)
    }
    /// Whether a download may ask for another part when it holds `asked` that
    /// are on their way, `early` that wait for one of those, and `ready` ones
    /// for the reader. A slow reader leaves so many that fewer are asked for,
    /// but a slow request does not, as long as there is room for the others.
    pub fn may_ask(&self, asked: usize, early: usize, ready: usize) -> bool {
        let requests = self.requests();
        asked + ready < requests + requests.div_ceil(4)
            && asked + early + ready < (2 * requests).min(self.window.parts)
    }
    /// Completes when the limit has changed.
    pub async fn changed(&mut self) {
        // The sender lives as long as the window.
        let _ = self.limit.changed().await;
    }
    /// Room for `bytes`. Ask for it part by part in the order of the stream, so
    /// that no part waits for room that later ones hold.
    pub fn room(&self, bytes: u64) -> impl Future<Output = Result<Room>> + use<> {
        let window = self.window.clone();
        async move {
            let units = u32::try_from(bytes.div_ceil(UNIT).max(1))?;
            let _units = window.memory.clone().acquire_many_owned(units).await?;
            Ok(Room { window, _units })
        }
    }
}

/// Room in memory for one part.
pub(super) struct Room {
    window: Arc<Window>,
    _units: OwnedSemaphorePermit,
}
impl Room {
    /// An empty buffer, which has space for `size` bytes if another part left
    /// one like that.
    pub fn buffer(&self, size: usize) -> Vec<u8> {
        let left = self.window.buffers.lock().unwrap().pop();
        // Uploads and downloads can have parts of different sizes.
        let mut buffer = left.filter(|left| left.capacity() == size);
        buffer.iter_mut().for_each(Vec::clear);
        buffer.unwrap_or_default()
    }
    pub fn fill(self, bytes: Bytes) -> Part {
        Part { bytes, room: self }
    }
}

/// A part's contents, with the room they take.
pub(super) struct Part {
    pub bytes: Bytes,
    room: Room,
}
impl Drop for Part {
    fn drop(&mut self) {
        // A request or a write that was given up may still hold them.
        if let Ok(bytes) = std::mem::take(&mut self.bytes).try_into_mut() {
            self.room.window.buffers.lock().unwrap().push(bytes.into());
        }
    }
}

#[cfg(test)]
mod tests;
