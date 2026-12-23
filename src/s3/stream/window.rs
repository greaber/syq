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
    tuning::{initial_memory, Budget, DOWNLOAD_PART, MIN_DOWNLOAD_PART},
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
/// once, up to `STREAMS` of them. It holds more only for larger parts that the
/// user chose, if `PARTS` for each stream take more, up to `MOST` in all, or for
/// a number of parts that the user chose.
const MEMORY: u64 = 256 << 20;
const STREAMS: usize = 4;
const PARTS: usize = 4;
/// What the memory is counted in.
const UNIT: u64 = 64 << 10;
/// Requests in flight for each stream at the start, and at most, which is as many
/// as the smallest parts leave memory for.
const START: usize = 8;
const MOST: usize = (MEMORY / MIN_DOWNLOAD_PART) as usize;

/// The size of all parts of a stream but the last. Smaller parts allow more
/// requests in the same memory, but where the user allows only a few requests,
/// each has to bring more. An upload of unknown length could need more small
/// parts than S3 allows. They cannot grow on the way either: R2, for one, only
/// accepts parts of one size, and says so once all of them are there. Tigris
/// keeps the larger ranges that files are downloaded in there.
pub(crate) fn part_size(options: &Options) -> u64 {
    let automatic = options.automatic_part_size && options.automatic_concurrency;
    if automatic && options.route == Route::Download && !options.is_tigris() {
        let part = (PARTS as u64 * options.part_size).div_ceil(options.concurrency as u64);
        part.next_multiple_of(1 << 20)
            .clamp(MIN_DOWNLOAD_PART, options.part_size)
    } else {
        options.part_size
    }
}

/// The same for a download of `size` bytes. A small one takes a single request,
/// as a file does. That one can use the connection that has shown the size,
/// where another would first have to be opened.
pub(super) fn download_part(options: &Options, size: u64) -> u64 {
    if options.automatic_part_size && size <= DOWNLOAD_PART {
        DOWNLOAD_PART
    } else {
        part_size(options)
    }
}

/// The most bytes in parts that `streams` hold together, on a machine that had
/// `available` memory at the start. Half of that is left for the rest of the
/// process, as when files are uploaded.
fn memory(options: &Options, streams: usize, available: u64) -> u64 {
    let parts = if options.automatic_concurrency {
        PARTS
    } else {
        options.concurrency
    };
    let least = streams.saturating_mul(parts).min(parts.max(MOST));
    let usual = MEMORY * streams.clamp(1, STREAMS) as u64;
    let part = options.part_size.next_multiple_of(UNIT);
    (usual.min(available / 2)).max(part.saturating_mul(least as u64))
}
/// The most parts that a single stream holds.
pub(crate) fn most_parts(options: &Options) -> usize {
    let room = memory(options, 1, initial_memory()) / part_size(options);
    options.concurrency.min(room as usize)
}

pub(super) struct Window {
    pub requests: Arc<Budget>,
    /// What all streams share, besides the room for one part that each has for
    /// itself where that leaves enough. Streams whose readers have stopped could
    /// otherwise take all of it, while a reader waits for another stream.
    memory: Arc<Semaphore>,
    own: bool,
    /// The streams that share them, and the parts for which they have asked for
    /// a request that is not done.
    streams: AtomicUsize,
    asked: AtomicUsize,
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
        let fixed = fixed.map(|fixed| fixed.min(ceiling.unwrap_or(usize::MAX)));
        let requests = Budget::new(fixed, ceiling).retries(options.retries);
        let (memory, part) = (
            memory(options, streams, initial_memory()),
            part_size(options),
        );
        // Streams start with a number of parts that the user set.
        let chosen = (!options.automatic_concurrency).then_some(options.concurrency);
        let most = chosen.unwrap_or(MOST) * streams.clamp(1, STREAMS);
        requests.configure(
            chosen.unwrap_or(START).saturating_mul(streams),
            most.min((memory / part) as usize),
            false,
        );
        let each = part.saturating_mul(streams as u64);
        let own = streams > 1 && each <= memory / 2;
        let shared = if own { memory - each } else { memory };
        Self {
            requests: Arc::new(requests),
            memory: Arc::new(Semaphore::new(shared.div_ceil(UNIT) as usize)),
            own,
            streams: AtomicUsize::new(0),
            asked: AtomicUsize::new(0),
            parts: options.concurrency,
            buffers: Mutex::default(),
        }
    }
    /// Take part with one more stream.
    pub fn enter(self: &Arc<Self>) -> Share {
        self.streams.fetch_add(1, Relaxed);
        Share {
            limit: self.requests.subscribe(),
            own: Arc::new(Semaphore::new(self.own.into())),
            window: self.clone(),
        }
    }
    /// Make `call`, which sends a request, or several one after the other, once
    /// there is a slot for it.
    pub async fn request<F: Future>(&self, call: F) -> F::Output {
        let slot = self.requests.acquire().await;
        slot.run(call).await
    }
    /// The bytes that are left for all streams.
    pub fn free(&self) -> u64 {
        self.memory.available_permits() as u64 * UNIT
    }
}

/// One stream's share of the window.
pub(super) struct Share {
    window: Arc<Window>,
    limit: watch::Receiver<usize>,
    /// Room for one part that no other stream can take.
    own: Arc<Semaphore>,
}
impl Drop for Share {
    fn drop(&mut self) {
        self.window.streams.fetch_sub(1, Relaxed);
    }
}
impl Share {
    /// The requests for a stream that has already `asked` for some: an equal
    /// share, and what the other streams do not use of theirs.
    fn requests(&self, asked: usize) -> usize {
        let window = &self.window;
        let limit = *self.limit.borrow();
        let equal = limit.div_ceil(window.streams.load(Relaxed).max(1));
        let others = window.asked.load(Relaxed).saturating_sub(asked);
        equal.max(limit.saturating_sub(others))
    }
    /// Count `part` among those the stream has asked for until it is done.
    pub fn ask<F: Future>(&self, part: F) -> impl Future<Output = F::Output> + use<F> {
        struct Asked(Arc<Window>);
        impl Drop for Asked {
            fn drop(&mut self) {
                self.0.asked.fetch_sub(1, Relaxed);
            }
        }
        self.window.asked.fetch_add(1, Relaxed);
        let asked = Asked(self.window.clone());
        async move {
            let _asked = asked;
            part.await
        }
    }
    /// Whether an upload with `asked` parts on their way may read another: one
    /// for each request, and one ahead.
    pub fn may_read(&self, asked: usize) -> bool {
        asked < (self.requests(asked) + 1).min(self.window.parts)
    }
    /// Whether a download may ask for another part when it holds `asked` that
    /// are on their way, `early` that wait for one of those, and `ready` ones
    /// for the reader. A slow reader leaves so many that fewer are asked for,
    /// but a slow request does not, as long as there is room for the others.
    pub fn may_ask(&self, asked: usize, early: usize, ready: usize) -> bool {
        let requests = self.requests(asked);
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
        let (window, own) = (self.window.clone(), self.own.clone());
        async move {
            let units = u32::try_from(bytes.div_ceil(UNIT).max(1))?;
            let _permit = tokio::select! {
                biased;
                own = own.acquire_owned() => own?,
                shared = window.memory.clone().acquire_many_owned(units) => shared?,
            };
            Ok(Room { window, _permit })
        }
    }
}

/// Room in memory for one part.
pub(super) struct Room {
    window: Arc<Window>,
    _permit: OwnedSemaphorePermit,
}
impl Room {
    /// An empty buffer, which has space for `size` bytes if another part left
    /// one like that.
    pub fn buffer(&self, size: usize) -> Vec<u8> {
        let mut left = self.window.buffers.lock().unwrap();
        // Uploads and downloads can have parts of different sizes. The buffers
        // that are left must not take memory beside the parts that need it.
        let fits = left.iter().position(|buffer| buffer.capacity() == size);
        let mut buffer = fits.map(|at| left.swap_remove(at)).unwrap_or_default();
        let free = self.window.free();
        let mut kept: u64 = left.iter().map(|buffer| buffer.capacity() as u64).sum();
        while kept > free {
            kept -= left.pop().unwrap().capacity() as u64;
        }
        buffer.clear();
        buffer
    }
    /// The contents of a part. They keep the room for as long as anything uses
    /// them, even a write or a hash that goes on after its stream was given up.
    pub fn fill(self, bytes: Vec<u8>) -> Bytes {
        Bytes::from_owner(Part { bytes, room: self })
    }
}

struct Part {
    bytes: Vec<u8>,
    room: Room,
}
impl AsRef<[u8]> for Part {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl Drop for Part {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.bytes);
        self.room.window.buffers.lock().unwrap().push(buffer);
    }
}

#[cfg(test)]
mod tests;
