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
    tuning::{
        initial_memory, Budget, ControlSamples, Permit, DOWNLOAD_PART, MIN_DOWNLOAD_PART,
        PATH_BUFFER,
    },
    Options, Route,
};
use anyhow::{Context, Result};
use bytes::Bytes;
use std::{
    future::Future,
    sync::{
        atomic::{
            AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
        Arc, Mutex,
    },
};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore, SemaphorePermit};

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
    part_size_of(options, options.route == Route::Download)
}
fn part_size_of(options: &Options, download: bool) -> u64 {
    let automatic = options.automatic_part_size && options.automatic_concurrency;
    if automatic && download && !options.is_tigris() {
        let part = (PARTS as u64 * options.part_size).div_ceil(options.concurrency as u64);
        part.next_multiple_of(1 << 20)
            .clamp(MIN_DOWNLOAD_PART, options.part_size)
    } else {
        options.part_size
    }
}

/// The same for a download of `size` bytes. A small one takes a single request,
/// as a file does. That one can use the connection that has shown the size,
/// where another would first have to be opened. Nor does it need the room of a
/// much larger part that the user chose.
pub(super) fn download_part(options: &Options, size: u64) -> u64 {
    let part = part_size(options);
    if size <= DOWNLOAD_PART && (options.automatic_part_size || part > DOWNLOAD_PART) {
        DOWNLOAD_PART
    } else {
        part
    }
}

/// Keep a few reusable buffer sizes for short streams. A known length
/// slightly above the inline limit need not claim an entire multipart
/// buffer. This changes neither the requested range nor the part size.
pub(super) fn buffer_size(part: u64, needed: u64) -> u64 {
    if needed >= part {
        part
    } else {
        needed.max(UNIT).next_power_of_two().min(part)
    }
}

/// The room that `streams` have for themselves, for one part each.
fn own(options: &Options, streams: usize) -> u64 {
    let part = part_size(options).max(download_part(options, 0));
    part.next_multiple_of(UNIT).saturating_mul(streams as u64)
}
/// The most bytes in parts that `streams` hold together, on a machine that had
/// `available` memory at the start. Half of that is left for the rest of the
/// process, as when files are uploaded. But each of those that can still `run`
/// always has room for a part of its own, and any of them for `PARTS`.
fn memory(options: &Options, streams: usize, run: usize, available: u64) -> u64 {
    let part = part_size(options).next_multiple_of(UNIT);
    let bytes = |parts: usize| part.saturating_mul(parts as u64);
    let chosen = (!options.automatic_concurrency).then_some(options.concurrency);
    let each = chosen.unwrap_or(PARTS);
    let all = bytes(streams.saturating_mul(each).min(each.max(MOST)));
    let few = own(options, run).saturating_add(bytes(PARTS - 1));
    let least = if chosen.is_some() { all } else { few };
    let most = all.max(MEMORY * streams.clamp(1, STREAMS) as u64);
    most.min(least.max(available / 2))
}
/// Whether `streams` get less memory than they could use.
pub(super) fn short_of_memory(streams: usize) -> bool {
    initial_memory() / 2 < MEMORY * streams.clamp(1, STREAMS) as u64
}
/// The most parts that a single stream holds.
pub(crate) fn most_parts(options: &Options) -> usize {
    most_parts_in(options, initial_memory())
}
fn most_parts_in(options: &Options, available: u64) -> usize {
    let room = memory(options, 1, 1, available) / part_size(options);
    options.concurrency.min(room as usize)
}

pub(super) struct Window {
    pub requests: Arc<Budget>,
    /// One provider connection per streamed body. Short requests can
    /// queue together at the helper without holding a connection each.
    pub helper: Option<Arc<Semaphore>>,
    /// What all streams share, besides the room for one part that each has for
    /// itself where that leaves enough. Streams whose readers have stopped could
    /// otherwise take all of it, while a reader waits for another stream.
    memory: Arc<Semaphore>,
    /// The rooms that streams have for themselves. There may be none.
    own: Arc<Semaphore>,
    division: Mutex<Division>,
    /// The streams that share them, and the parts for which they have asked for
    /// a request that is not done.
    streams: AtomicUsize,
    asked: AtomicUsize,
    unsent: Arc<Unsent>,
    /// The most parts that one stream may hold.
    parts: usize,
    /// Buffers that parts have left, for the next ones. The allocator would
    /// keep freed ones in the heaps of several threads, beside those in use.
    buffers: Mutex<Vec<Vec<u8>>>,
}
/// What uploads still have to send.
struct Unsent {
    /// The streams that may have more than what was read.
    streams: AtomicUsize,
    /// The bytes that were read, until the service has answered.
    bytes: AtomicU64,
}
/// A stream that has no more, until it ends.
pub(super) struct AllRead(Arc<Unsent>);
impl Drop for AllRead {
    fn drop(&mut self) {
        self.0.streams.fetch_add(1, Relaxed);
    }
}
/// How the memory is divided.
struct Division {
    options: Options,
    streams: usize,
    available: u64,
    /// The streams that have not ended yet.
    left: usize,
    /// The rooms that streams have for themselves, and what all share.
    rooms: usize,
    shared: u64,
}
impl Window {
    /// Only a batch can multiply the number of streamed bodies across
    /// objects. A single file keeps its usual range and memory limits.
    /// The small-object estimate reserves 64 descriptors. Even at its
    /// lowest, allow a batch the ordinary start of one stream so a slow
    /// upload need not hold up every other object.
    fn batch_connections(in_all: usize, capacity: usize) -> Option<Arc<Semaphore>> {
        (in_all > 1).then(|| Arc::new(Semaphore::new(capacity.max(START))))
    }

    /// `streams` can run at once, of so many `in_all`. `fixed` is a number of requests the user set,
    /// `ceiling` one the user capped.
    pub fn new(
        options: &Options,
        streams: usize,
        in_all: usize,
        fixed: Option<usize>,
        ceiling: Option<usize>,
    ) -> Self {
        Self::with_memory(options, streams, in_all, fixed, ceiling, initial_memory())
    }
    fn with_memory(
        options: &Options,
        streams: usize,
        in_all: usize,
        fixed: Option<usize>,
        ceiling: Option<usize>,
        available: u64,
    ) -> Self {
        let fixed = fixed.map(|fixed| fixed.min(ceiling.unwrap_or(usize::MAX)));
        let requests = Budget::new(fixed, ceiling).retries(options.retries);
        let run = streams.min(in_all);
        let memory = memory(options, streams, run, available);
        // Within one service, streams can go both ways.
        let part = part_size_of(options, options.route != Route::Upload);
        // Streams start with a number of parts that the user set.
        let chosen = (!options.automatic_concurrency).then_some(options.concurrency);
        let most = chosen.unwrap_or(MOST).saturating_mul(streams);
        let most = most.min((MOST * STREAMS).max(options.concurrency));
        requests.configure(
            chosen.unwrap_or(START).saturating_mul(streams),
            most.min((memory / part) as usize),
            false,
        );
        let all = own(options, run);
        let (rooms, shared) = if run > 1 && all < memory {
            (run, memory - all)
        } else {
            (0, memory)
        };
        Self {
            requests: Arc::new(requests),
            helper: options
                .gateway
                .as_ref()
                .and_then(|path| Self::batch_connections(in_all, path.capacity)),
            memory: Arc::new(Semaphore::new(shared.div_ceil(UNIT) as usize)),
            own: Arc::new(Semaphore::new(rooms)),
            division: Mutex::new(Division {
                options: options.clone(),
                streams,
                available,
                left: in_all,
                rooms,
                shared,
            }),
            streams: AtomicUsize::new(0),
            asked: AtomicUsize::new(0),
            unsent: Arc::new(Unsent {
                streams: AtomicUsize::new(in_all),
                bytes: AtomicU64::new(0),
            }),
            parts: options.concurrency,
            buffers: Mutex::default(),
        }
    }

    /// Wait before signing, starting any timers or opening a stream.
    /// The caller holds both slots until the body finishes.
    pub(super) async fn data_request(&self, bytes: u64) -> (Permit, Option<SemaphorePermit<'_>>) {
        let socket = match &self.helper {
            Some(helper) if bytes > PATH_BUFFER => {
                Some(helper.acquire().await.expect("helper admission stays open"))
            }
            _ => None,
        };
        (self.requests.acquire().await, socket)
    }
    /// Do not let uploads wait for a few slow requests once all streams were read. Until
    /// then, the others go on beside those, and their parts need the memory.
    pub(super) fn follow(&self, control: Arc<ControlSamples>) {
        let unsent = self.unsent.clone();
        self.requests.follow(control.clone(), move || {
            if unsent.streams.load(Acquire) > 0 {
                // Nobody knows how much is still to come.
                return (u64::MAX, u64::MAX);
            }
            // For files, a small request shows about how long a round trip takes. A stream may
            // have none, but opening its first connection has shown that as well.
            if let Some(round) = control.ahead.round() {
                control.observe(round);
            }
            (unsent.bytes.load(Relaxed), 0)
        });
    }
    /// One stream was read to its end.
    pub(super) fn all_read(&self) -> AllRead {
        // Together with the bytes that were read before.
        self.unsent.streams.fetch_sub(1, Release);
        AllRead(self.unsent.clone())
    }
    /// A stream has ended. When fewer are left than have rooms for themselves, the
    /// others' rooms are for all of them.
    fn ended(&self) {
        self.unsent.streams.fetch_sub(1, Release);
        let mut now = self.division.lock().unwrap();
        now.left = now.left.saturating_sub(1);
        // Something may still use a room of a stream that has ended. The next one
        // that ends gives it away.
        let spare = now.rooms.saturating_sub(now.left);
        let given = self.own.forget_permits(spare);
        if given == 0 {
            return;
        }
        now.rooms -= given;
        // Little memory may have had to be exceeded for so many rooms.
        let all = memory(&now.options, now.streams, now.rooms, now.available);
        let shared = all.saturating_sub(own(&now.options, now.rooms));
        let more = shared.saturating_sub(now.shared) / UNIT;
        self.memory.add_permits(more as usize);
        now.shared += more * UNIT;
    }
    /// Take part with one more stream.
    pub fn enter(self: &Arc<Self>) -> Share {
        self.streams.fetch_add(1, Relaxed);
        Share {
            limit: self.requests.subscribe(),
            own: Arc::new(Semaphore::new(1)),
            reserved: None,
            window: self.clone(),
        }
    }
    /// Make `call`, which sends a request, or several one after the other, once
    /// there is a slot for it.
    pub async fn request<F: Future>(&self, call: F) -> F::Output {
        let slot = self.requests.acquire().await;
        slot.run(call).await
    }
    /// The buffers that parts have left.
    #[cfg(test)]
    pub fn left(&self) -> usize {
        self.buffers.lock().unwrap().len()
    }
    /// The bytes that are left for all streams.
    pub fn free(&self) -> u64 {
        self.memory.available_permits() as u64 * UNIT
    }
}

/// Tells the window that a stream has ended.
pub(super) struct Ends(pub Arc<Window>);
impl Drop for Ends {
    fn drop(&mut self) {
        self.0.ended();
    }
}

/// One stream's share of the window.
pub(super) struct Share {
    window: Arc<Window>,
    limit: watch::Receiver<usize>,
    /// Lets the stream take one of the window's rooms for single parts.
    own: Arc<Semaphore>,
    /// One part that this callback can always use. It can come from the
    /// shared memory when more callbacks are running than at the start.
    reserved: Option<Arc<Reservation>>,
}
struct Reservation {
    size: u64,
    _memory: OwnedSemaphorePermit,
}
impl Drop for Share {
    fn drop(&mut self) {
        self.window.streams.fetch_sub(1, Relaxed);
    }
}
impl Share {
    /// Reserve before starting application code. It may take a lock and
    /// keep it until all its bytes have crossed the pipe. Other callbacks
    /// waiting for the lock must not be able to take the last part from it.
    pub async fn reserve(&mut self, bytes: u64) -> Result<()> {
        let units = u32::try_from(bytes.div_ceil(UNIT).max(1))?;
        let memory = tokio::select! {
            biased;
            one = self.window.own.clone().acquire_owned() => one?,
            shared = self.window.memory.clone().acquire_many_owned(units) => shared?,
        };
        self.reserved = Some(Arc::new(Reservation {
            size: bytes,
            _memory: memory,
        }));
        Ok(())
    }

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
        self.send(0, part)
    }
    /// The same for a `part` that sends so many `bytes`.
    pub fn send<F: Future>(&self, bytes: u64, part: F) -> impl Future<Output = F::Output> + use<F> {
        struct Asked(Arc<Window>, u64);
        impl Drop for Asked {
            fn drop(&mut self) {
                self.0.asked.fetch_sub(1, Relaxed);
                self.0.unsent.bytes.fetch_sub(self.1, Relaxed);
            }
        }
        self.window.asked.fetch_add(1, Relaxed);
        self.window.unsent.bytes.fetch_add(bytes, Relaxed);
        let asked = Asked(self.window.clone(), bytes);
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
        let reserved = self.reserved.clone();
        async move {
            let units = u32::try_from(bytes.div_ceil(UNIT).max(1))?;
            // Use this stream's room again when the last part that used
            // it is gone. Other parts can still borrow shared memory.
            let own = async {
                let one = own.acquire_owned().await?;
                if let Some(reserved) = reserved {
                    anyhow::ensure!(bytes <= reserved.size, "part exceeds its reservation");
                    Ok::<_, anyhow::Error>(Credit::Reserved {
                        _one: one,
                        _room: reserved,
                    })
                } else {
                    let room = window.own.clone().acquire_owned().await?;
                    Ok(Credit::Single {
                        _one: one,
                        _room: room,
                    })
                }
            };
            let _credit = tokio::select! {
                biased;
                own = own => own?,
                shared = window.memory.clone().acquire_many_owned(units) => Credit::Shared { _units: shared? },
            };
            let size = usize::try_from(bytes)?;
            Ok(Room {
                window,
                size,
                _credit,
            })
        }
    }
}

/// Memory stays charged even if a part outlives its stream.
enum Credit {
    Shared {
        _units: OwnedSemaphorePermit,
    },
    Single {
        _one: OwnedSemaphorePermit,
        _room: OwnedSemaphorePermit,
    },
    Reserved {
        _one: OwnedSemaphorePermit,
        _room: Arc<Reservation>,
    },
}

/// Room in memory for one part.
pub(super) struct Room {
    window: Arc<Window>,
    size: usize,
    _credit: Credit,
}
impl Room {
    /// An empty buffer with space for the part, if possible one that another part
    /// has left.
    pub fn buffer(&self) -> Result<Vec<u8>> {
        let mut left = self.window.buffers.lock().unwrap();
        let fits = left.iter().position(|left| left.capacity() == self.size);
        let mut buffer = fits.map(|at| left.swap_remove(at)).unwrap_or_default();
        // Uploads and downloads have parts of different sizes. Buffers that are
        // left must not take memory beside the parts of another size.
        let free = self.window.free();
        let mut kept: u64 = left.iter().map(|left| left.capacity() as u64).sum();
        while kept > free {
            let Some(at) = left.iter().position(|left| left.capacity() != self.size) else {
                break;
            };
            kept -= left.swap_remove(at).capacity() as u64;
        }
        drop(left);
        buffer.clear();
        buffer
            .try_reserve_exact(self.size)
            .context("allocate stream part")?;
        Ok(buffer)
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
