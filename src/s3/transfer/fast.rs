//! Automatic request scheduling and bounded writers, independent of hash policy.
use super::{
    shared_range::{Answer, Source},
    *,
};
use crate::s3::{
    admission::Concurrency,
    tuning::{self, FIRST_TRIP},
    writer,
};

/// Maximum file size for the small-upload worker calculation.
const SMALL_UPLOAD: u64 = 1 << 20;
/// From this average size on, sending an upload takes long enough to count
/// ([`in_flight`]) also where a round trip takes longer than [`SHORT_ROUND`].
const LARGER_UPLOAD: u64 = 256 << 10;
/// The objects in progress when each of them has many parts, which already
/// keep the request limit busy.
pub(super) const MULTIPART_OBJECTS: usize = 32;
/// The parts that the objects in progress have together where they have few
/// each. That is several times the requests that a batch starts with, as an
/// object sends no parts while it is started or completed.
pub(super) const PARTS_IN_PROGRESS: usize = 256;
/// Requests in flight when a batch starts with objects in parts, or with
/// small objects on a near endpoint.
const MULTIPART_REQUESTS: usize = tuning::OBJECT_PARTS;

/// One small payload for each of the 4,096 objects the usual budget can hold.
pub(super) const SMALL_PAYLOAD: u64 = 64 << 10;
/// Allow for a busy request and the extra connections the pool can finish
/// opening beside it. In small HTTPS uploads we saw about 240 KiB more
/// client memory per added request. This is an estimate, not a bound.
const REQUEST_MEMORY: u64 = 256 << 10;

/// The longest round trip over which too many small files at once were slower, and the
/// average size of downloads from which on they were.
const SHORT_ROUND: Duration = Duration::from_millis(8);
/// The longest first answer for that. A service can accept connections nearby for a bucket
/// that is far away, and each request then takes longer than the rule expects.
const SHORT_ANSWER: Duration = Duration::from_millis(100);
const SMALL_DOWNLOAD: u64 = 200 << 10;
/// From here on, an answer shows that the service takes its time. A server of one's own in the
/// same network answers sooner.
const SLOW_ANSWER: Duration = Duration::from_millis(8);
/// Uploads at once if the path turns out to be much faster than [`PATH`], and up to which
/// average size. Fewer of the larger ones keep it busy, too. That pays only right beside the
/// service, where a round trip takes no longer than this. 5 ms away, as many lost packets.
const FASTER_REQUESTS: usize = 256;
const BESIDE: Duration = Duration::from_millis(2);
const FASTER_AVERAGE: u64 = 2 << 20;
/// From this average size on, uploads that wait for their answers make room for others.
/// Smaller ones start with enough, and more of them would mostly open more connections.
const LEAST_WAITING: u64 = 128 << 10;
/// How many of them may wait at most if so many more files can be open and so much `memory` is
/// free. Their contents have left memory by then, but each keeps a connection. The most that were
/// seen to help were about 600.
fn waiting_room(files: usize, memory: u64) -> usize {
    let connections = usize::try_from(memory / 8 / REQUEST_MEMORY).unwrap_or(usize::MAX);
    files.min(connections).min(1024)
}
/// At least so many tiny files at once at first [right beside a service that takes its time](
/// Engine::beside_but_slow), for each processor and in all. Opening a connection takes a
/// processor about as long as all else that there is to do for such a file.
const TINY_BESIDE: (usize, usize) = (64, 512);
fn tiny_beside(processors: usize) -> usize {
    let (each, most) = TINY_BESIDE;
    (each * processors).min(most)
}
/// Whether that leaves enough for so many. An upload has all its buffers from there on.
fn enough_memory(available: u64) -> bool {
    available / 2 >= tuning::UPLOAD_BUFFER_BYTES
}
/// How many files of a plan to look at for whether most are there already.
const FIRST_FILES: u64 = 1000;

/// Bytes per second that a fast path is taken to have, and one of its connections.
const PATH: f64 = 1.25e9;
const CONNECTION: f64 = 25e6;
/// How many files of `size` bytes in flight keep a fast path busy, if each waits `answers`
/// times as long as the service took for its first `answer`, which had no contents. With
/// fewer the path is idle in part. More lose packets, or wait for each other. Different
/// services were fastest with about this many, though their own numbers were far apart.
fn in_flight(size: u64, answers: f64, answer: Duration) -> usize {
    let size = size.max(1) as f64;
    let takes = answers * answer.as_secs_f64() + size / CONNECTION;
    (PATH * takes / size) as usize
}
/// `answers` for an upload over a short round trip, fitted to what was fastest on several
/// services. With [`UPLOAD_WAITS`], files under a megabyte would start with so many at once
/// that they lose packets.
fn upload_waits(size: u64) -> f64 {
    (0.35 + 1.75 * size as f64 / SMALL_UPLOAD as f64).min(UPLOAD_WAITS)
}
/// What an upload counts for besides the file there, as its connection is mostly a new one,
/// which takes a while to come up and brings certificates. That is more than a file of 16 KiB.
/// It was fitted together with [`upload_waits`].
const OPENING: u64 = 20_000;
/// The same over a longer round trip.
const UPLOAD_WAITS: f64 = 2.0;
/// The same for a download, whose connection is mostly there already.
const DOWNLOAD_WAITS: f64 = 0.5;

/// How long a distant service takes at least to answer.
const FAR_ANSWER: Duration = Duration::from_millis(100);

const LOCAL_PART: u64 = 64 << 20;
const TIGRIS_PART: u64 = 16 << 20;
const TIGRIS_UPLOAD_PART: u64 = 8 << 20;
const LOCAL_WORKERS: usize = 4;
// Stay within the same bound as the parallel writer (8 MiB in active
// batches, or 16 MiB in direct buffers, plus the queue and SDK buffers).
const MAX_LOCAL_WORKERS: usize = 16;
const PROBE_WORKERS: usize = 2 * LOCAL_WORKERS;
const SAMPLE_BYTES: u64 = 8 << 20;

/// A single object can leave the shared budget idle even when its four
/// connections spend most of their time waiting for data. Only open more
/// connections after two of the first four bodies show this independently.
pub(super) struct RangeRamp {
    slots: Arc<tokio::sync::Semaphore>,
    limit: usize,
    samples: std::sync::Mutex<RangeSamples>,
}

#[derive(Default)]
struct RangeSamples {
    first: Option<Duration>,
    trial_limit: Option<Duration>,
    sustained: usize,
}

impl RangeRamp {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(LOCAL_WORKERS)),
            limit,
            samples: Default::default(),
        }
    }

    /// Wait before admitting the next range so a failure still stops new
    /// work. Dropping a finished range frees one slot, even without growth.
    pub(super) async fn admit(
        ramp: Option<Arc<Self>>,
        index: u64,
    ) -> (u64, Option<tokio::sync::OwnedSemaphorePermit>) {
        let permit = match ramp {
            Some(ramp) => Some(
                ramp.slots
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("range slots never close"),
            ),
            None => None,
        };
        (index, permit)
    }

    /// Sample only the starting ranges and the new ones admitted after
    /// growth. A replacement admitted at four readers cannot vote for 16.
    pub(super) fn sampling(&self, index: u64) -> bool {
        index < LOCAL_WORKERS as u64
            || (self.limit > PROBE_WORKERS
                && index < PROBE_WORKERS as u64
                && self.samples.lock().unwrap().trial_limit.is_some())
    }

    fn observe(&self, index: u64, waited: Duration) {
        let mut samples = self.samples.lock().unwrap();
        if index < LOCAL_WORKERS as u64 {
            // 8 MiB in 50 ms is 160 MiB/s. Body waits exclude the range's
            // own hashing and writing, but can include scheduling delays.
            if waited < Duration::from_millis(50) || samples.trial_limit.is_some() {
                return;
            }
            if let Some(first) = samples.first {
                let faster = first.min(waited);
                samples.trial_limit = Some(faster + faster / 3);
                self.slots
                    .add_permits(self.limit.min(PROBE_WORKERS) - LOCAL_WORKERS);
            } else {
                samples.first = Some(waited);
            }
        } else if samples.trial_limit.is_some_and(|limit| waited <= limit) {
            // A shared bottleneck roughly doubles the wait per range. Require
            // two added GETs to sustain at least 75% of the earlier rate.
            samples.sustained += 1;
            if samples.sustained == 2 {
                self.slots.add_permits(self.limit - PROBE_WORKERS);
            }
        }
    }
}

pub(super) enum DownloadSink<'a> {
    Writer(&'a writer::Writer),
    Memory(&'a mut Vec<bytes::Bytes>),
    /// A copy that keeps none of the buffers it was read into.
    Buffer(&'a mut Vec<u8>),
    /// Only the hash is wanted, to compare the object. Nothing is copied.
    Nowhere,
}

impl DownloadSink<'_> {
    fn direct(&self) -> bool {
        matches!(self, Self::Writer(writer) if writer.direct())
    }
    async fn write(&mut self, bytes: bytes::Bytes, offset: u64) -> Result<()> {
        match self {
            Self::Writer(writer) => writer.write(bytes, offset).await,
            Self::Memory(chunks) => {
                chunks.push(bytes);
                Ok(())
            }
            Self::Buffer(buffer) => {
                buffer.extend_from_slice(&bytes);
                Ok(())
            }
            Self::Nowhere => Ok(()),
        }
    }
    async fn write_batch(&mut self, batch: Vec<bytes::Bytes>, offset: u64) -> Result<()> {
        match self {
            Self::Writer(writer) => writer.write_batch(batch, offset).await,
            Self::Memory(chunks) => {
                chunks.extend(batch);
                Ok(())
            }
            Self::Buffer(buffer) => {
                for bytes in batch {
                    buffer.extend_from_slice(&bytes);
                }
                Ok(())
            }
            Self::Nowhere => Ok(()),
        }
    }
    async fn flush(&self) -> Result<()> {
        match self {
            Self::Writer(writer) => writer.flush().await,
            Self::Memory(_) | Self::Buffer(_) | Self::Nowhere => Ok(()),
        }
    }
    fn reset(&mut self) {
        match self {
            Self::Memory(chunks) => chunks.clear(),
            Self::Buffer(buffer) => buffer.clear(),
            Self::Writer(_) | Self::Nowhere => {}
        }
    }
}

/// One GET can cover two independently reusable parts. Split the recovery
/// hash even when a response fragment crosses their boundary. The whole-file
/// integrity check still sees the original stream.
struct RangeHasher {
    check: PartCheck,
    part_size: u64,
    current: PartSum,
    first: Option<String>,
}

impl RangeHasher {
    fn new((check, part_size): (PartCheck, u64)) -> Self {
        Self {
            check,
            part_size,
            current: check.sum(),
            first: None,
        }
    }

    fn update(&mut self, done: u64, mut bytes: &[u8]) {
        if self.first.is_none() && done + bytes.len() as u64 > self.part_size {
            let (end, rest) = bytes.split_at((self.part_size - done) as usize);
            self.current.update(end);
            let first = std::mem::replace(&mut self.current, self.check.sum());
            self.first = Some(first.finish());
            bytes = rest;
        }
        self.current.update(bytes);
    }

    fn finish(self) -> (String, Option<String>) {
        let last = self.current.finish();
        match self.first {
            Some(first) => (first, Some(last)),
            None => (last, None),
        }
    }
}

/// The objects of a batch, as far as they decide how many of them can be in
/// progress.
#[derive(Clone, Copy, Default)]
pub(super) struct Mix {
    pub count: u64,
    bytes: u64,
    /// Bytes beyond one small payload per object, across the entire batch.
    /// For server copies, count the whole of each larger object instead.
    excess: u64,
    pub largest: u64,
    /// The requests that move data, at least one for each object.
    requests: u64,
    /// Objects moved in several parts, and the bytes they hold.
    pub divided: (usize, u64),
}

impl Mix {
    fn tiny(&self) -> bool {
        self.bytes / self.count.max(1) < 1024 * 1024
    }

    pub(super) fn mixed_room(&self) -> usize {
        if self.largest <= SMALL_PAYLOAD {
            return 0;
        }
        self.payload_room()
    }

    fn payload_room(&self) -> usize {
        (tuning::UPLOAD_BUFFER_BYTES.saturating_sub(self.excess) / SMALL_PAYLOAD) as usize
    }

    /// Keep a full payload budget and the connections within an eighth of
    /// memory. Allow twice the usual descriptors per active request because
    /// the pool can complete extra connections while reusing an existing one.
    fn room(&self, memory: u64, slots: usize) -> usize {
        self.within(memory / 8, slots)
    }

    fn within(&self, budget: u64, slots: usize) -> usize {
        let spare = budget.saturating_sub(tuning::UPLOAD_BUFFER_BYTES);
        let connections = usize::try_from(spare / REQUEST_MEMORY).unwrap_or(usize::MAX);
        self.payload_room().min(connections).min(slots / 2)
    }

    /// One multipart upload streams its parts outside the small-file pool.
    /// Reserve even its full size within the same eighth of memory. All the
    /// other objects must still fit the ordinary mixed payload allowance.
    fn beside_upload(&self, memory: u64, slots: usize) -> usize {
        let mut rest = *self;
        rest.excess -= self.largest - SMALL_PAYLOAD;
        rest.within((memory / 8).saturating_sub(self.largest), slots)
    }
}

/// With smaller parts, an object of this size would have more than S3 allows.
fn least_part(size: u64) -> u64 {
    size.div_ceil(10_000).next_multiple_of(1 << 20)
}

impl Engine {
    /// A few larger copies can stay with the small ones if they each take
    /// just one copy request and together move at most as much as one
    /// ordinary round of small copies, even if they all arrive at once.
    pub(super) fn small_server_copies(&self, size: u64, larger_bytes: u64) -> bool {
        larger_bytes <= PARTS_IN_PROGRESS as u64 * SMALL_PAYLOAD && self.single_requests(size)
    }

    /// A few large files need not set the limit for thousands of small ones.
    /// Allow for *all* their extra bytes beside a full set of small payloads,
    /// independent of the order in which the objects are admitted. Copies
    /// inside a service have no payload here, but can grow the same way.
    fn small_neighbors(&self, mix: &Mix, room: impl FnOnce() -> Option<usize>) -> Option<usize> {
        // A short copy ends before the new connections can pay for their
        // setup. Server copies can have a check and a copy per object, and
        // often start with just the first page of a listing.
        let (rounds, usual) = match self.options.route {
            Route::ServerCopy { .. } if self.small_server_copies(mix.largest, mix.excess) => {
                (3, PARTS_IN_PROGRESS)
            }
            // Even a directory's local length can approach a MiB. Charge
            // the extra bytes once, not once per simultaneous transfer.
            Route::Upload | Route::Download if mix.largest > SMALL_PAYLOAD => (
                6,
                tuning::small_object_room(mix.largest).max(PARTS_IN_PROGRESS),
            ),
            _ => return None,
        };
        if mix.count <= rounds * usual as u64
            || !self.tuning.far()
            || self.bandwidth.is_some()
            || self.authorization.is_some()
            || self.tuning.upload_buffer_bytes < tuning::UPLOAD_BUFFER_BYTES
            // A mapping can name small objects that have since grown.
            || self.args.mapping.input.is_some()
            || self.args.transfer.tuning_options.is_some_and(|options| {
                options.s3_object_workers.is_some() || options.s3_requests.is_some()
            })
        {
            return None;
        }
        let separate = self.options.route == Route::Upload
            && self.options.automatic_part_size
            && mix.divided.0 == 1
            && mix.tiny();
        if !separate && mix.payload_room() <= usual {
            return None;
        }
        let (memory, slots) = (tuning::initial_memory(), room()?);
        let mut capacity = mix.room(memory, slots);
        if separate {
            capacity = capacity.max(mix.beside_upload(memory, slots));
        }
        let capacity = capacity
            .min(self.object_limit().unwrap_or(usize::MAX))
            .min(self.request_limits().1.unwrap_or(usize::MAX));
        // There must be room for at least one full step.
        (capacity >= usual + usual / 8).then_some(capacity)
    }

    pub(super) fn object_workers(&self, sizes: impl Iterator<Item = u64>) -> Result<Concurrency> {
        self.batch_workers(sizes, |_| Some(Listed::Unknown))
    }

    /// The workers for a download. `new` tells whether most of its files are not there yet.
    pub(super) fn download_workers(
        &self,
        sizes: impl Iterator<Item = u64>,
        new: impl Fn() -> bool,
    ) -> Result<Concurrency> {
        self.plan_batch(sizes, |_| Some(Listed::Unknown), 0, (true, &new), None)
    }

    pub(super) fn comparison_workers(
        &self,
        sizes: impl Iterator<Item = u64>,
    ) -> Result<Concurrency> {
        self.plan_batch(
            sizes,
            |_| Some(Listed::Unknown),
            0,
            (false, &|| false),
            None,
        )
    }

    pub(super) fn batch_workers(
        &self,
        sizes: impl Iterator<Item = u64>,
        listed: impl Fn(usize) -> Option<Listed>,
    ) -> Result<Concurrency> {
        self.plan_batch(sizes, listed, 0, (true, &|| false), None)
    }

    pub(super) fn upload_workers(
        &self,
        sources: &[local::Source],
        listed: impl Fn(usize) -> Option<Listed>,
    ) -> Result<Concurrency> {
        self.plan_batch(
            sources.iter().map(|s| s.meta.len),
            listed,
            0,
            (true, &|| false),
            Some(sources),
        )
    }

    /// Plan the workers of a small batch with a fixed count before deleting. A
    /// count that fails must not trigger deletions, nor may one fail afterwards
    /// because their connections are still open. Check against the descriptors
    /// open now, including the ones held by preparation.
    ///
    /// If either small batch needs the whole-batch allowance, also reserve room
    /// for the DELETE connections. Otherwise there is room for them beside the
    /// workers' three other descriptors each, as long as they take no more than
    /// a quarter of the free ones. Deletions keep to that, or to the ten they may
    /// always have, unless the user fixed the number of requests. Then reserve
    /// room for those connections that are more than the workers can take over.
    ///
    /// Other batches keep the usual check after pruning.
    pub(super) fn workers_before_pruning(
        &self,
        largest: u64,
        prepared: impl Iterator<Item = u64> + Clone,
        deletes: usize,
    ) -> Result<Option<Concurrency>> {
        let Some(workers) = self
            .args
            .transfer
            .tuning_options
            .and_then(|t| t.s3_object_workers)
        else {
            return Ok(None);
        };
        // A larger file that was skipped can leave a small batch.
        let largest = if largest <= SMALL_UPLOAD {
            largest
        } else if let Some(size) = prepared.clone().max() {
            size
        } else {
            return Ok(None);
        };
        if largest > SMALL_UPLOAD {
            return Ok(None);
        }
        let limit = crate::deletion::Concurrency::s3(&self.args);
        let reserve = if workers > tuning::small_object_capacity(largest)? {
            deletes
        } else if limit.automatic {
            0
        } else {
            deletes.min(limit.maximum).saturating_sub(workers)
        };
        self.plan_batch(
            prepared,
            |_| Some(Listed::Unknown),
            reserve,
            (true, &|| false),
            None,
        )
        .map(Some)
    }

    fn plan_batch(
        &self,
        sizes: impl Iterator<Item = u64>,
        listed: impl Fn(usize) -> Option<Listed>,
        reserve: usize,
        (copying, new): (bool, &dyn Fn() -> bool),
        sources: Option<&[local::Source]>,
    ) -> Result<Concurrency> {
        let mut mix = Mix::default();
        let mut empty = 0u64;
        let budget = self.tuning.upload_buffer_bytes;
        let limited = budget < tuning::UPLOAD_BUFFER_BYTES
            && self.authorization.is_none()
            && !self.args.dry_run;
        let kept_limit = HELD_UPLOAD_LIMIT.min(self.part_size(HELD_UPLOAD_LIMIT));
        let hold_limit = limited.then_some(kept_limit);
        let mut held = 0u64;
        // The memory for files that are kept there until they are sent.
        let mut kept = 0u64;
        let mut multipart = BTreeMap::<usize, usize>::new();
        self.tuning.usual_parts();
        // How many of the first files seem to be there already, and how many are surely sent.
        let (mut there, mut lacking) = (0u64, 0u64);
        for (i, size) in sizes.enumerate() {
            self.count(&mut mix, size);
            if mix.count <= FIRST_FILES {
                let same = |n| n == size || self.args.ignore_existing;
                match listed(i) {
                    Some(Listed::Present(n) | Listed::Copied(n)) if same(n) => there += 1,
                    Some(Listed::Unknown) | None => {}
                    Some(Listed::Absent) if self.args.existing => {}
                    _ => lacking += 1,
                }
            }
            if size <= kept_limit {
                kept = kept.saturating_add(u64::from(crate::s3::file_body::held_size(size)));
            }
            if let Some(max) = hold_limit {
                // A matching size often needs just a HEAD. Use the listing
                // already available to estimate buffer demand without waiting
                // for more pages. The upload still checks each object as usual.
                let upload = match listed(i) {
                    Some(Listed::Present(n) | Listed::Copied(n)) => {
                        n != size && !self.args.ignore_existing
                    }
                    Some(Listed::Absent) => !self.args.existing,
                    Some(Listed::Unknown) => true,
                    // Pending checks do not need buffer space yet. Leave
                    // room for parts if a large file turns out to need them.
                    None => size > max,
                };
                if upload && size <= max {
                    held = held.saturating_add(u64::from(crate::s3::file_body::held_size(size)));
                } else if upload {
                    let parts = size.div_ceil(self.part_size(size)) as usize;
                    let parallel = parts.min(self.part_workers());
                    if parallel > 1 {
                        *multipart.entry(parallel).or_default() += 1;
                    }
                }
            }
            empty += u64::from(size == 0);
        }
        if mix.count == 0 {
            return Ok(Concurrency {
                objects: 1,
                ready: usize::MAX,
                requests: None,
            });
        }
        let tiny = mix.tiny();
        let Mix {
            count,
            bytes,
            largest,
            divided,
            ..
        } = mix;
        let route = &self.options.route;
        let single_request = self.single_requests(largest);
        let more_objects = self.more_objects(&mix)
            && tuning::small_object_capacity_reserving(0, reserve)
                .is_ok_and(|objects| objects >= PARTS_IN_PROGRESS);
        let fixed_workers = self
            .args
            .transfer
            .tuning_options
            .and_then(|t| t.s3_object_workers);
        let object_limit = self
            .args
            .transfer
            .resource_limits
            .as_ref()
            .and_then(|limits| limits.s3_object_workers)
            .unwrap_or(usize::MAX);
        let small_upload = *route == Route::Upload && largest <= SMALL_UPLOAD;
        // For small objects allow payloads within 256 MiB and four
        // descriptors per object. Only small uploads require that much
        // room to proceed at all.
        let room = tuning::DownloadRoom::current;
        let small_capacity = |largest| {
            let capacity = tuning::small_object_capacity_reserving(largest, reserve);
            if small_upload {
                capacity
            } else {
                Ok(capacity.unwrap_or_else(|_| room().streamed(&self.args)))
            }
        };
        let neighbors = if copying {
            self.small_neighbors(&mix, || {
                tuning::small_object_capacity_reserving(0, reserve).ok()
            })
        } else {
            None
        };
        let mut capacity = if let Some(room) = neighbors {
            room
        } else if route.is_server_copy() {
            // These requests need no files, only a connection.
            tuning::usual_ceiling(tuning::connection_room(0, 1), &self.args)
        } else if !single_request {
            room().streamed(&self.args)
        } else if *route == Route::Upload {
            // Keep the measured Tigris ceiling for files of 1 to 16 MiB. It is for
            // files of one size. With a few large ones among small ones, most requests
            // would be idle. The upload buffer budget bounds memory separately.
            let buffer_size = if self.tuning.tigris() {
                (bytes / count).clamp(1 << 20, 8 << 20)
            } else {
                1 << 20
            };
            small_capacity(largest.min(buffer_size))?
        } else if *route == Route::Download && copying && !self.args.dry_run {
            room().capacity(largest, &self.args)
        } else if largest < 1024 * 1024 {
            small_capacity(largest)?
        } else {
            room().streamed(&self.args)
        };
        if copying && single_request {
            let files = || tuning::small_object_capacity_reserving(0, reserve).ok();
            capacity = self.as_many_as_asked(capacity, files);
        }
        if let Some(requested) = fixed_workers.filter(|&n| small_upload && n > capacity) {
            // Before refusing a fixed count, check what the objects really
            // need. A directory's length on disk can set both the largest
            // size and the total over budget, but its marker is empty.
            let mut payload = largest;
            let mut total = bytes.saturating_add(empty);
            if let Some(sources) = sources.filter(|_| total > budget) {
                (payload, total) = sources
                    .iter()
                    .map(local::Source::object_size)
                    .fold((0, 0u64), |(largest, total), size| {
                        (largest.max(size), total.saturating_add(size.max(1)))
                    });
                if payload < largest {
                    // This batch would have failed. Let each worker use a
                    // request if the largest real payload permits it.
                    capacity = small_capacity(payload)?.min(requested);
                }
            }
            // If the whole batch fits, only descriptors and the task
            // ceiling can limit the fixed count.
            let fits = total <= budget;
            let capacity = if fits { small_capacity(0)? } else { capacity };
            if requested > capacity {
                let when = if reserve > 0 { " before pruning" } else { "" };
                // The buffers may have no room for that many either.
                let limited =
                    requested <= tuning::small_object_room(if fits { 0 } else { payload });
                let or = if limited {
                    format!(", or {}", crate::open_files::raise_it())
                } else {
                    String::new()
                };
                bail!("s3-objects exceeds the available small-upload capacity{when} ({capacity}); lower it{or}");
            }
        }
        // Count whole chunks, including a short last one. A streamed file
        // uses no buffer here, but the other files in its batch still do.
        let buffered = if held == 0 {
            usize::MAX
        } else {
            (budget / held.div_ceil(count)).max(1) as usize
        };
        let objects = fixed_workers.unwrap_or(if single_request || neighbors.is_some() {
            capacity
        } else {
            self.objects_in_parts(&mix, more_objects, capacity)
        });
        let objects = objects.min(object_limit).min(buffered);
        let capacity = if held == 0 {
            capacity
        } else if single_request {
            // A tighter object ceiling also limits single requests.
            objects
        } else {
            // Every active file can use one request. Only the busiest
            // files that fit together can add concurrent parts. Counting
            // queued files too can make the first backoff ineffective.
            let mut slots = objects.min(count as usize);
            let mut requests = slots;
            for (parallel, files) in multipart.into_iter().rev() {
                let active = slots.min(files);
                requests += active * (parallel - 1);
                slots -= active;
                if slots == 0 || requests >= capacity {
                    break;
                }
            }
            capacity.min(requests)
        };
        let medium = self.medium_from_afar(&mix);
        let average = bytes / count;
        let (initial, gradual) = if self.options.gateway.is_some()
            && self.tuning.far()
            && largest <= tuning::PATH_BUFFER
            && single_request
        {
            // The helper budgets the provider's sockets separately. These
            // requests share a single WAN connection, so there is no TCP or
            // TLS startup for each new request. As with tiny uploads, fill
            // the bounded window on the first trip.
            (capacity, false)
        } else if neighbors.is_some() && small_upload {
            // Without a measurement, grow from the old size-based limit.
            // The extra room needn't turn into a burst of connections.
            (tuning::small_object_room(largest), true)
        } else if neighbors.is_some() {
            // A request can reuse a connection while the one it started
            // finishes opening in the background. Increase by an eighth
            // at a time to avoid opening several times as many as pay.
            tuning::small_object_requests(true)
        } else if medium {
            // Doubling so many would be too much at once for some paths.
            (tuning::FAR_REQUESTS, true)
        } else {
            self.initial_requests(tiny, small_upload, single_request, capacity)
        };
        let many = tiny_beside(crate::s3::threads()).min(capacity);
        let suits = average <= FIRST_TRIP && copying && initial < many;
        let (initial, gradual) = match suits && self.beside_but_slow() {
            true => (many, true),
            false => (initial, gradual),
        };
        // For files that are there already, an upload mostly takes a question. Many small ones
        // can be asked about at once, so most of these have to be known to be sent.
        let first = count.min(FIRST_FILES);
        let are_new = match average < SMALL_UPLOAD {
            true => 2 * lacking >= first,
            false => 2 * there <= first,
        };
        let suits = match route {
            _ if !copying => None,
            Route::Upload if single_request && are_new => self.first_uploads(average),
            // Look for files only if that can change anything.
            Route::Download => self.first_downloads(&mix).filter(|&suits| {
                let (fixed, ceiling) = self.request_limits();
                let most = ceiling.unwrap_or(usize::MAX).min(capacity).min(objects);
                let fewer = suits < initial.min(most) && (suits as u64) < count;
                fewer && fixed.is_none() && new()
            }),
            _ => None,
        };
        let suits = suits.map(|suits| suits.min(capacity));
        let usual = initial;
        let (initial, gradual) = match suits {
            Some(suits) if suits <= initial => (suits, true),
            _ => (initial, gradual),
        };
        let (initial, usual) = if more_objects && !medium {
            // Objects of one request fill a path with fewer. There can be one
            // more for each part that the others can be divided into, the
            // short last ones included.
            let least = match route {
                Route::Download => tuning::MIN_DOWNLOAD_PART,
                _ => tuning::MIN_UPLOAD_PART,
            };
            let parts = divided.0 + (divided.1 / least) as usize;
            let most = tuning::INITIAL_REQUESTS + parts;
            (initial.min(most), usual.min(most))
        } else {
            (initial, usual)
        };
        // Tiny files mostly wait for the service, and their connections cost about as
        // much as they do themselves.
        let tiny_uploads = small_upload && average <= FIRST_TRIP;
        // At the small-upload boundary, keep a slower start without
        // lowering the ceiling for the whole batch.
        let opens = tiny_uploads && fixed_workers.is_none() && self.tuning.far();
        // So many more wait at once then that they would not fit in little memory.
        let share = opens
            && !self.short_of_memory()
            && self.tuning.ahead().shares()
            && sources.is_some_and(|sources| self.share(sources));
        let opens = opens
            && (neighbors.is_none()
                || largest < SMALL_UPLOAD
                || !share && self.tuning.opens_fewer(count as usize, average));
        let mut wait_for_pool = neighbors.is_some();
        if self.args.storage.source_authorization.is_some()
            && single_request
            && largest <= tuning::PATH_BUFFER
        {
            self.tuning.requests.configure_signed_relay(capacity);
            self.source_requests().configure_signed_relay(capacity);
        } else if opens && self.tuning.open(count as usize, average, capacity, share) {
            // Opening already accounts for the cost of new connections.
            wait_for_pool = false;
        } else {
            self.tuning.configure(initial, capacity, gradual);
            self.configure_source(initial, capacity, gradual);
            // If less than another round of files waits, each gets a slot soon anyway.
            let waits = count >= 2 * initial as u64;
            // Tigris refuses some beyond about 300 at once.
            let downloads = *route == Route::Download && copying && !self.args.dry_run;
            if downloads
                && average < SMALL_DOWNLOAD
                && self.options.gateway.is_none()
                && !self.tuning.tigris()
            {
                self.tuning.requests.double_unqueued(true);
            }
            // A storage helper does not tell what its connections move.
            match (route, suits) {
                _ if self.options.gateway.is_some() => {}
                (Route::Download, Some(_)) if initial < usual => {
                    self.tuning.widen_if_fast(None, usual);
                }
                (Route::Upload, Some(suits)) if waits => {
                    // Smaller files hardly wait for the path, so their number goes on doubling.
                    let fast = (suits.min(objects) > initial && !tiny).then_some(suits);
                    let faster = (average <= FASTER_AVERAGE && self.within(BESIDE))
                        .then_some(FASTER_REQUESTS);
                    let most = suits.max(faster.unwrap_or(0));
                    if most.min(objects) > initial {
                        self.tuning.widen_if_fast(fast, most);
                    }
                    let as_it_likes = fixed_workers.is_none()
                        && object_limit == usize::MAX
                        && self.request_limits() == (None, None);
                    if average >= LEAST_WAITING && single_request && as_it_likes {
                        let files = tuning::small_object_capacity_reserving(0, reserve);
                        let more = files.unwrap_or(0).saturating_sub(objects);
                        let more = waiting_room(more, tuning::initial_memory());
                        self.tuning.leave_out_waiting(more, average < SMALL_UPLOAD);
                    }
                }
                _ => {}
            }
        }
        self.tuning.ahead().wait_for_pool(wait_for_pool);
        if *route == Route::Download
            && copying
            && !self.args.dry_run
            && self.request_limits() == (None, None)
            && fixed_workers.is_none()
        {
            // Each can need as many open files as any other small object.
            let room = tuning::small_object_capacity_reserving(1, reserve).unwrap_or(0);
            let most = room.min(tuning::WITH_ARRIVED);
            self.tuning.requests.count_arrived(most);
        }
        self.divide(&mix, objects);
        // Bound preparation by the usual pool. The smaller memory budget
        // above limits active objects separately, including preparation.
        // Larger files, and storage-authorized uploads, keep nothing there
        // and are read again to send anyway.
        let ready = if *route == Route::Upload && self.authorization.is_none() {
            (tuning::UPLOAD_BUFFER_BYTES.saturating_mul(count) / kept.max(1)) as usize
        } else {
            usize::MAX
        };
        let concurrency = Concurrency {
            objects,
            ready,
            requests: fixed_workers
                .is_none()
                .then(|| self.tuning.requests.clone()),
        };
        self.tuning.report(concurrency.limit());
        Ok(concurrency)
    }

    /// Count an object of this size among those of `mix`.
    pub(super) fn count(&self, mix: &mut Mix, size: u64) {
        let part = self.part_size_from(size, (tuning::UPLOAD_PART, tuning::DOWNLOAD_PART));
        if size > part && !self.options.route.is_server_copy() {
            let (divided, bytes) = mix.divided;
            mix.divided = (divided + 1, bytes.saturating_add(size));
            mix.requests += size.div_ceil(part);
        } else {
            mix.requests += 1;
        }
        mix.count += 1;
        let payload = if self.options.route == Route::Upload && size <= HELD_UPLOAD_LIMIT {
            u64::from(crate::s3::file_body::held_size(size))
        } else {
            size
        };
        let extra = if self.options.route.is_server_copy() && size > SMALL_PAYLOAD {
            size
        } else {
            payload.saturating_sub(SMALL_PAYLOAD)
        };
        mix.excess = mix.excess.saturating_add(extra);
        mix.largest = mix.largest.max(size);
        mix.bytes = mix.bytes.saturating_add(size);
    }

    /// Whether objects of up to `largest` bytes take one request each.
    pub(super) fn single_requests(&self, largest: u64) -> bool {
        largest
            <= if self.options.route.is_server_copy() {
                self.copy_request_limit(largest)
            } else {
                self.part_size(largest)
            }
    }

    /// Whether more objects in progress pay, if there is room for them. They take
    /// more open files and memory, and reserve disk space for downloads from the
    /// start. They only pay where objects wait for the endpoint, not where it is
    /// nearby.
    fn more_objects(&self, mix: &Mix) -> bool {
        !self.single_requests(mix.largest)
            && !mix.tiny()
            && !self.nearby()
            && match self.options.route {
                Route::Upload => self.tuning.upload_buffer_bytes == tuning::UPLOAD_BUFFER_BYTES,
                Route::Download => true,
                Route::Relay { .. } => self.tuning.relay_room,
                Route::ServerCopy { .. } => false,
            }
    }

    /// How many objects to have in progress where some take several parts, beside up
    /// to `capacity` requests.
    fn objects_in_parts(&self, mix: &Mix, more_objects: bool, capacity: usize) -> usize {
        let objects = if mix.tiny() {
            // Mostly small objects, with a few in parts.
            256
        } else if more_objects {
            let objects = PARTS_IN_PROGRESS as u64 * mix.count / mix.requests;
            MULTIPART_OBJECTS.max(objects as usize)
        } else {
            MULTIPART_OBJECTS
        };
        // An upload in parts holds its file, the record of its parts, the lock of that
        // and their directory open.
        let uploads = (capacity / 4).max(1);
        match self.options.route {
            _ if capacity >= PARTS_IN_PROGRESS => objects,
            Route::Upload if mix.divided.0 > uploads => objects.min(uploads),
            Route::Download => objects.min(capacity),
            _ => objects,
        }
    }

    /// Choose the parts of a batch with up to `objects` in progress.
    fn divide(&self, mix: &Mix, objects: usize) {
        if let (divided @ 1.., bytes) = mix.divided {
            let active = objects.min(divided);
            self.tuning.share(active, tuning::part_room);
            let slots = active.saturating_mul(self.part_workers());
            self.tuning.divide(divided, bytes, slots);
        }
    }

    /// Where each object takes one request, a fixed number of these needs as many objects, if
    /// there can be as many `files` open. Files to upload that find no room in memory are read
    /// as they are sent.
    fn as_many_as_asked(&self, capacity: usize, files: impl Fn() -> Option<usize>) -> usize {
        let options = self.args.transfer.tuning_options;
        let fixed = options.and_then(|options| options.s3_object_workers);
        match (self.request_limits().0, fixed) {
            (Some(asked), None) if asked > capacity => {
                capacity.max(asked.min(files().unwrap_or(0)))
            }
            _ => capacity,
        }
    }

    /// Fit the limits of a download that has begun to the objects it is known to
    /// hold by now, as if it had begun with all of them. Only the requests in
    /// flight go on from what has been measured. `room` is the allowance for
    /// open files when it began. `divided` tells whether
    /// more of them are moved in parts than when this was called last.
    pub(super) fn go_on_with(&self, mix: &Mix, room: tuning::DownloadRoom, divided: bool) {
        let single = self.single_requests(mix.largest);
        let neighbors = self.small_neighbors(mix, || room.small);
        self.tuning.ahead().wait_for_pool(neighbors.is_some());
        let mut capacity = neighbors.unwrap_or_else(|| room.capacity(mix.largest, &self.args));
        if single {
            capacity = self.as_many_as_asked(capacity, || room.small);
        }
        let objects = if single || neighbors.is_some() {
            capacity
        } else {
            let roomy = room.small.is_some_and(|room| room >= PARTS_IN_PROGRESS);
            self.objects_in_parts(mix, self.more_objects(mix) && roomy, capacity)
        };
        let options = self.args.transfer.tuning_options;
        let fixed = options.and_then(|options| options.s3_object_workers);
        let most = self.object_limit().unwrap_or(usize::MAX);
        let objects = fixed.unwrap_or(objects).min(most);
        self.tuning.requests.fit(capacity, objects);
        let average = mix.bytes / mix.count.max(1);
        match average < SMALL_DOWNLOAD {
            true => self.tuning.widen_now(),
            false => self.tuning.requests.double_unqueued(false),
        }
        if divided {
            self.tuning.usual_parts();
            self.divide(mix, objects);
        }
    }

    /// Wait for a turn to read a whole file, as an upload does that needs its
    /// hash before sending anything. More files read at once would share the
    /// speed of their storage, and sending would only start later. Where the
    /// user set the number of objects in progress, all of them can be read.
    pub(super) async fn turn_to_read_first(
        &self,
    ) -> Result<Option<tokio::sync::SemaphorePermit<'static>>> {
        static TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MULTIPART_OBJECTS);
        let options = self.args.transfer.tuning_options;
        if options.is_some_and(|options| options.s3_object_workers.is_some()) {
            return Ok(None);
        }
        Ok(Some(self.unless_cancelled(TURNS.acquire()).await??))
    }

    /// Whether this is a download from a far endpoint, mostly of objects of a few
    /// megabytes that take one request each, and there is room for `FAR_REQUESTS`.
    fn medium_from_afar(&self, mix: &Mix) -> bool {
        self.options.route == Route::Download
            && !mix.tiny()
            && mix.bytes / mix.count <= tuning::FAR_AVERAGE
            && mix.divided.1 <= mix.bytes / 2
            && self.tuning.far()
            && tuning::part_room() >= tuning::FAR_REQUESTS
    }

    /// How many files of this average size to upload at once on a fast path, if that is
    /// known for files of this size, and the service and this machine allow it. Each may
    /// take memory to hash, beside what is set aside for uploads.
    fn first_uploads(&self, average: u64) -> Option<usize> {
        let (least, waits, size) = match self.within(SHORT_ROUND) {
            true => (FIRST_TRIP + 1, upload_waits(average), average + OPENING),
            false => (LARGER_UPLOAD, UPLOAD_WAITS, average),
        };
        let applies = (least..=tuning::WHOLE_UPLOAD).contains(&average)
            && !self.tuning.tigris()
            && !self.short_of_memory();
        self.suits(size, waits).filter(|_| applies)
    }
    /// How many connections to open for uploads of this average and `largest` size if the service
    /// is some way off, while it answers what is there. A small file is then sent over each. Of
    /// larger ones, a copy goes on with so many if the path is fast.
    pub(super) fn uploads_at_once(&self, average: u64, largest: u64) -> usize {
        let limited = self.bandwidth.is_some() || self.paced_link() || self.short_of_memory();
        // `first_uploads` has nothing for these.
        let long = average > tuning::WHOLE_UPLOAD || !self.single_requests(largest);
        let as_usual = self.tuning.tigris() || limited || long;
        match average < SMALL_UPLOAD {
            true if self.tuning.tigris() => MULTIPART_REQUESTS,
            true => tuning::FAR_SMALL_REQUESTS,
            false if as_usual => tuning::INITIAL_REQUESTS,
            false => {
                let fast = || in_flight(average, UPLOAD_WAITS, FAR_ANSWER);
                let most = self.request_limits().0.unwrap_or_else(fast);
                most.min(tuning::FAR_SMALL_REQUESTS)
            }
        }
    }
    /// The same for a download of small files, if most of it is in files that take one
    /// request each. Larger ones start with fewer anyway, and tiny ones hardly fill a path.
    /// Over a long round trip, connections take long to come up to speed, and more of them
    /// make up for that.
    fn first_downloads(&self, mix: &Mix) -> Option<usize> {
        let average = mix.bytes / mix.count;
        let applies = (SMALL_DOWNLOAD..1 << 20).contains(&average)
            && mix.divided.1 <= mix.bytes / 2
            && self.options.gateway.is_none()
            && self.tuning.far()
            && self.within(SHORT_ROUND)
            && self.tuning.first_answer() <= Some(SHORT_ANSWER);
        self.suits(average, DOWNLOAD_WAITS).filter(|_| applies)
    }
    /// Whether the service takes its time over each request, although this machine is in its own
    /// data center or next to it. Uploads to Tigris keep their usual start, which measured
    /// faster there. A server of one's own may be slow because it is small. In the same network,
    /// it mostly goes without TLS.
    fn beside_but_slow(&self) -> bool {
        let route = &self.options.route;
        (*route == Route::Upload && !self.tuning.tigris() || *route == Route::Download)
            && !(self.args.dry_run || self.bandwidth.is_some() || self.paced_link())
            && self.within(BESIDE)
            && self.tuning.control_latency() >= Some(SLOW_ANSWER)
            && !crate::s3::client::is_plain_http_endpoint(self.options.endpoint.as_deref())
            && enough_memory(tuning::initial_memory())
    }
    /// Whether a round trip to the service is known to take no longer than this.
    fn within(&self, most: Duration) -> bool {
        let round = self.tuning.ahead().round();
        round.is_some_and(|round| round <= most)
    }
    fn suits(&self, average: u64, waits: f64) -> Option<usize> {
        if self.args.dry_run || self.bandwidth.is_some() || self.paced_link() {
            return None;
        }
        let answer = self.tuning.first_answer()?;
        let slow = self.tuning.control_latency() >= Some(SLOW_ANSWER);
        slow.then(|| in_flight(average, waits, answer))
    }

    pub(super) fn short_of_memory(&self) -> bool {
        self.tuning.upload_buffer_bytes < tuning::UPLOAD_BUFFER_BYTES
    }

    /// Requests in flight when a batch starts, and whether they grow from
    /// there gradually. The limit then moves with what the batch's own
    /// requests measure, so the start only saves the windows it would take
    /// to get there, which a short copy cannot win back.
    fn initial_requests(
        &self,
        tiny: bool,
        small_upload: bool,
        single_request: bool,
        capacity: usize,
    ) -> (usize, bool) {
        if tiny && self.tuning.far() {
            // Small objects' requests mostly wait for the round trip. Small
            // files to upload start with all their memory and descriptors
            // allow, which is as many as their requests can use.
            if small_upload {
                let near_far = self
                    .tuning
                    .control_latency()
                    .is_some_and(|latency| latency < tuning::NEAR_FAR_LATENCY);
                return (
                    if near_far {
                        capacity.min(2048)
                    } else {
                        capacity
                    },
                    false,
                );
            }
            // Each download in flight holds its response. Start gradually
            // so that short copies don't hold thousands they would barely
            // use. A long copy can speed up once small reads show they
            // share connections without queuing.
            return tuning::small_object_requests(true);
        }
        if single_request && !tiny {
            // Objects of a megabyte or more fill a path with fewer requests.
            (tuning::INITIAL_REQUESTS, false)
        } else {
            (MULTIPART_REQUESTS, false)
        }
    }

    /// Whether the endpoint is nearby, or both are.
    fn nearby(&self) -> bool {
        let source = self.source.as_ref();
        self.tuning.local() && source.is_none_or(|source| source.tuning.local())
    }

    /// The largest file that is sent in one request, if the user set no part size.
    /// Without much memory, fewer files are in progress if they go in parts.
    fn whole_upload(&self) -> u64 {
        match self.tuning.tigris() {
            _ if self.short_of_memory() => self.usual_upload_part(),
            true => tuning::TIGRIS_WHOLE_UPLOAD,
            false => tuning::WHOLE_UPLOAD,
        }
    }
    /// The most that a part of an upload has, if the user set no part size.
    pub(super) fn usual_upload_part(&self) -> u64 {
        match self.tuning.tigris() {
            true => TIGRIS_UPLOAD_PART,
            false => tuning::UPLOAD_PART,
        }
    }
    pub(super) fn part_size(&self, size: u64) -> u64 {
        let chosen = (self.tuning.upload_part(), self.tuning.download_part());
        self.part_size_from(size, chosen)
    }

    /// The part size for an object of this size, where the parts of larger uploads
    /// and downloads are `chosen` so unless something else speaks against it.
    fn part_size_from(&self, size: u64, (upload, download): (u64, u64)) -> u64 {
        let seed = if !self.options.automatic_part_size {
            self.options.part_size
        } else {
            match self.options.route {
                // AWS copied 1 GiB in 0.40 s in parts of 16 MiB, in 0.59 s in parts of 32 MiB, and in
                // 0.87 s in parts of 64 MiB. More parts than requests at the same time only cost.
                Route::ServerCopy { .. } if self.options.copies_parts_sooner() => {
                    let most = size.div_ceil(PARTS_IN_PROGRESS as u64);
                    most.next_multiple_of(1 << 20).clamp(32 << 20, 256 << 20)
                }
                // No payload buffer: larger parts reduce provider round trips.
                Route::ServerCopy { .. } => 256 << 20,
                Route::Upload if size <= self.whole_upload() => self.whole_upload(),
                Route::Upload if self.tuning.tigris() => TIGRIS_UPLOAD_PART,
                // Nearby, no connection's rate is limited: more would only cost
                // more to open.
                Route::Upload if !self.nearby() => upload,
                Route::Relay { .. } if size > tuning::UPLOAD_PART && !self.nearby() => {
                    // Smaller ones only take longer if memory has room for all
                    // that may be in flight anyway.
                    let fits = cross_copy::BUFFER_BYTES / tuning::UPLOAD_PART;
                    let most = self.part_workers().min(self.tuning.request_capacity());
                    if most as u64 > fits {
                        upload.min(tuning::RELAY_PART)
                    } else {
                        upload
                    }
                }
                Route::Upload | Route::Relay { .. } => tuning::UPLOAD_PART,
                // A few large ranges fill a nearby endpoint's path, and each
                // range in flight holds several megabytes of buffers.
                Route::Download if self.tuning.local() => LOCAL_PART,
                Route::Download if self.tuning.tigris() => TIGRIS_PART,
                Route::Download if size > tuning::DOWNLOAD_PART => download,
                Route::Download => tuning::DOWNLOAD_PART,
            }
        };
        seed.max(least_part(size))
    }

    /// Whether an object can have as many requests in flight as the copy. The user may allow
    /// it fewer.
    fn all_for_one(&self) -> bool {
        let fixed = !self.options.automatic_concurrency;
        let most = if fixed {
            self.options.concurrency
        } else {
            usize::MAX
        };
        self.cap_part_workers(most) >= self.tuning.request_capacity()
    }

    /// Only a lone object needs to fill the path by itself. Keep existing
    /// geometry under pacing, fixed part settings or a tight resource budget.
    pub(super) fn local_download_limit(&self, size: u64, memory: u64) -> Option<usize> {
        // Leave headroom for the process and socket buffers on small hosts.
        if memory < 256 << 20
            || size <= LOCAL_PART
            || !self.options.automatic_part_size
            || !self.options.automatic_concurrency
            || self.bandwidth.is_some()
            || !self.tuning.local()
        {
            return None;
        }
        let limit = self
            .cap_part_workers(MAX_LOCAL_WORKERS)
            .min(self.tuning.request_limit())
            // Use the existing socket and descriptor reserve. The payload
            // cap here accounts for one direct buffer per reader.
            .min(tuning::small_object_capacity(writer::DIRECT_CHUNK as u64).ok()?);
        (limit >= LOCAL_WORKERS).then_some(limit)
    }

    /// Only balance objects that cannot fill four 64 MiB ranges.
    pub(super) fn balanced_part(&self, size: u64) -> Option<u64> {
        (self.options.automatic_part_size
            && size > LOCAL_PART
            && size < LOCAL_PART * LOCAL_WORKERS as u64)
            .then(|| {
                size.div_ceil(LOCAL_WORKERS as u64)
                    .next_multiple_of(1 << 20)
            })
    }

    /// Whether a download that is `planned` with parts of this size can go on
    /// with parts of the `saved` size. Of the sizes that syq chooses, any will
    /// do: the rest of a batch changes how far parts are divided, and a nearby
    /// endpoint, which gets larger parts, can seem farther away in another run.
    pub(super) fn reusable_part(&self, size: u64, planned: u64, saved: u64) -> bool {
        let least = least_part(size).max(tuning::MIN_DOWNLOAD_PART);
        let balanced = self.balanced_part(size).unwrap_or(least);
        let others = [LOCAL_PART, TIGRIS_PART, least, balanced];
        let chosen = |part| tuning::automatic_download_part(part) || others.contains(&part);
        saved == planned
            || (self.options.automatic_part_size && [planned, saved].map(chosen) == [true; 2])
    }

    // On a distant path, halve the round trips for large downloads, leaving
    // at least four rounds of requests at the usual multipart concurrency.
    // Keep recovery parts at their original size across clients and reruns.
    pub(super) fn download_range_size(&self, size: u64, part_size: u64) -> u64 {
        let usual = if self.options.automatic_concurrency {
            MULTIPART_REQUESTS
        } else {
            MULTIPART_REQUESTS.max(self.part_workers())
        };
        if self.options.automatic_part_size
            && part_size == 8 << 20
            && size >= 4 * usual as u64 * (2 * part_size)
            && self.tuning.far()
        {
            2 * part_size
        } else {
            part_size
        }
    }

    pub(super) fn part_workers(&self) -> usize {
        let workers = if !self.options.automatic_concurrency {
            self.options.concurrency
        } else {
            match self.options.route {
                // Every part still acquires a permit from the shared budget. The
                // relay's buffer budget bounds its parts in memory as well.
                Route::ServerCopy { .. } | Route::Relay { .. } => self.tuning.request_capacity(),
                Route::Download if self.tuning.local() => LOCAL_WORKERS,
                // Counts measured there; they do not grow for a lone object.
                Route::Upload if self.tuning.tigris() => 32,
                Route::Download if self.tuning.tigris() => tuning::OBJECT_PARTS,
                // The request limit, not this, bounds parts across objects.
                Route::Upload | Route::Download => self.tuning.object_parts(),
            }
        };
        self.cap_part_workers(workers)
    }

    /// How many parts of an object are copied between services at a time. Each
    /// takes a request at both, largely one after the other.
    pub(super) fn relay_workers(&self) -> usize {
        let workers = self.part_workers();
        if self.options.automatic_concurrency {
            self.cap_part_workers(2 * workers)
        } else {
            workers
        }
    }

    fn cap_part_workers(&self, workers: usize) -> usize {
        workers.min(
            self.args
                .transfer
                .resource_limits
                .as_ref()
                .and_then(|limits| limits.s3_part_workers)
                .unwrap_or(usize::MAX),
        )
    }

    // A few ranges on a fast link can hash in parallel and feed larger
    // batches to one writer. At 16 ranges that holds up to 8 MiB of payload
    // in the active batches per file, besides the queue and SDK buffers.
    // Keep the usual pacing granularity under a bandwidth cap.
    pub(super) fn parallel_buffered_ranges(&self, workers: usize) -> bool {
        self.tuning.local()
            && (2..=MAX_LOCAL_WORKERS).contains(&workers)
            && self.tuning.request_limit() > 1
            && self.bandwidth.is_none()
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn download_fast_range(
        &self,
        object: &Object,
        output: &writer::Writer,
        offset: u64,
        length: u64,
        initial: Option<Answer>,
        initial_slot: Option<crate::s3::tuning::Permit>,
        algorithm: Option<HashAlgorithm>,
        tree: Option<&mut subtrees::Part>,
    ) -> Result<String> {
        self.download_fast_range_into(
            object,
            DownloadSink::Writer(output),
            offset,
            length,
            initial,
            initial_slot,
            algorithm.map(|algorithm| (algorithm.into(), length)),
            tree,
            None,
            None,
        )
        .await
        .map(|(hash, _)| hash)
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn download_fast_range_into(
        &self,
        object: &Object,
        mut output: DownloadSink<'_>,
        offset: u64,
        length: u64,
        mut initial: Option<Answer>,
        initial_slot: Option<crate::s3::tuning::Permit>,
        hashing: Option<(PartCheck, u64)>,
        mut tree: Option<&mut subtrees::Part>,
        mut sample: Option<(&RangeRamp, u64)>,
        siblings: Option<&Siblings>,
    ) -> Result<(String, Option<String>)> {
        let mut slot = match initial_slot {
            Some(slot) => Some(slot),
            None => Some(self.tuning.requests.acquire().await),
        };
        let mut attempt = 0;
        // How often others have failed to help.
        let mut unhelped = 0;
        // Hold the process-local recovery slot until the retried range finishes.
        let mut recovery = None;
        let mut done = 0;
        let mut hash = hashing.map(RangeHasher::new);
        let mut batch = Vec::new();
        let mut batch_size = 0;
        let batch_limit = match &output {
            DownloadSink::Writer(writer) => writer.batch_size(),
            _ => writer::BUFFERED_CHUNK,
        };
        let mut fragments = bytes::BytesMut::new();
        loop {
            self.check_cancelled()?;
            let held = match slot.take() {
                Some(slot) => slot,
                None => self.tuning.requests.acquire().await,
            };
            let unsent = attempt == 0 && initial.is_none();
            if unsent && siblings.is_some_and(|s| s.failed.load(Relaxed)) {
                held.unused();
                return Err(Stopped.into());
            }
            let started = crate::s3::diagnostics::start();
            let body_started = tokio::time::Instant::now();
            let mut waited = Duration::ZERO;
            let mut next_check = Duration::from_secs(1);
            let done_before = done;
            let attempt_offset = offset + done;
            let attempt_length = length - done;
            // How fast a comparison reads says nothing about the requests of the
            // copy, which may be uploads.
            let copies = matches!(output, DownloadSink::Writer(_) | DownloadSink::Memory(_));
            // The last retry of all is not to depend on others.
            let helps = unhelped < tuning::VAIN && attempt < self.options.retries;
            let flight = (copies && helps)
                .then(|| {
                    let replaced = !self.all_for_one();
                    held.flight(attempt_length, length, initial.is_some(), replaced)
                })
                .flatten()
                .map(Arc::new);
            let mut held = Some(held);
            // Whether this attempt's GET succeeded. A body or local write that
            // fails afterwards is not a sign that the service is down.
            let mut answered = initial.is_some();
            let mut retry_delay = None;
            // Whether the GET failed in a way no resend can fix.
            let mut unanswerable = false;
            // Whether a write to the file failed, which no resend can fix either.
            let mut unwritten = false;
            // Whether no other request can bring any of the range.
            let mut keeps_all = false;
            // Whether only the end of the answer would have shown if all of it is right.
            let mut checked = false;
            let result = async {
                let mut recover = |done: u64, waited: Duration| {
                    // One that others help need not start over, and the service may want to
                    // be left alone.
                    if flight.as_ref().is_some_and(|flight| flight.goes_on())
                        || attempt != 0
                        || self.options.retries == 0
                        || done >= length
                        || waited < next_check
                        || self.paced_link()
                    {
                        return false;
                    }
                    next_check = waited + Duration::from_millis(250);
                    recovery = self.tuning.reads.retry(length, body_started, waited);
                    if recovery.is_some() {
                        crate::s3::diagnostics::record(serde_json::json!({
                            "phase": "download_slow_retry", "bytes": length,
                            "received": done, "network_wait_s": waited.as_secs_f64(),
                        }));
                    }
                    recovery.is_some()
                };
                let answer = if let Some(answer) = initial.take() {
                    answer
                } else {
                    let end = offset + length.saturating_sub(1);
                    let range = (length > 0).then(|| format!("bytes={attempt_offset}-{end}"));
                    let version = self.get_version(object);
                    let send = self.source_version.request(version, |version| {
                        self.client
                            .get_object()
                            .bucket(&self.options.bucket)
                            .key(&object.key)
                            .set_range(range.clone())
                            .set_version_id(version)
                            .customize()
                            .config_override(crate::s3::client::without_sdk_retries())
                            .send()
                    });
                    let held = held.as_ref().expect("the request has a slot");
                    // A small download usually has its initial response
                    // already. Keep this send out of every waiting task.
                    let send = Box::pin(held.run(send));
                    let response = read_body(send, &mut waited, |elapsed| recover(done, elapsed))
                        .await?
                        .map_err(|e| {
                            if retryable(&e) {
                                retry_delay = Some(crate::s3::retry::error_delay(attempt, &e));
                                client::get_error(e)
                            } else if client::archived(&e) {
                                client::Archived.into()
                            } else if crate::s3::retry::permanent(&e) {
                                // Fail with the message a retried failure ends with.
                                unanswerable = true;
                                client::get_error(e)
                            } else {
                                client::get_error(e)
                                    .context(Permanent("object request refused".into()))
                            }
                        })?;
                    answered = true;
                    if let Some(siblings) = siblings {
                        siblings.parts.answered();
                    }
                    let version = self.options.source_version.as_deref();
                    let range = attempt_offset..attempt_offset + attempt_length;
                    shared_range::check(&response, object, version, &range)?;
                    Answer::new(response, &self.client)
                };
                checked = answer.is_checked();
                #[cfg(debug_assertions)]
                {
                    let refused = super::super::stall::any_failed();
                    let after = if refused { " after a refusal" } else { "" };
                    let answer = format!("the answer for {}{after}", object.key);
                    super::super::stuck::forgets(&answer).await;
                }
                let shares = |flight: &&Arc<tuning::Flight>| flight.answered(answer.whole);
                let body = match flight.as_ref().filter(shares) {
                    Some(flight) => {
                        let source = Source::new(self, object);
                        held.take().into_iter().for_each(|slot| flight.holds(slot));
                        shared_range::shared(answer, attempt_offset, flight.clone(), source.into())
                    }
                    None => {
                        keeps_all = true;
                        answer.body
                    }
                };
                let header_wait = waited;
                let mut observe = |done: u64, waited: Duration| {
                    if attempt == 0 && done >= SAMPLE_BYTES {
                        if let Some((ramp, index)) = sample.take() {
                            ramp.observe(index, waited - header_wait);
                        }
                    }
                };
                if !output.direct() {
                    let mut body = body;
                    loop {
                        let next = body.next();
                        let bytes = read_body(next, &mut waited, |elapsed| recover(done, elapsed));
                        let Some(bytes) = bytes.await? else { break };
                        let mut bytes = bytes?;
                        if bytes.len() as u64 > length - done {
                            return Err(Permanent("S3 body exceeded length".into()).into());
                        }
                        if let Some(h) = &mut hash {
                            h.update(done, &bytes);
                        }
                        if let Some(tree) = &mut tree {
                            tree.update(&bytes);
                        }
                        while !bytes.is_empty() {
                            if batch_size == 0 && bytes.len() >= batch_limit {
                                self.pace(batch_limit as u64).await?;
                                output
                                    .write(bytes.split_to(batch_limit), offset + done)
                                    .await?;
                                done += batch_limit as u64;
                                continue;
                            }
                            let n = bytes.len().min(batch_limit - batch_size);
                            let chunk = bytes.split_to(n);
                            // Tiny slices can pin much larger SDK buffers and
                            // exhaust the scatter limit with only a few bytes.
                            // Pack consecutive small fragments; keep large ones
                            // in the scatter batch without copying them.
                            if n < 4096 {
                                fragments.extend_from_slice(&chunk);
                            } else {
                                flush_fragments(&mut batch, &mut fragments);
                                batch.push(chunk);
                            }
                            batch_size += n;
                            done += n as u64;
                            if batch_size == batch_limit
                                || batch.len() + usize::from(!fragments.is_empty()) >= 16
                            {
                                flush_fragments(&mut batch, &mut fragments);
                                self.pace(batch_size as u64).await?;
                                output
                                    .write_batch(
                                        std::mem::take(&mut batch),
                                        offset + done - batch_size as u64,
                                    )
                                    .await?;
                                batch = Vec::new();
                                batch_size = 0;
                            }
                        }
                        observe(done, waited);
                        anyhow::ensure!(!recover(done, waited), SlowRead);
                    }
                    anyhow::ensure!(done == length, "S3 body truncated");
                    if batch_size != 0 {
                        flush_fragments(&mut batch, &mut fragments);
                        self.pace(batch_size as u64).await?;
                        output
                            .write_batch(
                                std::mem::take(&mut batch),
                                offset + done - batch_size as u64,
                            )
                            .await?;
                    }
                    return Ok(());
                }
                let writer = match &output {
                    DownloadSink::Writer(writer) => *writer,
                    _ => unreachable!("only a file is written directly"),
                };
                let mut blocks = writer.blocks();
                let mut body = body.into_async_read();
                let mut buffer = writer::Aligned::pooled()?;
                while done < length {
                    let want = (length - done).min(writer::DIRECT_CHUNK as u64) as usize;
                    read_exact_body(
                        &mut body,
                        &mut buffer.bytes_mut()[..want],
                        &mut waited,
                        |elapsed| recover(done, elapsed),
                    )
                    .await?;
                    anyhow::ensure!(
                        (offset + done).is_multiple_of(4096)
                            && (want.is_multiple_of(4096)
                                || offset + done + want as u64 == object.size),
                        "unaligned S3 direct range"
                    );
                    if let Some(h) = &mut hash {
                        h.update(done, &buffer.bytes()[..want]);
                    }
                    if let Some(tree) = &mut tree {
                        tree.update(&buffer.bytes()[..want]);
                    }
                    let padded = want.next_multiple_of(4096);
                    debug_assert!(padded <= buffer.bytes().len());
                    // Reused pool buffers keep earlier bytes; zero partial-block
                    // padding so stale data is never written before finish() truncates.
                    buffer.bytes_mut()[want..padded].fill(0);
                    self.pace(want as u64).await?;
                    let left = self.progress.bytes_left();
                    let written = blocks.write(buffer, offset + done, padded, left).await;
                    buffer = written.inspect_err(|_| unwritten = true)?;
                    done += want as u64;
                    observe(done, waited);
                    anyhow::ensure!(!recover(done, waited), SlowRead);
                }
                let mut extra = [0];
                if read_body(body.read(&mut extra), &mut waited, |_| false).await?? != 0 {
                    return Err(Permanent("S3 body exceeded length".into()).into());
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            // It is free already if others have brought the rest.
            slot = held.or_else(|| flight.as_ref()?.slot());
            let failed_behind = flight.as_ref().and_then(|flight| {
                // Those that were to bring the rest may have got nothing for too long.
                let stalled = |e: &anyhow::Error| e.is::<client::BodyStalled>();
                let stalled = result.as_ref().is_err_and(stalled) && flight.waits_for_others();
                flight.failed_behind().or(stalled.then_some(true))
            });
            match result {
                Ok(()) => {
                    self.tuning.reads.completed(
                        attempt_length,
                        waited,
                        tokio::time::Instant::now(),
                    );
                    crate::s3::diagnostics::elapsed(started, "download_range", attempt_length);
                    // What others brought counts for theirs.
                    if let Some(flight) = flight.as_ref().filter(|_| keeps_all) {
                        flight.arrived(attempt_length as usize);
                    }
                    let brought = flight.as_ref().map(|flight| flight.brought());
                    if let Some(slot) = &mut slot {
                        slot.completed(brought.map_or(length, |brought| done_before + brought));
                    }
                    if !matches!(output, DownloadSink::Buffer(_) | DownloadSink::Nowhere) {
                        self.progress.add_bytes(length);
                    }
                    self.outage.responded();
                    return Ok(hash.map(RangeHasher::finish).unwrap_or_default());
                }
                Err(e)
                    if failed_behind.is_some()
                        || attempt < self.options.retries
                            && !(unanswerable || unwritten || permanent(&e)) =>
                {
                    // Only our own slow-read decision trusts the prefix, and that
                    // another request failed for what comes behind it. Errors from
                    // the response/transport restart the range, and so does what a
                    // checksum has yet to confirm.
                    let slow = e.is::<SlowRead>() && !checked;
                    let goes_on = failed_behind.map_or(slow, |unsure| !unsure);
                    // Others that were to help may have been told so.
                    let quiet = flight.map_or(Duration::ZERO, |flight| flight.quiet());
                    output.flush().await?;
                    self.check_cancelled()?;
                    if !goes_on {
                        done = 0;
                        hash = hashing.map(RangeHasher::new);
                        if let Some(tree) = &mut tree {
                            **tree = subtrees::Part::new(offset, length);
                        }
                        batch.clear();
                        fragments.clear();
                        batch_size = 0;
                        output.reset();
                    }
                    if failed_behind.is_some() {
                        // This is not a retry, since its own request has not failed. But the
                        // rest of a range says nothing about whole ones.
                        unhelped += 1;
                        sample = None;
                        slot = None;
                        self.unless_cancelled(tokio::time::sleep(quiet)).await?;
                    } else {
                        if !goes_on {
                            let slot = match &mut slot {
                                Some(slot) => slot,
                                slot => slot.insert(self.tuning.requests.acquire().await),
                            };
                            let delay = retry_delay
                                .unwrap_or_else(|| crate::s3::retry::delay(attempt, false));
                            self.back_off(slot, delay.max(quiet)).await;
                        }
                        attempt += 1;
                    }
                }
                Err(e) => {
                    if let Some(siblings) = siblings {
                        siblings.failed.store(true, Relaxed);
                    }
                    // A permanent GET error is still an answer from the service;
                    // a GET that never reached it says nothing about it.
                    if !unanswerable {
                        let parts = siblings.map(|siblings| &siblings.parts);
                        self.outage.part_failed(parts, !answered && !permanent(&e));
                    }
                    return Err(e);
                }
            }
        }
    }
}

/// A GET error that no resend can fix, although the service answered.
pub(super) fn permanent(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Permanent>().is_some()
        || error.downcast_ref::<client::Archived>().is_some()
}

fn flush_fragments(batch: &mut Vec<bytes::Bytes>, fragments: &mut bytes::BytesMut) {
    if !fragments.is_empty() {
        batch.push(std::mem::take(fragments).freeze());
    }
}

/// What the ranges of one object share.
#[derive(Default)]
pub(super) struct Siblings {
    /// One has failed for good, and the object with it: those that have yet
    /// to send a request return [`Stopped`] instead.
    pub failed: std::sync::atomic::AtomicBool,
    parts: crate::s3::outage::Parts,
}
impl Siblings {
    /// `answered` when the first range's response is there already.
    pub(super) fn new(answered: bool) -> Self {
        let siblings = Self::default();
        if answered {
            siblings.parts.answered();
        }
        siblings
    }
}

/// A range that sent no request because another of its object had failed.
#[derive(Debug)]
pub(super) struct Stopped;
impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another range of this S3 object failed")
    }
}
impl std::error::Error for Stopped {}

#[derive(Debug)]
struct SlowRead;
impl std::fmt::Display for SlowRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3 body progressing much more slowly than completed peers")
    }
}
impl std::error::Error for SlowRead {}

// Keep a pending network wait alive across 1-second peer-recovery ticks, and
// fail if no progress arrives within `BODY_IDLE_TIMEOUT`. A recovery discards
// that unfinished read; only previously processed bytes, their hash and the
// pending write batch survive the writer barrier.
async fn read_body<F: std::future::Future>(
    read: F,
    waited: &mut Duration,
    mut recover: impl FnMut(Duration) -> bool,
) -> Result<F::Output> {
    let started = tokio::time::Instant::now();
    tokio::pin!(read);
    loop {
        let remaining = client::BODY_IDLE_TIMEOUT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(client::body_stalled().into());
        }
        let tick = remaining.min(Duration::from_secs(1));
        match tokio::time::timeout(tick, &mut read).await {
            Ok(result) => {
                *waited += started.elapsed();
                return Ok(result);
            }
            Err(_) => {
                let elapsed = started.elapsed();
                anyhow::ensure!(!recover(*waited + elapsed), SlowRead);
                anyhow::ensure!(elapsed < client::BODY_IDLE_TIMEOUT, client::body_stalled());
            }
        }
    }
}

// Fill `dst` incrementally so that every received chunk resets the idle
// deadline while `waited` still accumulates total network wait for peer
// recovery.
async fn read_exact_body<R: tokio::io::AsyncRead + Unpin>(
    body: &mut R,
    mut dst: &mut [u8],
    waited: &mut Duration,
    mut recover: impl FnMut(Duration) -> bool,
) -> Result<()> {
    while !dst.is_empty() {
        let n = read_body(body.read(dst), waited, &mut recover).await??;
        anyhow::ensure!(n != 0, "S3 body truncated");
        dst = &mut dst[n..];
    }
    Ok(())
}

#[cfg(test)]
mod buffer_tests;

#[cfg(test)]
mod sharing_tests;

#[cfg(test)]
mod recovery_tests;
