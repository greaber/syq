//! What `syq diff` and `syq manifest` ask about the objects of a bucket. The
//! requests, how many there are at once, and the hashing are those of a copy
//! that compares existing files.
use super::*;
use crate::s3::{admission::Concurrency, listing, tuning};
use std::{collections::VecDeque, sync::atomic::AtomicU8};
use tokio::{sync::Semaphore, task::JoinSet};

const MIB: u64 = 1 << 20;
/// The MiB that ranges may take while they wait to be hashed in order.
const WAITING_MIB: usize = 256;
/// The most ranges of one object that are read at once for that.
const RANGES: usize = 32;
/// An object up to this size takes no longer to get than its metadata does: a
/// new connection carries that much in its first round trip.
const TINY: u64 = 16 << 10;

/// Whether the object described last came with a digest that we can use. Those
/// that syq uploaded do, and others do not, and most trees are all one or the
/// other.
#[derive(Default)]
struct Stored(AtomicU8);
impl Stored {
    const YES: u8 = 1;
    const NO: u8 = 2;
    fn saw(&self, digest: bool) {
        let state = if digest { Self::YES } else { Self::NO };
        self.0.store(state, Relaxed);
    }
    /// Whether to get an object of `size` at once, rather than to ask first
    /// whether that is necessary.
    fn read_first(&self, size: u64) -> bool {
        match self.0.load(Relaxed) {
            Self::YES => false,
            Self::NO => true,
            _ => size <= TINY,
        }
    }
}

pub(in crate::s3) struct Reader {
    engine: Arc<Engine>,
    algorithm: HashAlgorithm,
    /// Read the bytes even of an object that has a stored digest.
    rehash: bool,
    /// The service itself hashes what it stores, and says so when asked.
    service_digests: bool,
    stored: Stored,
    waiting: Arc<Semaphore>,
    /// The memory of ranges that have been hashed, for others. The allocator
    /// would keep it for each of the many threads.
    buffers: std::sync::Mutex<Vec<Vec<u8>>>,
}

pub(in crate::s3) struct Description {
    pub object: Object,
    /// Where it leads, if it is a symlink.
    pub target: Option<Vec<u8>>,
    pub digest: Option<String>,
}

impl Reader {
    /// Connect to the bucket that `args` names, and return what to tell the
    /// user about the connection as well.
    pub async fn connect(
        args: Args,
        algorithm: HashAlgorithm,
        rehash: bool,
    ) -> Result<(Self, Option<String>)> {
        let progress = Progress::new(false, false, None);
        let (engine, note) = Engine::connect(Arc::new(args), progress).await?;
        let endpoint = engine.options.endpoint.as_deref();
        let reader = Self {
            algorithm,
            rehash,
            service_digests: algorithm == HashAlgorithm::Sha256
                && !rehash
                && endpoint.is_none_or(listing::aws_endpoint),
            engine: Arc::new(engine),
            stored: Stored::default(),
            waiting: Arc::new(Semaphore::new(WAITING_MIB)),
            buffers: Default::default(),
        };
        Ok((reader, note))
    }

    pub fn store(&self) -> listing::S3 {
        let options = &self.engine.options;
        listing::S3 {
            client: self.engine.client.clone(),
            bucket: options.bucket.as_str().into(),
            divides: listing::lists_in_byte_order(options.endpoint.as_deref(), &options.bucket),
        }
    }

    /// How many objects to describe at once, given the `sizes` of the first
    /// ones, and whether their digests are wanted.
    pub fn workers(&self, sizes: impl Iterator<Item = u64>, digests: bool) -> Result<Concurrency> {
        let read = |size| if digests { size } else { 0 };
        self.engine.object_workers(sizes.map(read))
    }

    pub async fn head(&self, listed: &listing::engine::Entry) -> Result<Object> {
        let engine = &self.engine;
        let unsupported = self.service_digests.then_some(&engine.checksum_unsupported);
        let bucket = &engine.options.bucket;
        let slot = engine.tuning.requests.acquire().await;
        let head = client::head_with_checksums(&engine.client, bucket, &listed.key, unsupported);
        let object = slot.run(head).await?;
        let object = object
            .with_context(|| format!("object disappeared after listing: {:?}", listed.key))?;
        unchanged(&object, listed)?;
        Ok(object)
    }

    /// The metadata of an object whose body is on its way.
    async fn get(
        &self,
        listed: &listing::engine::Entry,
    ) -> Result<(Object, (ByteStream, tuning::Permit))> {
        let engine = &self.engine;
        let slot = engine.tuning.requests.acquire().await;
        let get = engine.client.get_object();
        let get = get.bucket(&engine.options.bucket).key(&listed.key).send();
        let output = slot.run(get).await.map_err(client::get_error)?;
        let object = client::from_get(&listed.key, listed.size, listed.size, None, &output)?;
        unchanged(&object, listed)?;
        Ok((object, (output.body, slot)))
    }

    /// Describe a listed object, with its digest if that is wanted. `known` is
    /// what an earlier request has found.
    pub async fn describe(
        &self,
        listed: &listing::engine::Entry,
        known: Option<Object>,
        digest: bool,
    ) -> Result<Description> {
        let (object, body) = match known {
            Some(object) => (object, None),
            None if digest && self.reads_first(listed.size) => {
                let (object, body) = self.get(listed).await?;
                (object, Some(body))
            }
            None => (self.head(listed).await?, None),
        };
        if object.kind() == ObjectKind::Symlink {
            anyhow::ensure!(object.size <= MIB, "S3 symlink target is too large");
            let (body, slot) = body.unzip();
            let target = self.engine.get_small(&object, body, slot).await?;
            return Ok(Description {
                object,
                target: Some(target),
                digest: None,
            });
        }
        let digest = match digest {
            true => Some(self.digest(&object, body).await?),
            false => None,
        };
        Ok(Description {
            object,
            target: None,
            digest,
        })
    }

    /// Whether to get an object at once. One that takes several requests is
    /// always asked about first, as they can then all be sent together.
    fn reads_first(&self, size: u64) -> bool {
        let single = match self.algorithm {
            HashAlgorithm::Blake3 => self.engine.part_size(size),
            _ => tuning::MIN_DOWNLOAD_PART,
        };
        // Only the answer to a question tells what the service itself knows.
        let asks = self.service_digests && self.stored.0.load(Relaxed) != Stored::NO;
        size <= single && (self.rehash || !asks && self.stored.read_first(size))
    }

    async fn digest(
        &self,
        object: &Object,
        body: Option<(ByteStream, tuning::Permit)>,
    ) -> Result<String> {
        if !self.rehash {
            let of_syq = object.metadata.as_ref();
            let of_syq = of_syq.filter(|metadata| metadata.hash_algorithm == self.algorithm);
            let of_syq = of_syq.and_then(|metadata| metadata.hash.as_deref());
            let of_service = object.checksums.sha256.as_deref();
            let digest = of_service.filter(|_| self.service_digests).or(of_syq);
            self.stored.saw(digest.is_some());
            if let Some(digest) = digest {
                return Ok(digest.to_ascii_lowercase());
            }
        }
        // BLAKE3 hashes ranges by themselves, whatever their order.
        if self.algorithm != HashAlgorithm::Blake3
            && body.is_none()
            && object.size > tuning::MIN_DOWNLOAD_PART
        {
            return self.hash_in_order(object).await;
        }
        let read = self
            .engine
            .read_for_hash(object, self.algorithm, false, body);
        Ok(read.await?.0)
    }

    /// Hash an object front to back while its next ranges are read.
    async fn hash_in_order(&self, object: &Object) -> Result<String> {
        let most = self.engine.tuning.request_limit().clamp(1, RANGES);
        // Keep small objects divisible, and send fewer requests for large ones.
        let part = if object.size.div_ceil(most as u64) >= 2 * tuning::DOWNLOAD_PART {
            tuning::DOWNLOAD_PART
        } else {
            tuning::MIN_DOWNLOAD_PART
        };
        let parts = object.size.div_ceil(part);
        // Room for two ranges is this object's own, and it only borrows more
        // while there is some. So it neither waits for memory with ranges that
        // others wait for, nor takes it all from objects that come later.
        let own = (most as u64).min(parts).min(2) as usize;
        let mib = (part / MIB) as u32;
        let _own = self.waiting.acquire_many(own as u32 * mib).await?;
        let object = Arc::new(object.clone());
        let mut hash = self.algorithm.hasher();
        let mut ranges = VecDeque::new();
        let (mut next, mut owned) = (0, 0);
        loop {
            while next < parts && ranges.len() < most {
                let borrowed = if owned < own {
                    owned += 1;
                    None
                } else {
                    match self.waiting.clone().try_acquire_many_owned(mib) {
                        Ok(room) => Some(room),
                        Err(_) => break,
                    }
                };
                let offset = next * part;
                let length = part.min(object.size - offset);
                let (engine, object) = (self.engine.clone(), object.clone());
                let spare = self.buffers.lock().unwrap().pop();
                let mut bytes = spare.unwrap_or_default();
                // Runs while this task hashes, and ends with it.
                let mut range = JoinSet::new();
                range.spawn(async move {
                    bytes.reserve_exact(length as usize);
                    let sink = fast::DownloadSink::Buffer(&mut bytes);
                    engine
                        .download_fast_range_into(
                            &object, sink, offset, length, None, None, None, None, None, None,
                        )
                        .await?;
                    Ok::<_, anyhow::Error>(bytes)
                });
                ranges.push_back((range, borrowed));
                next += 1;
            }
            let Some((mut range, borrowed)) = ranges.pop_front() else {
                break;
            };
            let mut bytes = range.join_next().await.expect("one range")??;
            hash.update(&bytes);
            bytes.clear();
            self.buffers.lock().unwrap().push(bytes);
            owned -= usize::from(borrowed.is_none());
        }
        Ok(Digest::from_hash(self.algorithm, &hash.finalize()).value)
    }
}

fn unchanged(object: &Object, listed: &listing::engine::Entry) -> Result<()> {
    anyhow::ensure!(
        object.size == listed.size && Some(&object.etag) == listed.etag.as_ref(),
        "S3 object changed after listing: {:?}",
        listed.key
    );
    Ok(())
}

#[cfg(test)]
mod tests;
