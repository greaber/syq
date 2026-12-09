//! Comparison reads share the S3 client's resolver, retries and adaptive
//! admission. No object data is staged on the coordinator's filesystem.
use super::{
    client, find,
    listing::{
        self,
        engine::{self, Entry as Object, Store},
    },
    local,
    tuning::Budget,
};
use crate::{
    diff::{Entry, File, Mode, Operand, Value},
    expression::{Facts, Policy},
    hashing::{Digest, HashAlgorithm},
};
use anyhow::{ensure, Context, Result};
use futures_util::{stream, StreamExt, TryStreamExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::AtomicBool, Arc},
};
use tokio::runtime::Runtime;

struct Storage {
    runtime: Arc<Runtime>,
    client: aws_sdk_s3::Client,
    bucket: String,
    budget: Arc<Budget>,
    retries: u32,
    // Permits count MiB reserved for in-flight range bodies across the scan.
    range_memory: tokio::sync::Semaphore,
    checksum_unsupported: AtomicBool,
    provider_checksums: bool,
}

#[derive(Clone)]
pub(crate) struct Stored {
    storage: Arc<Storage>,
    object: Object,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Stored").field(&self.object.key).finish()
    }
}

// A mixed filesystem/S3 comparison has exactly one object-store runtime.
// Poll the batch together; its shared adaptive budget admits each request.
pub(crate) fn metadata(queries: &[&Stored]) -> Result<Vec<Value>> {
    let Some(first) = queries.first() else {
        return Ok(Vec::new());
    };
    first
        .storage
        .runtime
        .block_on(futures_util::future::try_join_all(queries.iter().map(
            |stored| stored.inspect(Mode::Metadata, HashAlgorithm::Blake3, false),
        )))
}

const MIB: u64 = 1 << 20;
const RANGE_MEMORY_MIB: u32 = 256;

struct Ranges {
    part: u64,
    window: usize,
    memory_mib: u32,
}
impl Ranges {
    fn new(size: u64, requests: usize) -> Self {
        let lanes = requests.clamp(1, 32);
        // Keep smaller objects divisible, then amortize large GETs over 8 MiB.
        let part = if size.div_ceil(lanes as u64) >= 16 * MIB {
            8 * MIB
        } else {
            4 * MIB
        };
        let memory_limit = u64::from(RANGE_MEMORY_MIB) * MIB / part;
        let window = size
            .div_ceil(part)
            .clamp(1, (lanes as u64).min(memory_limit)) as usize;
        let memory_mib = size.min(part * window as u64).div_ceil(MIB) as u32;
        Self {
            part,
            window,
            memory_mib,
        }
    }
}

impl Stored {
    async fn inspect(&self, mode: Mode, algo: HashAlgorithm, rehash: bool) -> Result<Value> {
        let s = &self.storage;
        let size = self.object.size;
        let ask = mode == Mode::Content
            && !rehash
            && algo == HashAlgorithm::Sha256
            && s.provider_checksums;
        let ranges = Ranges::new(size, s.budget.limit());
        // Reserve the entire ordered window before starting any GET. A later
        // range cannot hold the last permit needed by an earlier range.
        let reserve = || s.range_memory.acquire_many(ranges.memory_mib);
        let mut reservation = None;
        let part_size = ranges.part;
        // A body read gives us the metadata and the bytes of the very same
        // version. HEAD is useful only when its answer can avoid that read
        // (metadata-only checks, or objects larger than a single GET range).
        let (info, first) = if !rehash && (mode != Mode::Content || size > part_size) {
            let _slot = s.budget.acquire().await;
            let info = client::head_with_checksums(
                &s.client,
                &s.bucket,
                &self.object.key,
                ask.then_some(&s.checksum_unsupported),
            )
            .await?
            .with_context(|| format!("object disappeared after listing: {:?}", self.object.key))?;
            (info, None)
        } else {
            reservation = Some(reserve().await?);
            let (info, bytes) = self.range(0, size.min(part_size), None).await?;
            (info.context("first S3 range lacks metadata")?, Some(bytes))
        };
        ensure!(
            info.size == size && Some(&info.etag) == self.object.etag.as_ref(),
            "S3 object changed after listing: {:?}",
            self.object.key
        );
        let mtime = info
            .metadata
            .as_ref()
            .map(|m| (m.mtime, m.nsec))
            .or(self.object.last_modified);
        if info.kind() == client::ObjectKind::Symlink {
            ensure!(size <= 1 << 20, "S3 symlink target is too large");
            let target = match first {
                Some(bytes) => bytes,
                None => self.range(0, size, info.version.as_deref()).await?.1,
            };
            return Ok(Value::Symlink { target });
        }
        let provider_digest = if ask { info.checksums.sha256 } else { None };
        let stored_digest = info
            .metadata
            .as_ref()
            .filter(|m| m.hash_algorithm == algo)
            .and_then(|m| m.hash.as_deref());
        let digest = if mode != Mode::Content {
            None
        } else if let Some(value) = provider_digest {
            Some(value)
        } else if let Some(value) = stored_digest.filter(|_| !rehash) {
            Some(value.to_ascii_lowercase())
        } else {
            let _reservation = match reservation {
                Some(permit) => permit,
                None => reserve().await?,
            };
            let mut hasher = algo.hasher();
            let pool = crate::hashing::comparison_pool()?;
            let mut update = |bytes: &[u8]| match &mut hasher {
                crate::hashing::Hasher::Blake3(h) if bytes.len() >= 1 << 20 => {
                    pool.install(|| {
                        h.update_rayon(bytes);
                    });
                }
                h => h.update(bytes),
            };
            let start = u64::from(first.is_some());
            if let Some(bytes) = first {
                update(&bytes);
            }
            let ranges = stream::iter(start..size.div_ceil(part_size).max(1))
                .map(|part| {
                    let offset = part * part_size;
                    self.range(
                        offset,
                        (size - offset).min(part_size),
                        info.version.as_deref(),
                    )
                })
                .buffered(ranges.window);
            tokio::pin!(ranges);
            while let Some((_, bytes)) = ranges.try_next().await? {
                update(&bytes);
            }
            Some(Digest::from_hash(algo, &hasher.finalize()).value)
        };
        Ok(Value::File(File {
            size,
            mtime,
            etag: Some(info.etag),
            digest,
        }))
    }

    async fn range(
        &self,
        offset: u64,
        len: u64,
        version: Option<&str>,
    ) -> Result<(Option<client::Object>, Vec<u8>)> {
        let s = &self.storage;
        let expected_etag = self
            .object
            .etag
            .as_deref()
            .context("S3 listing omitted ETag")?;
        let mut slot = s.budget.acquire().await;
        let size = self.object.size;
        let ranged = len != size;
        let range = ranged.then(|| format!("bytes={offset}-{}", offset + len - 1));
        let expected_range = ranged.then(|| format!("bytes {offset}-{}/{size}", offset + len - 1));
        let mut attempt = 0;
        loop {
            let sent = s
                .client
                .get_object()
                .bucket(&s.bucket)
                .key(&self.object.key)
                .set_version_id(version.map(str::to_owned))
                .set_range(range.clone())
                .customize()
                .config_override(client::without_sdk_retries())
                .send()
                .await;
            let mut reply = match sent {
                Ok(reply) => reply,
                Err(error) if attempt < s.retries && super::transfer::retryable(&error) => {
                    tokio::time::sleep(super::retry::error_delay(attempt, &error)).await;
                    attempt += 1;
                    continue;
                }
                Err(error) => return Err(client::get_error(error)),
            };
            ensure!(
                reply.content_length() == Some(len as i64)
                    && reply.content_range() == expected_range.as_deref()
                    && reply.e_tag() == Some(expected_etag),
                "S3 GET returned a different object or range: {:?}",
                self.object.key
            );
            client::check_version(version, reply.version_id())?;
            let object = (offset == 0)
                .then(|| client::from_get(&self.object.key, size, len, version, &reply))
                .transpose()?;
            let mut bytes = Vec::with_capacity(len as usize);
            let mut retry_error = None;
            loop {
                match tokio::time::timeout(client::BODY_IDLE_TIMEOUT, reply.body.try_next()).await {
                    Ok(Ok(Some(chunk))) => {
                        ensure!(
                            chunk.len() <= len as usize - bytes.len(),
                            "oversized S3 response"
                        );
                        bytes.extend_from_slice(&chunk);
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(error)) => {
                        retry_error = Some(anyhow::Error::from(error));
                        break;
                    }
                    Err(_) => {
                        retry_error = Some(anyhow::anyhow!(
                            "S3 response body stalled for {}s without receiving data: {:?}",
                            client::BODY_IDLE_TIMEOUT.as_secs(),
                            self.object.key
                        ));
                        break;
                    }
                }
            }
            if retry_error.is_none() && bytes.len() as u64 == len {
                slot.completed(len);
                return Ok((object, bytes));
            }
            let failure = retry_error
                .unwrap_or_else(|| anyhow::anyhow!("truncated S3 GET: {:?}", self.object.key));
            if attempt >= s.retries {
                return Err(failure);
            }
            tokio::time::sleep(super::retry::delay(attempt, false)).await;
            attempt += 1;
        }
    }
}

// Only a positively completed enumeration can establish that a tree matches.
struct Complete<'a>(&'a listing::S3<'a>);
impl Store for Complete<'_> {
    fn ordered(&self) -> bool {
        self.0.ordered()
    }
    fn slash_only(&self) -> bool {
        self.0.slash_only()
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<engine::Page> {
        let page = self.0.page(prefix, delimiter, token, start_after).await?;
        ensure!(
            page.next.is_some() || page.complete,
            "incomplete S3 listing"
        );
        Ok(page)
    }
}

struct Scan<'a> {
    storage: Arc<Storage>,
    mode: Mode,
    algorithm: HashAlgorithm,
    rehash: bool,
    policy: &'a Policy,
    ignore: Option<ignore::gitignore::Gitignore>,
}

impl Scan<'_> {
    async fn row(&self, path: Vec<u8>, object: Option<Object>) -> Result<Option<Entry>> {
        let directory = object.is_none();
        let ignored = |path: &[u8]| {
            self.ignore
                .as_ref()
                .is_some_and(|g| crate::scan::path_is_ignored(g, path, directory))
        };
        let Some(object) = object else {
            if ignored(&path) {
                return Ok(None);
            }
            return Ok(Some(Entry {
                path,
                value: Value::Directory,
                storage: None,
            }));
        };
        let stored = Stored {
            storage: self.storage.clone(),
            object,
        };
        let o = &stored.object;
        let selected = if path.is_empty() {
            o.key.rsplit('/').next().unwrap_or("").as_bytes()
        } else {
            &path
        };
        if ignored(selected) {
            return Ok(None);
        }

        let facts = Facts::S3Listing {
            size: o.size,
            directory_marker: false,
            last_modified: o.last_modified,
        };
        match self.policy.selects_known(facts, selected)? {
            Some(false) => return Ok(None),
            None => {
                let _slot = self.storage.budget.acquire().await;
                let info = client::head(&self.storage.client, &self.storage.bucket, &o.key)
                    .await?
                    .context("object disappeared after listing")?;
                ensure!(
                    info.size == o.size && Some(&info.etag) == o.etag.as_ref(),
                    "object changed after listing"
                );
                if !self.policy.selects(&info.expression_file(), selected)? {
                    return Ok(None);
                }
            }
            Some(true) => {}
        }
        let value = if self.mode == Mode::Content {
            stored
                .inspect(self.mode, self.algorithm, self.rehash)
                .await?
        } else {
            Value::File(File {
                size: o.size,
                mtime: o.last_modified,
                etag: Some(o.etag.clone().context("S3 listing omitted ETag")?),
                digest: None,
            })
        };
        Ok(Some(Entry {
            path,
            value,
            storage: (self.mode == Mode::Metadata).then(|| Box::new(stored)),
        }))
    }

    async fn page(
        &self,
        store: &listing::S3<'_>,
        prefix: &str,
        objects: Vec<Object>,
        more: bool,
        state: &mut Order,
        send: &mut impl FnMut(Entry) -> Result<()>,
    ) -> Result<()> {
        let mut rows: BTreeMap<Vec<u8>, Option<Object>> = BTreeMap::new();
        let mut last = None;
        for obj in objects {
            let raw = obj
                .key
                .strip_prefix(prefix)
                .context("key outside comparison prefix")?;
            ensure!(
                last.as_deref()
                    .or(state.after.as_deref())
                    .is_none_or(|previous: &str| previous < raw),
                "duplicate or out-of-order S3 key {:?}",
                obj.key
            );
            last = Some(raw.to_owned());
            if raw.is_empty() {
                ensure!(obj.size == 0, "nonempty object at directory marker");
                continue;
            }
            let marker = client::is_directory_marker(&obj.key, obj.size);
            let path = if marker {
                raw.strip_suffix('/').unwrap()
            } else {
                raw
            };
            crate::proto::validate_relative_path(path.as_bytes())?;
            // Only a prefix of this key can still acquire both file and
            // directory semantics after its object has been emitted.
            state.files.retain(|p| {
                p.as_str() >= raw
                    || (raw.starts_with(p.as_str())
                        && raw.as_bytes().get(p.len()).is_some_and(|b| *b <= b'/'))
            });
            for at in raw.match_indices('/').map(|(at, _)| at) {
                let parent = &raw[..at];
                ensure!(
                    !state.files.contains(parent),
                    "S3 key is both an object and a directory: {parent:?}"
                );
                if state
                    .after
                    .as_deref()
                    .is_none_or(|previous| parent > previous)
                {
                    rows.entry(parent.as_bytes().to_vec()).or_default();
                }
            }
            if !marker {
                let path = path.to_owned();
                state.files.insert(path.clone());
                ensure!(
                    rows.insert(path.into_bytes(), Some(obj)).is_none(),
                    "S3 key is both an object and a directory"
                );
            }
        }
        // A virtual directory "a" must precede "a-", although "a/" is
        // listed later. Only prefixes of the final key at a page boundary
        // can still introduce an earlier name.
        if more {
            if let Some(raw) = &last {
                for (i, _) in raw.char_indices().filter(|(i, c)| *i > 0 && *c < '/') {
                    let p = &raw[..i];
                    if p.ends_with('/')
                        || state.after.as_deref().is_some_and(|previous| p <= previous)
                        || rows.contains_key(p.as_bytes())
                    {
                        continue;
                    }
                    if find::holds_keys(store, &format!("{prefix}{p}/")).await? {
                        ensure!(
                            !state.files.contains(p),
                            "S3 key is both an object and a directory: {p:?}"
                        );
                        rows.insert(p.as_bytes().to_vec(), None);
                    }
                }
            }
        }
        if last.is_some() {
            state.after = last;
        }
        let results = stream::iter(rows)
            .map(|(path, o)| self.row(path, o))
            .buffered(16);
        tokio::pin!(results);
        while let Some(result) = results.try_next().await? {
            if let Some(row) = result {
                send(row)?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Order {
    after: Option<String>,
    files: BTreeSet<String>,
}

pub(crate) fn scan(
    operand: &Operand,
    mode: Mode,
    algorithm: HashAlgorithm,
    rehash: bool,
    mut send: impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?,
    );
    let args = &operand.args;
    let mut options = args.storage.options.clone().context("missing S3 options")?;
    let base = local::key_path(crate::native_find::root_display(
        args.native.source_cwd.as_deref().unwrap_or(b"."),
    ))?;
    let path = &args.native.locations[0].path;
    runtime.block_on(async {
        let outage = Arc::<super::outage::Outage>::default();
        let budget = Arc::new(Budget::new(None, Some(64)));
        outage.slow_down(&budget);
        let (client, note, _) = client::connect_authorized(
            &mut options,
            Arc::default(),
            Arc::default(),
            None,
            Some(outage),
        )
        .await?;
        if let Some(note) = note {
            crate::output::diagnostic!("syq: {note}");
        }
        let divides = listing::lists_in_byte_order(options.endpoint.as_deref(), &options.bucket);
        let store = listing::S3 {
            client: client.clone(),
            bucket: &options.bucket,
            divides,
        };
        let scan = Scan {
            mode,
            algorithm,
            rehash,
            policy: &args.selection.expressions,
            ignore: crate::scan::build_ignore(&args.selection.ignore_lines)?,
            storage: Arc::new(Storage {
                runtime: runtime.clone(),
                client,
                bucket: options.bucket.clone(),
                budget,
                retries: options.retries,
                range_memory: tokio::sync::Semaphore::new(RANGE_MEMORY_MIB as usize),
                checksum_unsupported: Default::default(),
                provider_checksums: options
                    .endpoint
                    .as_deref()
                    .is_none_or(listing::aws_endpoint),
            }),
        };
        if !base.is_empty() && crate::native_find::root_display(path).is_empty() {
            ensure!(
                find::holds_keys(&store, &format!("{base}/")).await?,
                "no objects in S3 base directory {base:?}"
            );
        }
        let prefix = match find::resolve(&store, &base, path).await? {
            find::Root::Object { entry, .. } => {
                ensure!(
                    !operand.directory,
                    "expected an S3 directory at {}",
                    String::from_utf8_lossy(path)
                );
                if let Some(row) = scan.row(Vec::new(), Some(entry)).await? {
                    send(row)?;
                }
                return Ok(());
            }
            find::Root::Directory { prefix, .. } => prefix,
        };
        if let Some(root) = scan.row(Vec::new(), None).await? {
            send(root)?;
        }
        let mut state = Order::default();
        if store.slash_only() {
            // AWS directory buckets explicitly return unordered pages.
            let mut all = Vec::new();
            engine::enumerate_prefix(
                &Complete(&store),
                &prefix,
                client::LISTING_REQUESTS,
                None,
                |o| {
                    all.push(o);
                    Ok(())
                },
            )
            .await?;
            all.sort_unstable_by(|a, b| a.key.cmp(&b.key));
            return scan
                .page(&store, &prefix, all, false, &mut state, &mut send)
                .await;
        }
        if !divides {
            // Without a documented order, StartAfter shards could omit keys
            // outside their intervals. Follow every continuation and check it.
            let mut token = None;
            loop {
                let page =
                    engine::read(&Complete(&store), &prefix, false, token.as_deref()).await?;
                token = page.next;
                scan.page(
                    &store,
                    &prefix,
                    page.entries,
                    token.is_some(),
                    &mut state,
                    &mut send,
                )
                .await?;
                if token.is_none() {
                    return Ok(());
                }
            }
        }
        let mut pages = ordered::pages(&store, &prefix).await?;
        while let Some((objects, more)) = pages.next().await? {
            scan.page(&store, &prefix, objects, more, &mut state, &mut send)
                .await?;
        }
        Ok(())
    })
}
mod ordered;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_object_ranges_follow_request_and_memory_limits() {
        let small = Ranges::new(9 * MIB, 32);
        assert_eq!(
            (small.part, small.window, small.memory_mib),
            (4 * MIB, 3, 9)
        );
        for n in [2, 16, 32, 64] {
            let large = Ranges::new(8 << 30, n);
            assert_eq!(large.part, 8 * MIB);
            assert_eq!(large.window, n.min(32));
            assert!(large.memory_mib <= RANGE_MEMORY_MIB);
            assert_eq!(
                large.memory_mib as u64 * MIB,
                large.part * large.window as u64
            );
        }
    }
}
