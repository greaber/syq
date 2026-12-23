//! Explicit S3 removal. Resolve every selector before issuing any DELETE.
use super::{
    client, delete,
    listing::{
        self,
        engine::{self, Store},
    },
    local, tuning,
};
use crate::{
    cli::{Args, Location, SourceSelection},
    progress::Progress,
    results::{RemovalRecord, RmResultRecord, RunMode, SelectionResultRecord},
};
use anyhow::{bail, Context, Result};
use aws_sdk_s3::Client;
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::interceptors::{context::BeforeSerializationInterceptorContextRef, Intercept},
    http::NonUtf8HeaderHandling,
};
use aws_smithy_types::config_bag::ConfigBag;
use futures_util::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{
    hash_map::Entry::{Occupied, Vacant},
    HashMap, HashSet,
};
use std::sync::{atomic::Ordering::Relaxed, Arc, Mutex};

#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct RemoveFlags {
    /// Permanently remove all selected S3 object versions and delete markers
    #[arg(
        long,
        conflicts_with = "s3_version_id",
        help_heading = "Object storage"
    )]
    pub s3_all_versions: bool,
    /// Permanently remove one version or delete marker of one exact S3 key
    #[arg(long, value_name = "ID", help_heading = "Object storage")]
    pub s3_version_id: Option<String>,
}
impl RemoveFlags {
    fn individual_deletes(&self, options: &super::Options, authorized: bool) -> bool {
        // Tigris supports version IDs on DeleteObject, but ignores them on
        // DeleteObjects. Ordinary deletion can still use batches there.
        authorized
            || ((self.s3_all_versions || self.s3_version_id.is_some()) && options.is_tigris())
    }

    pub fn validate(&self, s3: bool, count: usize, kinds: &[SourceSelection]) -> Result<()> {
        if !s3 && (self.s3_all_versions || self.s3_version_id.is_some()) {
            bail!("--s3-all-versions and --s3-version-id require --on s3://BUCKET");
        }
        if let Some(id) = &self.s3_version_id {
            if id.is_empty()
                || count != 1
                || kinds
                    .iter()
                    .any(|k| matches!(k, SourceSelection::Directory | SourceSelection::Contents))
            {
                bail!("--s3-version-id requires a nonempty ID and one exact key (not a directory or contents selector)");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Entry {
    key: String,
    version: Option<String>,
    marker: bool,
    selector: u64,
}
impl Entry {
    fn kind(&self) -> &'static str {
        if self.key.ends_with('/') {
            "dir"
        } else {
            "file"
        }
    }
}

/// Where the next page of a version listing starts.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct Markers {
    key: String,
    version: Option<String>,
}

/// A page of a version listing.
struct VersionPage {
    entries: Vec<Entry>,
    prefixes: Vec<String>,
    next: Option<Markers>,
    /// Whether the response said that the listing ends here.
    complete: bool,
}

/// Reads the versions and delete markers in a bucket.
struct Versions<'a> {
    client: &'a Client,
    requests: &'a Arc<tuning::Budget>,
    bucket: &'a str,
    /// Every version on a page that [`Store::page`] returned. The listing
    /// engine knows only their keys, and may read a page a second time as part
    /// of another listing, so a version can be here twice.
    found: Mutex<Vec<Entry>>,
    /// The markers used for each prefix, none of which may come again.
    used: Mutex<HashSet<(String, Markers)>>,
}

impl Versions<'_> {
    async fn read(
        &self,
        prefix: &str,
        delimiter: bool,
        from: Option<Markers>,
    ) -> Result<VersionPage> {
        if let Some(from) = &from {
            anyhow::ensure!(
                self.used
                    .lock()
                    .unwrap()
                    .insert((prefix.to_owned(), from.clone())),
                "S3 version listing repeated pagination markers"
            );
        }
        let (key_marker, version_marker) = from.map(|m| (m.key, m.version)).unzip();
        let page = self
            .client
            .list_object_versions()
            .bucket(self.bucket)
            .prefix(prefix)
            .set_delimiter(delimiter.then(|| "/".to_owned()))
            .set_key_marker(key_marker)
            .set_version_id_marker(version_marker.flatten())
            // Some servers send longer pages unless asked not to.
            .max_keys(1000)
            .send();
        // The slot is free again before the page is read.
        let output = self.requests.acquire().await.run(page).await;
        let output = output.map_err(|e| {
            let message = client::failure("list S3 versions", &e);
            anyhow::Error::new(e.into_service_error()).context(message)
        })?;
        let mut entries = Vec::new();
        for (key, version, marker) in output
            .versions()
            .iter()
            .map(|v| (v.key(), v.version_id(), false))
            .chain(
                output
                    .delete_markers()
                    .iter()
                    .map(|v| (v.key(), v.version_id(), true)),
            )
        {
            let key = key.context("S3 version listing omitted key")?;
            anyhow::ensure!(
                key.starts_with(prefix),
                "S3 version listing returned a key outside the requested prefix"
            );
            let version = version
                .filter(|v| !v.is_empty())
                .context("S3 version listing omitted version ID")?;
            entries.push(Entry {
                key: key.into(),
                version: Some(version.into()),
                marker,
                selector: 0,
            });
        }
        let prefixes = output
            .common_prefixes()
            .iter()
            .map(|p| {
                let prefix = p.prefix().map(str::to_owned);
                prefix.context("S3 version listing omitted common prefix")
            })
            .collect::<Result<_>>()?;
        let next = if output.is_truncated() == Some(true) {
            Some(Markers {
                key: output
                    .next_key_marker()
                    .filter(|s| !s.is_empty())
                    .context("truncated S3 version listing omitted key marker")?
                    .to_owned(),
                version: output.next_version_id_marker().map(str::to_owned),
            })
        } else {
            anyhow::ensure!(
                output.next_key_marker().is_none_or(str::is_empty)
                    && output.next_version_id_marker().is_none_or(str::is_empty),
                "S3 version listing returned continuation markers without IsTruncated=true"
            );
            None
        };
        Ok(VersionPage {
            entries,
            prefixes,
            next,
            complete: output.is_truncated() == Some(false),
        })
    }

    /// The versions of the key `key`.
    async fn of_key(&self, key: &str) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let mut from = None;
        loop {
            let page = self.read(key, true, from).await?;
            let listed = page.entries.len();
            let before = entries.len();
            entries.extend(page.entries.into_iter().filter(|entry| entry.key == key));
            // Later keys or rolled-up prefixes mean this page passed the exact
            // key. Do not interpret continuation markers: providers may encode
            // additional state in them (including MinIO's listing cache identity).
            let passed = entries.len() - before < listed
                || page.prefixes.iter().any(|p| p.starts_with(key) && p != key);
            match page.next {
                Some(next) if !passed => from = Some(next),
                _ => return Ok(entries),
            }
        }
    }

    /// Every version beneath `prefix`, in key order, with up to `concurrency`
    /// requests at a time. Some may be there twice.
    async fn beneath(mut self, prefix: &str, mut concurrency: usize) -> Result<Vec<Entry>> {
        loop {
            match engine::enumerate_prefix(&self, prefix, concurrency, None, |_| Ok(())).await {
                Ok(_) => break,
                // A policy may allow listing only the prefix itself.
                Err(error)
                    if concurrency > 1
                        && error.is::<engine::PartFailed>()
                        && error
                            .downcast_ref::<client::RequestFailure>()
                            .is_some_and(client::RequestFailure::denied) =>
                {
                    concurrency = 1;
                    *self.found.get_mut().unwrap() = Vec::new();
                    *self.used.get_mut().unwrap() = HashSet::new();
                }
                Err(error) => return Err(error),
            }
        }
        let mut found = self.found.into_inner().unwrap();
        // The versions of one key stay in the order the service gave them.
        found.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(found)
    }
}

/// Lists directories side by side, as other listings do for a store that does
/// not document its order. Each listing goes on from the markers the service
/// gave, so the versions of a key are never divided.
impl Store for Versions<'_> {
    fn ordered(&self) -> bool {
        listing::lists_in_key_order(self.bucket)
    }

    /// Ask only for whole directories, not for several at once by the start of
    /// their names. For those, Storj's gateway reads all of the parent, and
    /// what they show of other directories would have to be checked as well.
    fn slash_only(&self) -> bool {
        true
    }

    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        _: Option<&str>,
    ) -> Result<engine::Page> {
        let from = token.map(serde_json::from_str).transpose()?;
        let page = match self.read(prefix, delimiter, from).await {
            Ok(page) => page,
            // The engine asks for directories only to list them side by side,
            // and otherwise goes on without them.
            Err(_) if delimiter => return Ok(engine::Page::default()),
            Err(error) => return Err(error),
        };
        let entries = page.entries.iter().map(|entry| engine::Entry {
            key: entry.key.clone(),
            size: 0,
            last_modified: None,
            etag: None,
            storage_class: None,
        });
        let entries = entries.collect();
        self.found.lock().unwrap().extend(page.entries);
        Ok(engine::Page {
            entries,
            prefixes: page.prefixes,
            next: page
                .next
                .map(|next| serde_json::to_string(&next))
                .transpose()?,
            complete: page.complete,
        })
    }
}

// Removal only needs the response status. Scope this to its existence probe:
// HEAD and GET requests that copy metadata must still reject unreadable values.
#[derive(Debug)]
struct SkipUnusedHeaders;
impl Intercept for SkipUnusedHeaders {
    fn name(&self) -> &'static str {
        "SkipUnusedHeaders"
    }
    fn read_before_execution(
        &self,
        _: &BeforeSerializationInterceptorContextRef<'_>,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        cfg.interceptor_state()
            .store_put(NonUtf8HeaderHandling::Skip);
        Ok(())
    }
}

async fn present(client: &Client, bucket: &str, key: &str) -> Result<bool> {
    match client
        .head_object()
        .bucket(bucket)
        .key(key)
        .customize()
        .interceptor(SkipUnusedHeaders)
        .send()
        .await
    {
        Ok(_) => Ok(true),
        Err(error)
            if error
                .raw_response()
                .is_some_and(|r| r.status().as_u16() == 404) =>
        {
            Ok(false)
        }
        Err(error) => {
            let message = client::failure("resolve S3 removal key", &error);
            Err(error.into_service_error()).context(message)
        }
    }
}

// Share selector interpretation with authorization so approved keys match the
// removal plan, including the slash on an exact directory-marker version.
pub(super) fn selector_key(base: &str, location: &Location, exact_version: bool) -> Result<String> {
    let raw = std::str::from_utf8(&location.path).context("S3 keys require UTF-8")?;
    let mut path = local::key_path(raw.strip_suffix('/').unwrap_or(raw).as_bytes())?;
    if exact_version && raw.ends_with('/') && !path.is_empty() {
        path.push('/');
    }
    let key = local::join(base, &path);
    let directory = matches!(
        location.selection,
        SourceSelection::Directory | SourceSelection::Contents
    );
    anyhow::ensure!(
        !key.is_empty() || location.selection == SourceSelection::Contents,
        "select bucket contents explicitly with --srcs-in .; S3 removal does not remove buckets"
    );
    anyhow::ensure!(
        directory || exact_version || !raw.ends_with('/'),
        "S3 tree removal requires --src-dir or --srcs-in: {raw:?}"
    );
    Ok(key)
}

/// Looks up what the selectors select, within one limit on the requests in
/// flight.
struct Lookup<'a> {
    args: &'a Args,
    client: &'a Client,
    endpoint: Option<&'a str>,
    /// The bucket key that selectors are relative to.
    base: String,
    requests: Arc<tuning::Budget>,
    /// What the selectors of a move selected before its copy.
    listed: Option<&'a HashSet<String>>,
}

/// What one selector selects.
struct Resolved {
    exists: bool,
    kind: &'static str,
    entries: Vec<Entry>,
}

impl<'a> Lookup<'a> {
    fn new(
        args: &'a Args,
        client: &'a Client,
        endpoint: Option<&'a str>,
        listed: Option<&'a HashSet<String>>,
    ) -> Result<Self> {
        let base = local::key_path(
            args.native
                .rm_root
                .as_deref()
                .or(args.native.rm_cwd.as_deref())
                .unwrap_or(b"."),
        )?;
        let limit = crate::deletion::Concurrency::s3(args);
        let requests = tuning::Budget::new(
            (!limit.automatic).then_some(limit.maximum),
            Some(limit.maximum),
        )
        .retries(args.storage.options.as_ref().unwrap().retries);
        // Each request in flight has a connection of its own.
        let descriptors = tuning::small_object_capacity(1).unwrap_or(1);
        requests.configure(tuning::INITIAL_REQUESTS, descriptors, false);
        Ok(Self {
            args,
            client,
            endpoint,
            base,
            requests: Arc::new(requests),
            listed,
        })
    }

    async fn resolve(&self, location: &Location) -> Result<Resolved> {
        let Self { args, client, .. } = *self;
        let options = args.storage.options.as_ref().unwrap();
        let bucket = &options.bucket;
        let exact_version = args.storage.remove.s3_version_id.as_deref();
        let key = selector_key(&self.base, location, exact_version.is_some())?;
        let directory = matches!(
            location.selection,
            SourceSelection::Directory | SourceSelection::Contents
        );
        let use_versions = args.storage.remove.s3_all_versions || exact_version.is_some();
        let versions = || Versions {
            client,
            requests: &self.requests,
            bucket,
            found: Default::default(),
            used: Default::default(),
        };
        let concurrency = options.concurrency.min(self.requests.capacity());
        let mut listed = if use_versions && !key.is_empty() && !directory {
            versions().of_key(&key).await?
        } else {
            Vec::new()
        };
        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };
        let exact = !directory
            && if use_versions {
                listed.iter().any(|e| {
                    e.key == key && exact_version.is_none_or(|id| e.version.as_deref() == Some(id))
                })
            } else if self.listed.is_some_and(|listed| listed.contains(&key)) {
                // The object existed before the move's copy, so it is what
                // the selector names, whatever its key is a prefix of now.
                true
            } else {
                let slot = self.requests.acquire().await;
                slot.run(present(client, bucket, &key)).await?
            };
        if use_versions && exact_version.is_none() && !exact {
            let concurrency = concurrency.min(client::LISTING_REQUESTS);
            listed.extend(versions().beneath(&prefix, concurrency).await?);
        }
        if !directory && !exact && exact_version.is_none() {
            let has_children = if use_versions {
                listed.iter().any(|e| e.key.starts_with(&prefix))
            } else {
                let slot = self.requests.acquire().await;
                slot.run(client::prefix_exists(client, bucket, &prefix))
                    .await?
            };
            anyhow::ensure!(
                !has_children,
                "S3 non-directory selector names a prefix: {key:?}; use --src-dir to remove a tree or --srcs-in to remove its contents"
            );
        }
        let exists;
        if directory {
            if !use_versions {
                listed = client::list_limited(
                    client,
                    self.endpoint,
                    bucket,
                    &prefix,
                    concurrency,
                    client::ListOptions {
                        requests: Some(&self.requests),
                        ..Default::default()
                    },
                )
                .await?
                .into_objects()
                .into_iter()
                .map(|(key, _)| Entry {
                    key,
                    version: None,
                    marker: false,
                    selector: 0,
                })
                .collect();
                anyhow::ensure!(
                    listed.iter().all(|e| e.key.starts_with(&prefix)),
                    "S3 listing returned a key outside the requested prefix"
                );
            }
            listed.retain(|e| e.key.starts_with(&prefix));
            exists = !listed.is_empty() || key.is_empty();
            if location.selection == SourceSelection::Contents {
                listed.retain(|e| e.key != prefix);
            }
        } else {
            exists = exact;
            if use_versions {
                listed.retain(|e| {
                    e.key == key && exact_version.is_none_or(|id| e.version.as_deref() == Some(id))
                });
            } else if exact {
                listed.push(Entry {
                    key: key.clone(),
                    version: None,
                    marker: false,
                    selector: 0,
                });
            }
        }
        Ok(Resolved {
            exists,
            kind: if directory || key.ends_with('/') {
                "dir"
            } else {
                "file"
            },
            entries: listed,
        })
    }
}

/// Everything the selectors select. They are looked up side by side, but
/// recorded in command-line order, up to the first that fails.
async fn plan(
    lookup: &Lookup<'_>,
    progress: &Progress,
    summary: &mut RmResultRecord,
) -> Result<Vec<Entry>> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen = HashMap::new();
    let locations = &lookup.args.native.locations;
    let resolved = stream::iter(locations)
        .map(|location| lookup.resolve(location))
        .buffered(lookup.requests.capacity());
    let mut resolved = std::pin::pin!(resolved.enumerate());
    while let Some((index, resolved)) = resolved.next().await {
        let Resolved {
            exists,
            kind,
            entries: selected,
        } = resolved?;
        if exists {
            summary.selectors_resolved += 1;
        } else {
            summary.selectors_missing += 1;
        }
        if let Some(writer) = progress.results_writer() {
            writer.emit_selection_result(&SelectionResultRecord {
                selector: index as u64,
                path: &locations[index].path,
                status: if exists { "resolved" } else { "missing" },
                kind: exists.then_some(kind),
            });
        }
        for mut entry in selected {
            match seen.entry((entry.key.clone(), entry.version.clone())) {
                Vacant(vacant) => {
                    vacant.insert(entries.len());
                    entry.selector = index as u64;
                    entries.push(entry);
                }
                // While versioning is suspended, a delete marker can take the
                // place of the version `null` between two listings.
                Occupied(at) => entries[*at.get()].marker |= entry.marker,
            }
        }
    }
    // Retain delete markers until all selected data versions have been removed.
    entries.sort_by_key(|e| e.marker);
    Ok(entries)
}

fn finished(
    args: &Args,
    progress: &Progress,
    summary: &mut RmResultRecord,
    entry: &Entry,
    result: std::result::Result<u64, delete::Failure>,
) {
    let failure = result.as_ref().err();
    let message = result
        .as_ref()
        .err()
        .map(|e| format!("S3 remove {:?}: {}", entry.key, e.message));
    if let Some(message) = &message {
        // Unattempted markers share one explanation printed by the caller.
        if !entry.marker || failure.is_none_or(|f| f.attempts != 0) {
            progress.error(message);
        }
        summary.entries_failed += 1;
        summary.errors += 1;
    } else if args.dry_run {
        summary.entries_planned += 1;
    } else {
        summary.entries_removed += 1;
    }
    if result.is_ok() {
        progress.files_done.fetch_add(1, Relaxed);
    }
    if !args.quiet && args.verbose > 0 {
        progress.println(&format!(
            "{} {:?}{}{}",
            if args.dry_run {
                "would remove"
            } else if result.is_ok() {
                "removed"
            } else {
                "failed"
            },
            entry.key,
            entry
                .version
                .as_ref()
                .map_or(String::new(), |v| format!(" version {v:?}")),
            if entry.marker { " (delete marker)" } else { "" }
        ));
    }
    if let Some(writer) = progress.results_writer() {
        let record = RemovalRecord {
            selector: entry.selector,
            path: entry.key.as_bytes(),
            kind: Some(entry.kind()),
            disposition: if result.is_ok() { "removed" } else { "failed" },
            attempts: Some(
                result
                    .as_ref()
                    .map_or_else(|f| f.attempts, |attempts| *attempts),
            ),
            retryable: failure.map(|f| f.retryable),
            class: failure.map(|f| f.class),
            os_kind: failure.and_then(|f| f.os_kind),
            message: message.as_deref(),
        };
        let version = entry.version.as_deref().map(|v| (v, entry.marker));
        if args.dry_run {
            writer.emit_removal_trace_s3(&record, version);
        } else {
            writer.emit_removal_result_s3(&record, version);
        }
    }
}

/// For `rm --move-fd`: the keys the selectors select now, then wait for
/// `syq mv`'s copy. None when the move gave up, so nothing is removed.
fn list_for_move(args: &Args, fd: i32) -> Result<Option<HashSet<String>>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let keys = runtime.block_on(async {
        let mut options = args.storage.options.clone().unwrap();
        let control = Arc::<super::tuning::ControlSamples>::default();
        let uploads = Arc::new(super::cancel::Cancellation::default());
        let authorization = super::authorization::connect(args, &options).await?;
        // Through this the lookups also learn that the service refuses
        // requests, and send fewer at a time.
        let outage = Some(Arc::new(super::outage::Outage::not_started()));
        let (client, _, _) = client::connect_authorized(
            &mut options,
            control,
            uploads,
            authorization.clone(),
            outage,
        )
        .await?;
        let progress = Progress::new(false, false, args.output.width);
        let mut summary = RmResultRecord {
            status: crate::results::Status::Success,
            exit_code: 0,
            dry_run: true,
            selectors_total: args.native.locations.len() as u64,
            selectors_resolved: 0,
            selectors_missing: 0,
            entries_planned: 0,
            entries_removed: 0,
            entries_already_absent: 0,
            entries_failed: 0,
            errors: 0,
            elapsed_ms: 0,
        };
        let lookup = Lookup::new(args, &client, options.endpoint.as_deref(), None)?;
        let entries = plan(&lookup, &progress, &mut summary).await?;
        if let Some(authorization) = &authorization {
            authorization.finish().await?;
        }
        anyhow::Ok(entries.into_iter().map(|entry| entry.key).collect())
    })?;
    drop(runtime);
    // The copy can take hours: wait without holding connections.
    Ok(crate::rm::listed_then_wait(fd)?.then_some(keys))
}

/// For `rm --move-fd`: split planned entries into those to remove, which
/// the listing holds, and the keys created since, which stay. A directory
/// marker stays too while it holds such a key.
fn split_listed(entries: Vec<Entry>, listed: &HashSet<String>) -> (Vec<Entry>, Vec<String>) {
    let (listed_entries, new): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|entry| listed.contains(&entry.key));
    let new = new.into_iter().map(|entry| entry.key).collect::<Vec<_>>();
    let holding = new
        .iter()
        .flat_map(|key| key.match_indices('/').map(|(end, _)| &key[..=end]))
        .collect::<HashSet<_>>();
    let remove = listed_entries
        .into_iter()
        .filter(|entry| !holding.contains(entry.key.as_str()))
        .collect();
    (remove, new)
}

pub(super) fn run(args: Args) -> Result<i32> {
    let listed = match args.native.move_fd {
        Some(fd) => match list_for_move(&args, fd)? {
            Some(listed) => Some(listed),
            None => return Ok(0),
        },
        None => None,
    };
    let mut kept = crate::rm::Kept::default();
    let writer = crate::results::start(&args, RunMode::Rm)?;
    let mut progress = Progress::new(
        !args.quiet && !args.no_progress && !args.dry_run,
        args.progress,
        args.output.width,
    );
    Arc::get_mut(&mut progress).unwrap().rm = true;
    if let Some(writer) = writer {
        progress.set_results(writer);
    }
    let mut summary = RmResultRecord {
        status: crate::results::Status::Success,
        exit_code: 0,
        dry_run: args.dry_run,
        selectors_total: args.native.locations.len() as u64,
        selectors_resolved: 0,
        selectors_missing: 0,
        entries_planned: 0,
        entries_removed: 0,
        entries_already_absent: 0,
        entries_failed: 0,
        errors: 0,
        elapsed_ms: 0,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let ticker = progress.spawn_ticker();
    let result = runtime.block_on(async {
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let deleting = std::cell::Cell::new(false);
        // The first selector that cannot be looked up ends planning, with an
        // error of its own.
        let outage = Arc::new(super::outage::Outage::not_started());
        let work = async {
            let mut options = args.storage.options.clone().unwrap();
            let control = Arc::<super::tuning::ControlSamples>::default();
            let uploads = Arc::new(super::cancel::Cancellation::default());
            let authorization = super::authorization::connect(&args, &options).await?;
            let (client, note, _) = client::connect_authorized(&mut options, control.clone(), uploads, authorization.clone(), Some(outage.clone())).await?;
            if let Some(note) = note.filter(|_| args.verbose > 0 && !args.quiet) {
                progress.println(&note);
            }
            let endpoint = options.endpoint.as_deref();
            let lookup = Lookup::new(&args, &client, endpoint, listed.as_ref())?;
            let mut entries = plan(&lookup, &progress, &mut summary).await?;
            if let Some(listed) = &listed {
                let (remove, new) = split_listed(entries, listed);
                entries = remove;
                for key in new {
                    kept.add(key.as_bytes());
                }
            }
            if let Some(authorization) = &authorization {
                if !args.dry_run {
                    let mut requests = Vec::with_capacity(entries.len());
                    for entry in &entries {
                        let mut request = super::authorization::Unsigned::new("DELETE", &entry.key);
                        if let Some(version) = &entry.version { request = request.query("versionId", version); }
                        for super::Header(name, value) in &options.headers {
                            if super::authorization::signed_header(name, "DELETE") { request.headers.insert(name.clone(), value.clone()); }
                        }
                        requests.push(request);
                    }
                    let authorization = authorization.clone();
                    tokio::task::spawn_blocking(move || authorization.authorize(requests)).await??;
                }
                authorization.finish().await?;
            }
            progress.files_total.store(entries.len() as u64, Relaxed);
            progress.scan_done.store(true, Relaxed);
            let check = || {
                anyhow::ensure!(!cancelled.load(Relaxed), "S3 removal interrupted");
                anyhow::ensure!(
                    !progress.results_writer().is_some_and(|w| w.is_dead()),
                    "S3 removal result stream became unavailable"
                );
                Ok(())
            };
            let deleter = delete::Deleter {
                client: &client,
                bucket: &options.bucket,
                concurrency: crate::deletion::Concurrency::s3(&args),
                individual: args.storage.remove.individual_deletes(&options, authorization.is_some()),
                retries: options.retries,
            };
            let identify = |entry: &Entry| delete::Target {
                key: entry.key.clone(),
                version: entry.version.clone(),
            };
            if args.dry_run {
                for entry in &entries {
                    check()?;
                    finished(&args, &progress, &mut summary, entry, Ok(1));
                }
            } else {
                // Planning is read-only and can be dropped on cancellation.
                // Once deletion starts, drain requests already sent so their
                // outcomes are recorded before exiting.
                deleting.set(true);
                outage.start();
                let split = entries.partition_point(|e| !e.marker);
                let (data, markers) = entries.split_at(split);
                deleter
                    .run(data, identify, &check, |entry, result| {
                        finished(&args, &progress, &mut summary, entry, result);
                    })
                    .await?;
                if summary.entries_failed == 0 {
                    deleter
                        .run(markers, identify, &check, |entry, result| {
                            finished(&args, &progress, &mut summary, entry, result);
                        })
                        .await?;
                } else {
                    if !markers.is_empty() {
                        progress.error(&format!(
                            "S3 removal preserved {} {} because selected data versions could not all be removed. Resolve those failures before retrying the purge.",
                            markers.len(),
                            if markers.len() == 1 { "delete marker" } else { "delete markers" }
                        ));
                    }
                    for entry in markers {
                        finished(
                            &args,
                            &progress,
                            &mut summary,
                            entry,
                            Err(delete::Failure::preserved_marker()),
                        );
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let mut signals = crate::process::signals::interrupt_and_terminate()?;
        let (sigint, terminate) = &mut *signals;
        tokio::pin!(work);
        tokio::select! {
            result = &mut work => result,
            _ = sigint.recv() => {
                cancelled.store(true, Relaxed);
                if deleting.get() {
                    let _ = work.await;
                }
                bail!("S3 removal interrupted");
            },
            _ = terminate.recv() => {
                cancelled.store(true, Relaxed);
                if deleting.get() {
                    let _ = work.await;
                }
                bail!("S3 removal terminated");
            },
            _ = outage.stopped() => {
                cancelled.store(true, Relaxed);
                if deleting.get() {
                    let _ = work.await;
                }
                bail!("{}", super::outage::Outage::message());
            },
        }
    });
    if let Err(error) = result {
        progress.error(&format!("syq: {error:#}"));
        summary.errors += 1;
        summary.exit_code = 1;
        summary.status = crate::results::Status::Failed;
    } else if summary.entries_failed != 0 {
        summary.exit_code = 23;
        summary.status = crate::results::Status::Partial;
    }
    summary.elapsed_ms = progress.start.elapsed().as_millis() as u64;
    progress.scan_done.store(true, Relaxed);
    progress.finish(summary.exit_code == 0);
    if let Some(ticker) = ticker {
        ticker
            .join()
            .map_err(|_| anyhow::anyhow!("S3 removal progress thread panicked"))?;
    }
    if let Some(writer) = progress.results_writer() {
        writer.emit_rm_result(&summary);
        anyhow::ensure!(
            !writer.is_dead(),
            "S3 removal result stream could not be completed"
        );
    }
    super::diagnostics::finish();
    kept.report(args.quiet);
    if !args.quiet {
        progress.println(&format!(
            "{} {}, {}, {}",
            if args.dry_run {
                "Would remove"
            } else {
                "Removed"
            },
            crate::rm::entry_count(if args.dry_run {
                summary.entries_planned
            } else {
                summary.entries_removed
            }),
            crate::rm::missing_paths(summary.selectors_missing),
            crate::rm::error_count(summary.errors)
        ));
    }
    Ok(summary.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use SourceSelection::{Contents, Directory, File};

    /// A move removes only the keys it listed before its copy. A key added
    /// since stays, and so does the directory marker above it; other listed
    /// markers go.
    #[test]
    fn a_listed_removal_keeps_keys_created_since_and_their_markers() {
        let entry = |key: &str| Entry {
            key: key.to_owned(),
            version: None,
            marker: false,
            selector: 0,
        };
        let listed = ["tree/", "tree/a", "tree/sub/", "tree/sub/b", "tree/other/"]
            .map(str::to_owned)
            .into_iter()
            .collect::<HashSet<_>>();
        let planned = [
            "tree/",
            "tree/a",
            "tree/sub/",
            "tree/sub/b",
            "tree/sub/new",
            "tree/other/",
            "tree/fresh/",
        ]
        .map(entry)
        .to_vec();
        let (remove, new) = split_listed(planned, &listed);
        let remove = remove
            .into_iter()
            .map(|entry| entry.key)
            .collect::<Vec<_>>();
        assert_eq!(remove, ["tree/a", "tree/sub/b", "tree/other/"]);
        assert_eq!(new, ["tree/sub/new", "tree/fresh/"]);
    }

    #[test]
    fn selector_keys_distinguish_trees_from_exact_marker_versions() {
        for (raw, selection, version, key) in [
            ("tree/", Directory, false, "tree"),
            ("tree/", Contents, false, "tree"),
            ("tree/", File, true, "tree/"),
            ("tree", File, true, "tree"),
            (".", Contents, false, ""),
            ("./", Contents, false, ""),
        ] {
            let mut location = Location::parse(raw).unwrap();
            location.selection = selection;
            for base in ["", "parent"] {
                assert_eq!(
                    selector_key(base, &location, version).unwrap(),
                    local::join(base, key),
                    "{raw:?}, {selection:?}, version={version}, base={base:?}"
                );
            }
        }
        for (raw, selection, version) in [
            ("tree/", File, false),
            ("tree//", Directory, false),
            ("../tree/", Directory, false),
            (".", File, true),
        ] {
            let mut location = Location::parse(raw).unwrap();
            location.selection = selection;
            assert!(selector_key("", &location, version).is_err(), "{raw:?}");
        }
    }
}

#[cfg(test)]
#[path = "remove/request_tests.rs"]
mod request_tests;
