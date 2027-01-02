//! Explicit S3 removal. Resolve every selector before issuing any DELETE.
use super::{
    authorization::{exchanges, Authorization, Unsigned, EXCHANGE_REQUESTS},
    client, delete, listing, local, tuning,
};
use crate::{
    cli::{Args, Location, SourceSelection},
    native_rm::{object_key, Listed},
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
use std::collections::HashSet;
use std::sync::{atomic::Ordering::Relaxed, Arc};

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
    /// What a listing or a HEAD showed of it. Only for a move, whose sources can change.
    looks: Option<Box<client::Looks>>,
}
impl Entry {
    fn kind(&self) -> &'static str {
        if self.key.ends_with('/') {
            "dir"
        } else {
            "file"
        }
    }
    /// A hash of its looks, for `list_for_move`. Some services quote an ETag in one
    /// answer and not in another.
    fn state(&self) -> u64 {
        let looks = self.looks.as_deref();
        let size = looks.map_or(0, |looks| looks.size);
        let modified = looks.and_then(|looks| looks.modified);
        let (seconds, nanoseconds) = modified.unwrap_or_default();
        let etag = looks.and_then(|looks| looks.etag.as_deref());
        let etag = etag.unwrap_or_default();
        let mut hasher = blake3::Hasher::new();
        hasher.update(&size.to_le_bytes());
        hasher.update(&seconds.to_le_bytes());
        hasher.update(&nanoseconds.to_le_bytes());
        hasher.update(etag.trim_matches('"').as_bytes());
        u64::from_le_bytes(hasher.finalize().as_bytes()[..8].try_into().unwrap())
    }
}

async fn versions(
    client: &Client,
    requests: &Arc<tuning::Budget>,
    bucket: &str,
    prefix: &str,
    exact: bool,
) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut key_marker = None;
    let mut version_marker = None;
    let mut seen = HashSet::new();
    loop {
        let page = client
            .list_object_versions()
            .bucket(bucket)
            .prefix(prefix)
            .set_delimiter(exact.then(|| "/".to_owned()))
            .set_key_marker(key_marker)
            .set_version_id_marker(version_marker)
            .send();
        let slot = requests.acquire().await;
        let output = slot.run(page).await.map_err(|e| {
            let message = client::failure("list S3 versions", &e);
            anyhow::Error::new(e.into_service_error()).context(message)
        })?;
        let mut past_exact = false;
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
            if exact && key != prefix {
                past_exact = true;
                continue;
            }
            entries.push(Entry {
                key: key.into(),
                version: Some(version.into()),
                marker,
                selector: 0,
                looks: None,
            });
        }
        // Versions that are not listed would stay behind unnoticed.
        let goes_on = output.is_truncated().ok_or(listing::InvalidPagination::new(
            "incomplete S3 version listing: the service did not say whether more versions follow. Try again, and tell the storage provider if it keeps happening",
        ))?;
        if !goes_on {
            anyhow::ensure!(
                output.next_key_marker().is_none_or(str::is_empty)
                    && output.next_version_id_marker().is_none_or(str::is_empty),
                "S3 version listing returned continuation markers without IsTruncated=true"
            );
            break;
        }
        key_marker = Some(
            output
                .next_key_marker()
                .filter(|s| !s.is_empty())
                .context("truncated S3 version listing omitted key marker")?
                .to_owned(),
        );
        // Later keys or rolled-up prefixes mean this page passed the exact
        // key. Do not interpret continuation markers: providers may encode
        // additional state in them (including MinIO's listing cache identity).
        if exact
            && (past_exact
                || output.common_prefixes().iter().any(|p| {
                    p.prefix()
                        .is_some_and(|p| p.starts_with(prefix) && p != prefix)
                }))
        {
            break;
        }
        version_marker = output.next_version_id_marker().map(str::to_owned);
        anyhow::ensure!(
            seen.insert((key_marker.clone(), version_marker.clone())),
            "S3 version listing repeated pagination markers"
        );
    }
    Ok(entries)
}

// Removal only needs the response status. Scope this to its existence probe:
// HEAD and GET requests that copy metadata must still reject unreadable values.
#[derive(Debug)]
pub(super) struct SkipUnusedHeaders;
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

async fn present(client: &Client, bucket: &str, key: &str) -> Result<Option<client::Looks>> {
    match client
        .head_object()
        .bucket(bucket)
        .key(key)
        .customize()
        .interceptor(SkipUnusedHeaders)
        .send()
        .await
    {
        Ok(head) => Ok(Some(client::Looks {
            size: head.content_length().unwrap_or(0).try_into().unwrap_or(0),
            modified: head.last_modified().map(|t| (t.secs(), t.subsec_nanos())),
            etag: head.e_tag().map(Into::into),
        })),
        Err(error)
            if error
                .raw_response()
                .is_some_and(|r| r.status().as_u16() == 404) =>
        {
            Ok(None)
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
    /// Knows how far away the service is.
    ahead: &'a client::Ahead,
    /// Another machine signs the requests.
    authorization: Option<&'a Arc<Authorization>>,
    /// Whether a move has looked up the same before its copy, and whether the service has
    /// renamed objects for that.
    again: bool,
    renamed: bool,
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
        control: &'a tuning::ControlSamples,
        authorization: Option<&'a Arc<Authorization>>,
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
            ahead: &control.ahead,
            authorization,
            again: false,
            renamed: false,
        })
    }

    /// Have the request that looks up each named key signed together with the
    /// others, rather than each when it is sent. A name that is not valid gets
    /// its error when it is looked up.
    async fn authorize(&self) -> Result<()> {
        let remove = &self.args.storage.remove;
        let Some(authorization) = self
            .authorization
            .filter(|_| !remove.s3_all_versions && remove.s3_version_id.is_none())
        else {
            return Ok(());
        };
        let named = self.args.native.locations.iter().filter(|location| {
            !matches!(
                location.selection,
                SourceSelection::Directory | SourceSelection::Contents
            )
        });
        let checks = named.filter_map(|location| {
            let key = selector_key(&self.base, location, false).ok()?;
            Some(Unsigned::new("HEAD", &key))
        });
        let options = self.args.storage.options.as_ref().unwrap();
        for exchange in exchanges(checks, EXCHANGE_REQUESTS) {
            authorization.prepare(options, exchange).await?;
        }
        Ok(())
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
        let mut listed = if use_versions && !key.is_empty() && !directory {
            versions(client, &self.requests, bucket, &key, true).await?
        } else {
            Vec::new()
        };
        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };
        let mut looks = None;
        let exact = !directory
            && if use_versions {
                listed.iter().any(|e| {
                    e.key == key && exact_version.is_none_or(|id| e.version.as_deref() == Some(id))
                })
            } else {
                let slot = self.requests.acquire().await;
                looks = slot.run(present(client, bucket, &key)).await?;
                looks.is_some()
            };
        if use_versions && exact_version.is_none() && !exact {
            listed.extend(versions(client, &self.requests, bucket, &prefix, false).await?);
        }
        // After the copy of a move, it is known that the selector named an object. That can
        // be gone, and something be beneath its name.
        if !directory && !exact && exact_version.is_none() && !self.again {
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
                    options.concurrency.min(self.requests.capacity()),
                    client::ListOptions {
                        requests: Some(&self.requests),
                        // Nothing else has to tell them from others.
                        retain: match args.native.move_fd {
                            Some(_) => client::Retain::Looks,
                            None => client::Retain::Size,
                        },
                        ahead: Some(self.ahead),
                        ..Default::default()
                    },
                )
                .await?
                .into_looks()
                .map(|(key, looks)| Entry {
                    key,
                    version: None,
                    marker: false,
                    selector: 0,
                    looks,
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
                    looks: looks
                        .filter(|_| args.native.move_fd.is_some())
                        .map(Box::new),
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
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let locations = &lookup.args.native.locations;
    lookup.authorize().await?;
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
        if lookup.renamed && !exists {
            // That is no source that could not be found.
            continue;
        }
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
            if seen.insert((entry.key.clone(), entry.version.clone())) {
                entry.selector = index as u64;
                entries.push(entry);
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

/// For `rm --move-fd`: list the objects the selectors select now, then wait for
/// `syq mv`'s copy. Returns those that it copied, with their [`Entry::state`], or None
/// when the move gave up, so nothing is removed. Also tells whether the service has
/// renamed others.
fn list_for_move(args: &Args, fd: i32) -> Result<Option<(Listed<u64>, bool)>> {
    let socket = crate::rm::move_socket(fd)?;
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
        let outage = Some(Arc::new(super::outage::Outage::not_started(
            options.retries,
        )));
        let (client, _, _) = client::connect_authorized(
            &mut options,
            control.clone(),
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
        let endpoint = options.endpoint.as_deref();
        let lookup = Lookup::new(args, &client, endpoint, &control, authorization.as_ref())?;
        let entries = plan(&lookup, &progress, &mut summary).await?;
        if let Some(authorization) = &authorization {
            authorization.finish().await?;
        }
        let mut keys = Listed::default();
        for entry in entries {
            keys.insert_with(object_key(&entry.key), entry.state());
        }
        anyhow::Ok(keys)
    })?;
    drop(runtime);
    // The copy can take hours: wait without holding connections.
    crate::rm::listed_then_wait(socket, keys)
}

/// The keys of the markers of the directories that `key` is in, or is the marker of.
fn directories_of(key: &str) -> impl Iterator<Item = &str> {
    key.match_indices('/').map(|(end, _)| &key[..=end])
}

/// For `rm --move-fd`: split planned entries into those to remove, which
/// `listed` holds, and the keys created or replaced since or not copied, which
/// stay. A directory marker stays too while it holds such a key.
///
/// An object that was replaced between the first listing and the copy stays although
/// it was copied. If it was replaced after that, the copy has the former contents.
fn split_listed(entries: Vec<Entry>, listed: &Listed<u64>) -> (Vec<Entry>, Vec<String>) {
    let (listed_entries, new): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|entry| listed.get(&object_key(&entry.key)) == Some(&entry.state()));
    let new = new.into_iter().map(|entry| entry.key).collect::<Vec<_>>();
    let holding: HashSet<_> = new.iter().flat_map(|key| directories_of(key)).collect();
    let remove = listed_entries
        .into_iter()
        .filter(|entry| !holding.contains(entry.key.as_str()))
        .collect();
    (remove, new)
}

pub(super) fn run(args: Args) -> Result<i32> {
    let writer = crate::results::start(&args, RunMode::Rm)?;
    let (listed, renamed) = match args.native.move_fd {
        Some(fd) => match list_for_move(&args, fd)? {
            Some((listed, renamed)) => (Some(listed), renamed),
            None => return Ok(0),
        },
        None => (None, false),
    };
    // Nothing is to be removed if the service has renamed everything that was copied.
    // Otherwise, what is still there has yet to be reported as kept.
    let nothing_left = renamed && listed.as_ref().is_some_and(Listed::is_empty);
    let mut kept = crate::rm::Kept::default();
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
        let retries = args.storage.options.as_ref().unwrap().retries;
        let outage = Arc::new(super::outage::Outage::not_started(retries));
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
            let mut lookup = Lookup::new(&args, &client, endpoint, &control, authorization.as_ref())?;
            (lookup.again, lookup.renamed) = (listed.is_some(), renamed);
            let planned = match nothing_left {
                true => Ok(Vec::new()),
                false => plan(&lookup, &progress, &mut summary).await,
            };
            let mut entries = planned.map_err(listing::before_deleting)?;
            if let Some(listed) = &listed {
                let (remove, new) = split_listed(entries, listed);
                entries = remove;
                for key in new {
                    kept.add(key.as_bytes());
                    if let Some(writer) = progress.results_writer() {
                        writer.emit_kept(key.as_bytes());
                    }
                }
            }
            if let Some(authorization) = &authorization {
                if !args.dry_run {
                    let requests = entries.iter().map(|entry| {
                        let request = Unsigned::new("DELETE", &entry.key);
                        match &entry.version {
                            Some(version) => request.query("versionId", version),
                            None => request,
                        }
                    });
                    authorization.prepare(&options, requests.collect()).await?;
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
            // Another program can still replace an object of a move. Another machine signs
            // for a deletion without this.
            let concurrency = crate::deletion::Concurrency::s3(&args);
            let checks = match listed.is_some() && authorization.is_none() {
                true => delete::Checks::of(&options, entries.len(), &concurrency),
                false => delete::Checks::Nothing,
            };
            let deleter = delete::Deleter {
                client: &client,
                bucket: &options.bucket,
                concurrency,
                individual: checks == delete::Checks::Single
                    || args.storage.remove.individual_deletes(&options, authorization.is_some()),
                retries: options.retries,
            };
            let conditional = checks != delete::Checks::Nothing;
            let identify = |entry: &Entry| delete::Target {
                key: entry.key.clone(),
                version: entry.version.clone(),
                etag: entry
                    .looks
                    .as_ref()
                    .filter(|_| conditional)
                    .and_then(|looks| looks.etag.as_deref().map(Into::into)),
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
                let markers = entries.split_off(split);
                // Whether a directory's marker goes depends on what is in the directory. All
                // go at once: one that is itself replaced just then leaves those above it
                // without protection, which would take a round for each level.
                if conditional {
                    entries.sort_by_key(|e| e.key.ends_with('/'));
                }
                let first = match conditional {
                    true => entries.partition_point(|e| !e.key.ends_with('/')),
                    false => entries.len(),
                };
                let directories = entries.split_off(first);
                let mut above_kept = HashSet::new();
                for mut objects in [entries, directories] {
                    objects.retain(|e| !above_kept.contains(&e.key));
                    let mut changed = Vec::new();
                    let deleted = deleter
                        .run(&objects, identify, &check, |entry, result| match result {
                            Err(failure) if failure.changed => changed.push(entry.key.clone()),
                            result => finished(&args, &progress, &mut summary, entry, result),
                        })
                        .await;
                    // A bucket that keeps old versions says the same of an object that is
                    // gone. That can be from an attempt whose answer was lost.
                    let looks = stream::iter(&changed).map(|key| async {
                        let slot = lookup.requests.acquire().await;
                        check()?;
                        slot.run(present(&client, &options.bucket, key)).await
                    });
                    let looks = looks.buffered(lookup.requests.capacity());
                    let looks: Vec<_> = looks.collect().await;
                    let is_gone = |there: &Result<_>| matches!(there, Ok(None));
                    let changed: std::collections::HashMap<_, _> =
                        changed.iter().zip(looks.iter().map(is_gone)).collect();
                    let settled = match changed.is_empty() {
                        true => &[][..],
                        false => &objects,
                    };
                    for entry in settled {
                        match changed.get(&entry.key) {
                            None => continue,
                            Some(true) => {
                                finished(&args, &progress, &mut summary, entry, Ok(1));
                                continue;
                            }
                            Some(false) => {}
                        }
                        kept.add(entry.key.as_bytes());
                        if let Some(writer) = progress.results_writer() {
                            writer.emit_kept(entry.key.as_bytes());
                        }
                        above_kept.extend(directories_of(&entry.key).map(str::to_owned));
                    }
                    deleted?;
                }
                let markers = &markers;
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
        crate::open_files::explain(&error);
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
    if !args.quiet && !nothing_left {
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
            looks: None,
        };
        let mut listed = Listed::default();
        for key in ["tree/", "tree/a", "tree/sub/", "tree/sub/b", "tree/other/"] {
            listed.insert_with(object_key(key), entry(key).state());
        }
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

    /// An object that was replaced since stays, whether by other contents or by the
    /// same ones with other metadata, and so does the marker above it.
    #[test]
    fn a_listed_removal_keeps_objects_replaced_since() {
        let entry = |key: &str, modified: i64, etag: &str| Entry {
            key: key.to_owned(),
            version: None,
            marker: false,
            selector: 0,
            looks: Some(Box::new(client::Looks {
                size: 3,
                modified: Some((modified, 0)),
                etag: Some(etag.into()),
            })),
        };
        let mut listed = Listed::default();
        for key in ["a/", "a/contents", "a/metadata", "b/", "b/quoted"] {
            let entry = entry(key, 7, "\"first\"");
            listed.insert_with(object_key(key), entry.state());
        }
        let planned = vec![
            entry("a/", 7, "\"first\""),
            entry("a/contents", 7, "\"second\""),
            entry("a/metadata", 8, "\"first\""),
            entry("b/", 7, "\"first\""),
            entry("b/quoted", 7, "first"),
        ];
        let (remove, kept) = split_listed(planned, &listed);
        let remove: Vec<_> = remove.into_iter().map(|entry| entry.key).collect();
        assert_eq!(remove, ["b/", "b/quoted"]);
        assert_eq!(kept, ["a/contents", "a/metadata"]);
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
