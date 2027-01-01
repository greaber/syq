//! Whole-manifest programmatic streams over shared native stream sessions.
mod admission;
mod batch;
mod channel;
mod manifest;
mod payload;
pub(crate) use admission::Slot;
use admission::Slots;
pub(crate) use payload::Payload;

use crate::{
    cli::{Args, CoordinateAt, Existence, Location},
    descriptor_copy::{self as copy, controls::Controls},
    results::{self, ResultsWriter},
};
use anyhow::{bail, ensure, Context, Result};
use futures_util::{stream, StreamExt};
use manifest::{Endpoint, Entry};
use serde_json::Value;
use std::sync::{
    atomic::{AtomicBool, Ordering::Relaxed},
    Arc,
};

/// The run's totals: its pathname phase's, then each callback entry's.
struct Totals(results::ResultRecord);
impl Totals {
    fn new(dry_run: bool) -> Self {
        Self(results::ResultRecord::new(
            results::Status::Success,
            0,
            dry_run,
        ))
    }
    fn phase(&mut self, record: &results::ResultRecord) {
        let totals = &mut self.0;
        totals.files_transferred += record.files_transferred;
        totals.files_unchanged += record.files_unchanged;
        totals.files_excluded += record.files_excluded;
        totals.directories_created += record.directories_created;
        totals.symlinks_created += record.symlinks_created;
        totals.specials_created += record.specials_created;
        totals.errors += record.errors;
        totals.bytes_transferred += record.bytes_transferred;
        totals.bytes_unchanged += record.bytes_unchanged;
    }
}

pub(crate) fn run(args: Args) -> Result<i32> {
    crate::process::signals::mark_operation_cancels_on_signals();
    let started = std::time::Instant::now();
    let writer = results::start(
        &args,
        results::RunMode::Cp {
            prune: false,
            mapping: true,
        },
    )?
    .context("stream mapping requires an automation results descriptor")?;
    let mut totals = Totals::new(args.dry_run);
    let outcome = run_inner(&args, writer.clone(), &mut totals);
    let code = if let Err(error) = &outcome {
        writer.emit_error_classified(&format!("{error:#}"), None, None);
        crate::output::diagnostic!("syq: {error:#}");
        crate::open_files::explain(error);
        totals.0.errors += 1;
        1
    } else if totals.0.errors != 0 {
        23
    } else {
        0
    };
    totals.0.status = match code {
        0 => results::Status::Success,
        23 => results::Status::Partial,
        _ => results::Status::Failed,
    }
    .into();
    totals.0.exit_code = code;
    totals.0.timings.total_ms = started.elapsed().as_millis() as u64;
    totals.0.timings.stalled_ms = crate::s3::stalled_ms();
    writer.emit_result(&totals.0);
    // Of all phases, and of what was cleaned up after them.
    if let Some(line) = crate::s3::stalled_line().filter(|_| args.stats && !args.quiet) {
        crate::output::diagnostic!("{line}");
    }
    Ok(if writer.is_dead() { 1 } else { code })
}

fn run_inner(args: &Args, writer: Arc<ResultsWriter>, totals: &mut Totals) -> Result<()> {
    let channel = Arc::new(channel::Channel::connect(args.streams.mapping_fd.unwrap())?);
    let outcome = (|| {
        let manifest = read_manifest(args)?;
        // Before anybody is asked to sign. The AWS settings can name the endpoint too.
        if let Some(storage) = &args.storage.options {
            let existence = args.native.target_existence;
            storage.ensure_replaces_nothing(args.copy_policy.if_exists, existence)?;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        let mut shared = args.clone();
        // Only callbacks with a storage endpoint share this request
        // window. Use the same count for helper and local admission.
        let storage_streams = manifest
            .callbacks
            .iter()
            .filter(|entry| callback_location(args, entry).is_some_and(stored))
            .count();
        crate::data_path::prepare_with_callbacks(&mut shared, storage_streams)?;
        if let Some(options) = &shared.storage.options {
            shared.storage.authorization =
                runtime.block_on(crate::s3::authorization::connect(&shared, options))?;
        }
        let args = &shared;
        let mut sessions = Sessions::default();
        // max_callbacks identifies a client that can adapt. Even a small
        // Python pool passes its size as --stream-concurrency as well, so
        // older binaries can't open more callbacks than it can serve.
        // Cap the initial count too, including for paced or followed paths.
        let maximum = channel.maximum.map(|offered| {
            let available = admission::capacity(offered, manifest.callbacks.len());
            // Any file callback could need a range worker while holding
            // an application lock, even after a long run of tiny files.
            if manifest
                .callbacks
                .iter()
                .any(|entry| callback_location(args, entry).is_some_and(|loc| !stored(loc)))
            {
                available.min(copy::session::Resources::worker_limit(args))
            } else {
                available
            }
        });
        let fixed = args
            .streams
            .concurrency()
            .min(maximum.unwrap_or(usize::MAX));
        // A paced stream budgets each range before requesting data. A
        // followed path stays pinned from admission through publication.
        // Both must use the original end-to-end entry bound.
        let slots = (channel.batch
            && !args.dry_run
            && args.transfer.bwlimit_bytes == 0
            && !args.follows_native_destination_paths()
            && !args.follows_native_source_paths()
            && args.streams.concurrency() > 1
            && manifest.callbacks.len() > 1)
            .then(|| {
                Slots::new(
                    fixed,
                    maximum.filter(|_| args.streams.concurrency.is_none()),
                )
            });
        let live = slots
            .as_ref()
            .map_or(fixed, |slots| slots.maximum)
            .min(manifest.callbacks.len());
        let resources = copy::session::Resources::for_entries(args, live);
        let result = (|| {
            runtime.block_on(sessions.prepare(
                args,
                &manifest,
                storage_streams,
                live,
                resources.clone(),
                slots.is_some() && channel.pipeline,
            ))?;
            let destination = args.native.locations.last().unwrap();
            let file_upload =
                !stored(destination) && manifest.callbacks.iter().any(|e| e.dst.path().is_some());
            // In a mixed mapping the ordinary copy checks the container first,
            // even if the callbacks will run one at a time.
            // Use the callback session's one check at the phase boundary so
            // even a new directory is pinned before any callback can run.
            if file_upload && manifest.paths.entries.is_empty() {
                sessions.check_directory(args, None)?;
            }
            runtime.block_on(sessions.prepare_storage(
                args,
                &manifest.callbacks,
                slots.is_some() && channel.pipeline,
            ))?;
            if manifest.paths.entries.is_empty() {
                if let Some(authorization) = &args.storage.authorization {
                    runtime.block_on(authorization.finish())?;
                }
            } else {
                let expected = run_pathname_phase(
                    args,
                    manifest.paths,
                    &manifest.callbacks,
                    &writer,
                    totals,
                    file_upload,
                )?;
                if file_upload {
                    // Keep even serial uploads with the ordinary files. When
                    // there is no directory to pin or create, inspect the
                    // operator path as given (e.g. new/.).
                    let present = sessions.check_directory(args, expected)?;
                    let can_create = !args.dry_run && !args.existing;
                    sessions.use_mixed_directory = present || can_create;
                }
            }
            let callbacks = Callbacks {
                channel: &channel,
                sessions: &sessions,
                resources: &resources,
                writer: &writer,
                slots,
                live,
            };
            run_callback_phase(args, &runtime, manifest.callbacks, callbacks, totals)
        })();
        runtime.block_on(sessions.cleanup_storage(args));
        drop(sessions);
        if result.is_ok() && !*channel.cancelled.borrow() {
            crate::s3::let_close(&runtime);
        }
        if args.storage.options.is_some() {
            crate::s3::finish_diagnostics();
        }
        result
    })();
    // Interrupting a blocked batch write can leave a partial frame.
    // Confirm the interruption separately on the control connection.
    let interrupted = channel.report_interruption && *channel.cancelled.borrow();
    let ended = channel.send(channel::Message::End { interrupted }, &[]);
    outcome.and(ended)
}

fn read_manifest(args: &Args) -> Result<manifest::Manifest> {
    let contents = crate::mapping::read_input(args)?;
    let manifest = manifest::parse(&contents)?;
    validate(args, &manifest)?;
    Ok(manifest)
}

/// Copy the manifest's pathname entries as one ordinary copy, whose records
/// join this stream and whose totals start the run's. `callbacks` lets S3 empty
/// directory-marker filtering see callback entries that share the destination.
fn run_pathname_phase(
    args: &Args,
    paths: crate::mapping::ParsedManifest,
    callbacks: &[Entry],
    writer: &Arc<ResultsWriter>,
    totals: &mut Totals,
    file_upload: bool,
) -> Result<Option<(u64, u64)>> {
    let mut ordinary = args.clone();
    ordinary.streams.mapping_fd = None;
    let directory = file_upload.then(|| Arc::new(std::sync::OnceLock::new()));
    ordinary.streams.pathname_directory = directory.clone();
    // Only storage containers have already been checked by Sessions::prepare. One that
    // must be new is still empty, and nothing in it may be replaced.
    let checked = !file_upload && callbacks.iter().any(|e| e.dst.path().is_some());
    if checked && ordinary.native.target_existence == Existence::Existing {
        ordinary.native.target_existence = Existence::Any;
    }
    if let Some(s3) = ordinary.storage.options.as_mut() {
        if s3.directory_markers == crate::s3::DirectoryMarkers::Empty
            && s3.route != crate::s3::Route::Download
        {
            let destination = &ordinary.native.locations.last().unwrap().path;
            for entry in callbacks {
                if let Some(dst) = entry.dst.path() {
                    s3.extra_destination_paths
                        .push(crate::s3::stream::source_key(dst, Some(destination))?);
                }
            }
        }
    }
    ordinary.mapping.parsed = Some(Arc::new(paths));
    let phase = ResultsWriter::phase(writer.clone());
    ordinary.output.results_override = Some(phase.clone());
    ordinary.output.suppress_summary = true;
    let result = if ordinary.storage.options.is_some() {
        crate::s3::run(ordinary)
    } else {
        crate::transfer::run(ordinary)
    };
    if let Some(record) = phase.take_phase_result() {
        totals.phase(&record);
    }
    let code = result?;
    ensure!(
        code == 0 || code == 23,
        "pathname phase failed with exit status {code}"
    );
    // A signal may have come while the copy waited for services to close its connections.
    ensure!(
        !crate::process::signals::operation_is_cancelled(),
        "interrupted before the callbacks; rerun the command to continue"
    );
    Ok(directory.and_then(|slot| slot.get().copied()))
}

/// What the callback entries share.
struct Callbacks<'a> {
    channel: &'a Arc<channel::Channel>,
    sessions: &'a Sessions,
    resources: &'a Arc<copy::session::Resources>,
    writer: &'a Arc<ResultsWriter>,
    slots: Option<Arc<Slots>>,
    live: usize,
}

impl Callbacks<'_> {
    fn window(&self) -> usize {
        let Some(slots) = self.slots.as_ref().filter(|_| self.channel.pipeline) else {
            return self.live.max(1);
        };
        let queued = if self.sessions.files.is_empty() {
            // Both storage endpoints share one request budget. Callback
            // pairs alone have no independent network work to queue.
            self.sessions.objects.values().next().map_or(0, |session| {
                session.queued().min(self.sessions.object_window)
            })
        } else {
            copy::batch::WINDOW
        };
        slots.entries(queued)
    }
}

/// Run the callback entries concurrently over the shared sessions, adding
/// each one's outcome to `totals`. A signal cancels the entries running and
/// fails those not yet admitted.
fn run_callback_phase(
    args: &Args,
    runtime: &tokio::runtime::Runtime,
    entries: Vec<Entry>,
    shared: Callbacks<'_>,
    totals: &mut Totals,
) -> Result<()> {
    let mut progress =
        crate::progress::Progress::new(!args.quiet && !args.no_progress, args.progress, None);
    Arc::get_mut(&mut progress).unwrap().stream = true;
    progress.set_results(shared.writer.clone());
    let ordinary = &totals.0;
    progress.files_total.store(entries.len() as u64, Relaxed);
    progress.files_total.fetch_add(
        ordinary.files_transferred + ordinary.files_unchanged + ordinary.files_excluded,
        Relaxed,
    );
    progress
        .files_done
        .store(ordinary.files_transferred, Relaxed);
    progress
        .files_unchanged
        .store(ordinary.files_unchanged, Relaxed);
    progress
        .files_excluded
        .store(ordinary.files_excluded, Relaxed);
    progress
        .bytes_done
        .store(ordinary.bytes_transferred, Relaxed);
    progress
        .bytes_total
        .store(ordinary.bytes_transferred, Relaxed);
    progress
        .bytes_unchanged
        .store(ordinary.bytes_unchanged, Relaxed);
    let ticker = progress.spawn_ticker();
    let result = runtime.block_on(async {
        let cancel = &shared.channel.cancelled;
        let cancelled = cancel.subscribe();
        let mut signals = crate::process::signals::interrupt_and_terminate()?;
        let (sigint, term) = &mut *signals;
        let mut pending = entries.into_iter();
        let mut entries = stream::FuturesUnordered::new();
        let signal = async {
            tokio::select! {
                _ = sigint.recv() => {},
                _ = term.recv() => {},
            }
        };
        tokio::pin!(signal);
        loop {
            let room = shared.window().saturating_sub(entries.len());
            for entry in pending.by_ref().take(room) {
                entries.push(run_callback(
                    args,
                    entry,
                    &shared,
                    &progress,
                    cancelled.clone(),
                ));
            }
            let next = tokio::select! {
                next = entries.next() => next,
                _ = &mut signal, if !*cancel.borrow() => {
                    cancel.send_replace(true);
                    for session in shared.sessions.objects.values() {
                        session.interrupt();
                    }
                    continue;
                }
            };
            let Some((controls, success)) = next else {
                break;
            };
            let skipped = success && controls.report.skipped();
            let totals = &mut totals.0;
            totals.files_transferred += u64::from(success && !skipped);
            totals.files_excluded += u64::from(skipped);
            totals.errors += u64::from(!success);
            totals.bytes_transferred += controls.progress.bytes_done.load(Relaxed);
            progress
                .files_done
                .fetch_add(u64::from(success && !skipped), Relaxed);
            progress
                .files_excluded
                .fetch_add(u64::from(skipped), Relaxed);
            progress.errors.fetch_add(u64::from(!success), Relaxed);
        }
        Ok::<_, anyhow::Error>(())
    });
    progress.stop();
    if let Some(ticker) = ticker {
        let _ = ticker.join();
    }
    if args.stats && !args.quiet {
        let totals = &totals.0;
        crate::output::diagnostic!(
            "mapping complete: {} bytes transferred, {} unchanged files, {} excluded files, {} errors",
            totals.bytes_transferred,
            totals.files_unchanged,
            totals.files_excluded,
            totals.errors
        );
    }
    result
}

/// One callback entry, which a cancellation before its admission fails and
/// one after it stops.
async fn run_callback(
    args: &Args,
    entry: Entry,
    shared: &Callbacks<'_>,
    progress: &Arc<crate::progress::Progress>,
    mut cancelled: tokio::sync::watch::Receiver<bool>,
) -> (Arc<Controls>, bool) {
    let mut controls = entry_controls(args, &entry, Some(shared.writer.clone()));
    controls.parent_progress = Some(progress.clone());
    controls.share_bandwidth(shared.resources.bandwidth());
    let controls = Arc::new(controls);
    let payload = Arc::new(Payload::new(
        shared.channel.clone(),
        entry.id,
        shared.slots.clone(),
        controls.progress.clone(),
    ));
    let local_cancel = Arc::new(AtomicBool::new(false));
    let result = if *cancelled.borrow() {
        Err(anyhow::anyhow!(
            "stream mapping cancelled before callback admission"
        ))
    } else {
        let operation = shared.sessions.execute(
            args,
            entry,
            controls.clone(),
            payload.clone(),
            local_cancel.clone(),
            shared.resources.budget.clone(),
        );
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => result,
            // The sender outlives every entry, so this ends only on a
            // cancellation.
            // Drop the borrow wait_for returns at once: it holds the
            // channel's read lock.
            _ = async { drop(cancelled.wait_for(|cancelled| *cancelled).await) } => {
                local_cancel.store(true, Relaxed);
                operation.await
            }
        }
    };
    let result = result.and_then(|()| payload.transferred(None));
    if let Err(error) = &result {
        let _ = payload.transferred(Some(error));
    }
    controls.finish(result.as_ref().err());
    (controls, result.is_ok())
}

fn entry_controls(args: &Args, entry: &Entry, writer: Option<Arc<ResultsWriter>>) -> Controls {
    let mut per_entry = entry_args(args);
    per_entry.stats = false;
    let report = copy::report::Report::entry(
        &per_entry,
        entry.id,
        writer,
        entry.src.json(entry.id),
        entry.dst.json(entry.id),
    );
    let mut controls = Controls::new(&per_entry, report);
    controls.metadata.overrides = entry.metadata;
    controls.expected = copy::check::Expected {
        size: match entry.src {
            Endpoint::Callback { size } => size,
            _ => None,
        },
        hash: entry.expected_hash.clone(),
    };
    if let Some(size) = controls.expected.size {
        controls.set_size(size);
    }
    controls
}

fn entry_args(args: &Args) -> Args {
    let mut args = args.clone();
    args.times = args.streams.preserve_times;
    args.no_progress = true;
    args
}
fn validate(args: &Args, manifest: &manifest::Manifest) -> Result<()> {
    ensure!(
        !args.route.detach
            && matches!(
                args.route.coordinate_at,
                CoordinateAt::Auto | CoordinateAt::Local
            ),
        "Stream callbacks run on the invoking machine; use --coordinate-at local"
    );
    ensure!(!args.native.locations.iter().any(|l| l.host.as_deref().is_some_and(|h| h.starts_with('@'))), "callback mappings require unrestricted endpoints; named receiver grants authorize pathname entries");
    ensure!(
        !args.delete,
        "callback mappings cannot prune a tree: byte streams do not describe its complete contents"
    );
    ensure!(!args.inplace, "callback mappings publish only after the producer succeeds; --in-place cannot provide that behavior");
    ensure!(args.copy_policy.compare == crate::cli::CopyCompare::Metadata, "callback mappings cannot compare content before invoking producers; use expected_hash to check produced bytes");
    ensure!(
        args.ignore.is_empty()
            && args.ignore_from.is_empty()
            && args.selection.ignore_lines.is_empty(),
        "callback mappings have no source tree to filter; filter the mapping entries in the script"
    );
    ensure!(
        args.min_size.is_none() && args.max_size.is_none(),
        "callback mappings require explicit entry selection; filter promised sizes in the script"
    );
    if !manifest.paths.entries.is_empty()
        && args.native.locations.iter().all(|l| l.host.is_some())
        && args
            .storage
            .options
            .as_ref()
            .is_none_or(|o| !o.route.is_server_copy())
    {
        ensure!(args.route.relay || args.route.coordinate_at == CoordinateAt::Local, "mixed remote pathname copies require --coordinate-at local or --data-via .; callbacks must not silently change the data route");
    }
    let mut controls_args = entry_args(args);
    copy::validate_controls(&mut controls_args)?;
    let metadata = copy::metadata::Policy::new(&controls_args);
    for entry in &manifest.callbacks {
        for (endpoint, location, base) in [
            (
                &entry.src,
                &args.native.locations[0],
                args.native
                    .source_root
                    .as_deref()
                    .or(args.native.source_cwd.as_deref()),
            ),
            (
                &entry.dst,
                args.native.locations.last().unwrap(),
                Some(args.native.locations.last().unwrap().path.as_slice()),
            ),
        ] {
            if location
                .host
                .as_deref()
                .is_some_and(crate::s3::prefix::is_storage)
            {
                if let Some(path) = endpoint.path() {
                    crate::s3::stream::source_key(path, base)?;
                }
            }
        }
        if entry.src.callback() {
            metadata.source(None)?;
        }
        if entry.dst.callback() {
            metadata.output(false)?;
            ensure!(!args.update, "--if-exists=update-if-older requires a named destination; a callback consumer has no destination timestamp");
        }
    }
    Ok(())
}

/// How many files `live` entries hold open beside their S3 connections, if
/// `others` of all do not use storage. A callback has a payload and a completion
/// socket. Streams to and from storage open theirs only once they are among its
/// `objects` in progress. Those can be more where the number of callbacks
/// adapts, but then `admission::capacity` has left enough room.
fn open_files(live: usize, others: usize, objects: usize) -> usize {
    // A callback at each end takes four. A local file takes about six: also
    // those that it is staged in, and its directory.
    const OTHER: usize = 6;
    // While a callback starts, both ends of its pipe and socket are open here.
    const STARTING: usize = 4;
    let others = others.min(live);
    OTHER * others + 2 * (live - others).min(objects) + STARTING
}

#[derive(Default)]
struct Sessions {
    use_mixed_directory: bool,
    object_window: usize,
    prepared: std::sync::Mutex<
        std::collections::HashMap<u64, Result<crate::s3::stream::Prepared, String>>,
    >,
    files: std::collections::HashMap<String, Arc<copy::session::Session>>,
    objects: std::collections::HashMap<String, Arc<crate::s3::stream::Session>>,
}
fn stored(location: &Location) -> bool {
    location
        .host
        .as_deref()
        .is_some_and(crate::s3::prefix::is_storage)
}

fn callback_location<'a>(args: &'a Args, entry: &Entry) -> Option<&'a Location> {
    match (entry.src.path(), entry.dst.path()) {
        (Some(_), _) => args.native.locations.first(),
        (None, Some(_)) => args.native.locations.last(),
        (None, None) => None,
    }
}

fn identity(location: &Location) -> String {
    format!(
        "{:?}:{:?}:{:?}",
        location.user, location.host, location.port
    )
}
impl Sessions {
    async fn prepare(
        &mut self,
        args: &Args,
        manifest: &manifest::Manifest,
        streams: usize,
        live: usize,
        resources: Arc<copy::session::Resources>,
        pipeline: bool,
    ) -> Result<()> {
        let source = &args.native.locations[0];
        let destination = args.native.locations.last().unwrap();
        let sources = manifest.callbacks.iter().any(|e| e.src.path().is_some());
        let destinations = manifest.callbacks.iter().any(|e| e.dst.path().is_some());
        let needed = [(source, sources), (destination, destinations)]
            .into_iter()
            .filter_map(|(location, needed)| needed.then_some(location));
        // Each bucket gets a client with its own connections.
        let buckets: std::collections::HashSet<_> = needed
            .clone()
            .filter(|location| stored(location))
            .map(identity)
            .collect();
        for location in needed {
            let id = identity(location);
            if stored(location) {
                if self.objects.contains_key(&id) {
                    continue;
                }
                let mut entry_args = entry_args(args);
                let mut options = args.storage.options.clone().context("missing S3 options")?;
                options.bucket = crate::s3::prefix::host_bucket(location.host.as_deref().unwrap())
                    .context("S3 location without a bucket")?
                    .1
                    .into();
                entry_args.storage.options = Some(options.clone());
                copy::validate_controls(&mut entry_args)?;
                options = entry_args.storage.options.clone().unwrap();
                let report =
                    copy::report::Report::entry(&entry_args, 0, None, Value::Null, Value::Null);
                let mut controls = Controls::new(&entry_args, report);
                controls.share_bandwidth(resources.bandwidth());
                let mut session = crate::s3::stream::Session::connect(
                    options,
                    &controls,
                    args.streams.concurrency(),
                    streams,
                    crate::s3::stream::connection_room(
                        open_files(
                            live,
                            manifest.callbacks.len() - streams,
                            controls.s3_objects,
                        ),
                        buckets.len(),
                    ),
                    args.storage.authorization.clone(),
                )
                .await?;
                if let Some(other) = self.objects.values().next() {
                    session.share_admission(other);
                } else if pipeline {
                    self.object_window = session.pipeline(args, streams);
                }
                self.objects.insert(id, Arc::new(session));
            } else if let std::collections::hash_map::Entry::Vacant(slot) = self.files.entry(id) {
                let (args, location, resources) =
                    (entry_args(args), location.clone(), resources.clone());
                let session = tokio::task::spawn_blocking(move || {
                    copy::session::Session::connect_shared(&args, &location, resources)
                })
                .await??;
                slot.insert(session);
            }
        }
        if destinations {
            if let Some(session) = self.objects.get(&identity(destination)) {
                session.ensure_replaces_nothing(args)?;
                session
                    .check_container(&destination.path, args.native.target_existence)
                    .await?;
            }
        }
        Ok(())
    }

    /// Return whether the receiver could pin the directory itself.
    fn check_directory(&self, args: &Args, expected: Option<(u64, u64)>) -> Result<bool> {
        let destination = args.native.locations.last().unwrap();
        let session = &self.files[&identity(destination)];
        let existence = args.native.target_existence;
        let response = crate::conn::ok(
            session.call(crate::proto::Request::CheckOperatorDirectory {
                path: destination.path.clone(),
                allow_missing: expected.is_none() && existence != Existence::Existing,
                symlink_policy: if args.follows_native_destination_paths() {
                    crate::proto::OperatorSymlinkPolicy::FollowAll
                } else {
                    crate::proto::OperatorSymlinkPolicy::Refuse
                },
                require_search: false,
            })?,
            "mapping destination container",
        )?;
        let crate::proto::Response::DirectorySelection(anchor) = response else {
            bail!("unexpected destination container response");
        };
        if let Some(expected) = expected {
            ensure!(
                anchor.as_ref().map(|d| (d.dev, d.ino)) == Some(expected),
                "mapping destination directory changed during the copy"
            );
        } else {
            ensure!(
                existence != Existence::New || anchor.is_none(),
                "destination container already exists"
            );
        }
        Ok(anchor.is_some())
    }

    async fn prepare_storage(&self, args: &Args, entries: &[Entry], pipeline: bool) -> Result<()> {
        if args.storage.authorization.is_none() {
            return Ok(());
        }
        // A single unknown-length upload retains its early disconnect,
        // even in a mapping with other producers and consumers.
        let pipeline = pipeline
            && entries
                .iter()
                .filter(|entry| {
                    matches!(entry.src, Endpoint::Callback { size: None })
                        && entry.dst.path().is_some()
                })
                .nth(1)
                .is_some();
        // The signer combines queued requests into exchanges. Bound the
        // number of blocked signers as well as storage requests, and let
        // each preparation record its own failure for stream_result.
        let prepare = stream::iter(entries)
            .map(|entry| async move {
                if entry.src.callback() && entry.dst.callback() {
                    return Ok::<(), anyhow::Error>(());
                }
                let upload = entry.src.callback();
                let location = if upload {
                    args.native.locations.last().unwrap()
                } else {
                    &args.native.locations[0]
                };
                let Some(session) = self.objects.get(&identity(location)) else {
                    return Ok::<(), anyhow::Error>(());
                };
                let path = if upload {
                    entry.dst.path().unwrap()
                } else {
                    entry.src.path().unwrap()
                };
                let base = if upload {
                    Some(location.path.as_slice())
                } else {
                    args.native
                        .source_root
                        .as_deref()
                        .or(args.native.source_cwd.as_deref())
                };
                let key = crate::s3::stream::source_key(path, base)?;
                let controls = entry_controls(args, entry, None);
                let prepared = session
                    .prepare_callback(key, upload, pipeline, &controls)
                    .await
                    .and_then(|p| p.context("missing stream authorization preparation"))
                    .map_err(|e| format!("{e:#}"));
                self.prepared.lock().unwrap().insert(entry.id, prepared);
                Ok(())
            })
            .buffer_unordered(self.object_window.clamp(1, 32));
        tokio::pin!(prepare);
        while let Some(done) = prepare.next().await {
            done?;
        }
        Ok(())
    }

    async fn cleanup_storage(&self, args: &Args) {
        let prepared = std::mem::take(&mut *self.prepared.lock().unwrap());
        let Some(session) = self
            .objects
            .get(&identity(args.native.locations.last().unwrap()))
        else {
            return;
        };
        for (_, prepared) in prepared {
            if let Ok(prepared) = prepared {
                session.abort_prepared(&prepared).await;
            }
        }
    }

    async fn execute(
        &self,
        args: &Args,
        entry: Entry,
        controls: Arc<Controls>,
        payload: Arc<Payload>,
        cancelled: Arc<AtomicBool>,
        budget: Arc<tokio::sync::Semaphore>,
    ) -> Result<()> {
        if entry.src.callback() && entry.dst.callback() {
            if controls.report.only_new {
                controls.report.skip();
                return Ok(());
            }
            if args.dry_run {
                return Ok(());
            }
            let _slot = payload.admit().await;
            let (input, producer) = payload.open(true, cancelled.clone())?;
            let (output, consumer) = payload.open(false, cancelled)?;
            Box::pin(copy::parallel::direct(
                input,
                output,
                Some(producer),
                controls,
                Some(budget),
            ))
            .await?;
            payload.transferred(None)?;
            return copy::fd::await_commit(Some(consumer)).await;
        }
        let upload = entry.src.callback();
        let location = callback_location(args, &entry).unwrap();
        let path = if upload {
            entry.dst.path().unwrap()
        } else {
            entry.src.path().unwrap()
        };
        let base = if upload {
            Some(location.path.as_slice())
        } else {
            args.native
                .source_root
                .as_deref()
                .or(args.native.source_cwd.as_deref())
        };
        let mut location = location.clone();
        let in_mapping =
            upload && (payload.batched() || self.use_mixed_directory) && !stored(&location);
        location.path = if in_mapping || (!upload && args.native.source_root.is_some()) {
            path.to_vec()
        } else {
            join(base.unwrap_or(b"."), path)
        };
        if let Some(session) = self.objects.get(&identity(&location)) {
            let _ended = session.ends();
            let key = crate::s3::stream::source_key(path, base)?;
            let prepared = self
                .prepared
                .lock()
                .unwrap()
                .remove(&entry.id)
                .transpose()
                .map_err(anyhow::Error::msg)?;
            // Signing requests and parsing replies for all the ready
            // entries on this one task can leave the other runtime
            // workers idle. The caller still awaits each task, including
            // cleanup after cancellation.
            if payload.pipelined() {
                let session = session.clone();
                return tokio::spawn(async move {
                    session
                        .callback(key, upload, controls, payload, cancelled, prepared)
                        .await
                })
                .await?;
            }

            return Box::pin(session.callback(key, upload, controls, payload, cancelled, prepared))
                .await;
        }
        let session = self.files[&identity(&location)].clone();
        let plan = copy::Plan {
            source: upload.then_some(copy::fd::Source::Descriptor(-1)),
            as_fd: None,
            commit_fd: None,
            location: Some(location),
            key: None,
            follow: if upload {
                args.follows_native_destination_paths()
            } else {
                args.follows_native_source_paths()
            },
            root: (!upload).then(|| args.native.source_root.clone()).flatten(),
            placement: copy::StreamPlacement {
                in_mapping,
                existence: if in_mapping {
                    args.native.target_existence
                } else {
                    Existence::Any
                },
                ..Default::default()
            },
        };
        if payload.batched() {
            return Box::pin(copy::batch::execute(
                session, plan, controls, cancelled, payload,
            ))
            .await;
        }
        Box::pin(copy::parallel::execute(
            session,
            plan,
            controls,
            cancelled,
            None,
            None,
            None,
            None,
            Some(payload),
        ))
        .await
    }
}
fn join(base: &[u8], path: &[u8]) -> Vec<u8> {
    if base.is_empty() || base == b"." {
        return path.to_vec();
    }
    let mut result = base.to_vec();
    if !result.ends_with(b"/") {
        result.push(b'/');
    }
    result.extend_from_slice(path);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replacement_for_the_pathname_directory_cannot_receive_callbacks() {
        use std::{fs, os::unix::fs::MetadataExt};
        let tmp = crate::test_support::tempdir().unwrap();
        let path = tmp.path().join("new");
        let args = Args::parse_args(&[
            "cp".into(),
            "source".into(),
            "--into-new".into(),
            path.clone().into_os_string(),
        ])
        .unwrap();
        let destination = args.native.locations.last().unwrap();
        let mut sessions = Sessions::default();
        sessions.files.insert(
            identity(destination),
            copy::session::Session::connect(&args, destination).unwrap(),
        );
        fs::create_dir(&path).unwrap();
        let original = fs::metadata(&path).unwrap();
        let expected = Some((original.dev(), original.ino()));
        sessions.check_directory(&args, expected).unwrap();
        fs::rename(&path, tmp.path().join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(sessions.check_directory(&args, expected).is_err());
    }

    #[test]
    fn only_streams_in_progress_hold_files_and_other_entries_hold_more() {
        assert_eq!(open_files(16, 0, 32), 2 * 16 + 4);
        // More streams than objects wait for their turn without open files.
        assert_eq!(open_files(64, 0, 32), 2 * 32 + 4);
        assert_eq!(open_files(32, 0, 8), 2 * 8 + 4);
        assert_eq!(open_files(16, 8, 32), 6 * 8 + 2 * 8 + 4);
        assert_eq!(open_files(16, 100, 32), 6 * 16 + 4);
    }
}
