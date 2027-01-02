//! Raw S3 streams with shared client/admission and entry-scoped completion.
//! Regular-file descriptors use the same object metadata as pathname copies.
mod authorization;
mod window;
pub(crate) use super::tuning::connection_room;
use super::{
    checksum::Algorithm,
    client,
    copy_id::{self, Whose},
    file_body, multipart,
    source_version::SourceVersion,
    transfer::{because, could_not, not_new},
    tuning, Options,
};
use crate::descriptor_copy::batch::BYTES as SHORT;
use crate::descriptor_copy::fd::{Descriptor, Source};
use anyhow::{bail, Context, Result};
pub(crate) use authorization::request as authorization_request;
pub(crate) use authorization::Prepared;
use aws_sdk_s3::{
    operation::head_object::HeadObjectOutput, primitives::ByteStream, types::CompletedPart, Client,
};
use bytes::Bytes;
use futures_util::{
    future::{Fuse, FusedFuture},
    stream::FuturesUnordered,
    FutureExt, StreamExt, TryFutureExt, TryStreamExt,
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
pub(crate) use window::{most_parts, part_size};
use window::{Room, Share, Window};

/// One client/discovery context and shared part/request admission for the
/// lifetime of a batch. Entry failures do not cancel this client's other jobs.
pub(crate) struct Session {
    client: Client,
    options: Options,
    authorization: Option<Arc<super::authorization::Authorization>>,
    // Interrupt all entries without waking thousands of timers. Keep
    // the HTTP client alive for each entry's multipart cleanup.
    interrupt: tokio::sync::watch::Sender<bool>,
    cancellation: Arc<super::cancel::Cancellation>,
    window: Arc<Window>,
    objects: Arc<tokio::sync::Semaphore>,
    bandwidth: Option<Arc<crate::bwlimit::BandwidthLimit>>,
    /// The destination rejected an upload without a checksum; send Content-MD5.
    content_md5: std::sync::atomic::AtomicBool,
    source_version: SourceVersion,
    /// The callbacks of a mapping write to a directory that must be new. There was
    /// none when syq looked, so what is in it now is someone else's.
    container_is_new: AtomicBool,
}
impl Session {
    /// `streams` can run at once, of so many `in_all`. There is room for so
    /// many `connections`, one for each request.
    pub(crate) async fn connect(
        mut options: Options,
        controls: &crate::descriptor_copy::controls::Controls,
        streams: usize,
        in_all: usize,
        connections: usize,
        authorization: Option<Arc<super::authorization::Authorization>>,
    ) -> Result<Self> {
        super::stall::watch(controls.quiet());
        let setup = super::diagnostics::start();
        let cancellation = Arc::new(super::cancel::Cancellation::default());
        let streams = streams.min(controls.s3_objects);
        options.short_of_memory = window::short_of_memory(streams);
        let control = Arc::<tuning::ControlSamples>::default();
        let (client, _, _) = client::connect_authorized(
            &mut options,
            control.clone(),
            cancellation.clone(),
            authorization.clone(),
            // A failing request ends its stream, so nothing waits for this. But
            // with it, the client tells the request limit of refusals.
            Some(Arc::default()),
        )
        .await?;
        let content_md5 = super::checksum::plain_http(options.endpoint.as_deref());
        // Requests through a helper share its connection. The others each need
        // one of their own. A number that the user set, of requests or of parts
        // for each object, can use all files that may be open.
        let ceiling = if options.gateway.is_some() || controls.s3_requests.is_some() {
            controls.s3_request_limit
        } else {
            let mut room = connections;
            if !options.automatic_concurrency {
                room = room.max(options.concurrency);
            }
            Some(room.min(controls.s3_request_limit.unwrap_or(usize::MAX)))
        };
        super::diagnostics::elapsed(setup, "client_setup", 0);
        let bandwidth = controls.bandwidth();
        // Shared across entries instead of multiplying it by the number of
        // concurrent producers.
        let window = Window::new(&options, streams, in_all, controls.s3_requests, ceiling);
        if options.retries > 0 && bandwidth.is_none() && !options.paced_link() {
            window.follow(control);
        }
        Ok(Self {
            source_version: SourceVersion::new(&options, authorization.is_some()),
            client,
            authorization,
            window: Arc::new(window),
            objects: Arc::new(tokio::sync::Semaphore::new(controls.s3_objects)),
            options,
            interrupt: tokio::sync::watch::Sender::new(false),
            cancellation,
            bandwidth,
            content_md5: content_md5.into(),
            container_is_new: AtomicBool::new(false),
        })
    }
    pub(crate) fn share_admission(&mut self, other: &Self) {
        self.window = other.window.clone();
        self.objects = other.objects.clone();
    }
    /// A short callback need not tie up a producer while waiting for a PUT,
    /// or a consumer while GET is in flight. Use the same descriptor check
    /// and request controller as small files. Large streams still share the
    /// original part memory window and the callback limit.
    pub(crate) fn pipeline(&mut self, args: &crate::cli::Args, entries: usize) -> usize {
        // Optional read-ahead must not require more descriptors than an
        // ordinary callback session can use.
        let capacity = super::tuning::small_object_capacity(SHORT as u64).unwrap_or_else(|_| {
            args.streams
                .concurrency()
                .min(self.objects.available_permits())
        });
        let objects = args
            .transfer
            .tuning_options
            .and_then(|t| t.s3_object_workers)
            .unwrap_or(capacity)
            .min(
                args.transfer
                    .resource_limits
                    .as_ref()
                    .and_then(|l| l.s3_object_workers)
                    .unwrap_or(usize::MAX),
            )
            .min(capacity)
            .min(entries);
        self.objects = Arc::new(tokio::sync::Semaphore::new(objects));
        let connections = self.options.gateway.as_ref().map(|path| path.capacity);
        self.window
            .requests
            .configure_callbacks(objects, connections);
        objects
    }

    /// One group in flight and one preparing uploads or delivering
    /// completed downloads. Follow the request controller as it grows
    /// and backs off instead of opening the whole object window at once.
    pub(crate) fn queued(&self) -> usize {
        self.window.requests.room().saturating_mul(2)
    }

    pub(crate) fn interrupt(&self) {
        self.interrupt.send_replace(true);
    }

    /// One of the streams `in_all` has ended once this is dropped.
    pub(crate) fn ends(&self) -> impl Drop + use<> {
        window::Ends(self.window.clone())
    }
    /// The callbacks of a mapping to this destination don't know of its placement.
    pub(crate) fn ensure_replaces_nothing(&self, args: &crate::cli::Args) -> Result<()> {
        self.options
            .ensure_replaces_nothing(args.copy_policy.if_exists, args.native.target_existence)
    }
    pub(crate) async fn check_container(
        &self,
        path: &[u8],
        existence: crate::cli::Existence,
    ) -> Result<()> {
        if existence == crate::cli::Existence::Any {
            return Ok(());
        }
        let key = super::local::key_path(path)?;
        let new = existence == crate::cli::Existence::New;
        let fits = if new {
            let requests = &self.window.requests;
            !client::target_exists(&self.client, requests, &self.options.bucket, &key).await?
        } else {
            let prefix = if key.is_empty() {
                key
            } else {
                format!("{key}/")
            };
            let children = client::prefix_exists(&self.client, &self.options.bucket, &prefix);
            self.window.request(children).await?
        };
        anyhow::ensure!(fits, "S3 destination container existence condition failed");
        self.container_is_new.store(new, Relaxed);
        Ok(())
    }
    pub(crate) async fn callback(
        &self,
        key: String,
        upload: bool,
        controls: Arc<crate::descriptor_copy::controls::Controls>,
        payload: Arc<crate::stream_mapping::Payload>,
        cancelled: Arc<AtomicBool>,
        prepared: Option<Prepared>,
    ) -> Result<()> {
        let mut options = self.options.clone();
        options.route = if upload {
            super::Route::Upload
        } else {
            super::Route::Download
        };
        let plan = Plan {
            session: self,
            controls: &controls,
            options,
            target: key.clone(),
            key,
            placement: Default::default(),
            source_meta: None,
        };
        Box::pin(execute(
            &plan,
            None,
            None,
            None,
            cancelled,
            Some(&payload),
            prepared,
        ))
        .await
    }
    fn upload_request<'a>(
        &'a self,
        key: &'a str,
        part: Option<i32>,
        algorithm: Algorithm,
        checksum: Option<&'a str>,
        slot: &'a tuning::Permit,
    ) -> super::upload_send::Upload<'a> {
        super::upload_send::Upload {
            key,
            part,
            algorithm,
            checksum,
            retries: self.options.retries,
            others_follow: false,
            content_md5: &self.content_md5,
            // A stream is one object; a failing request already ends it.
            outage: None,
            parts: None,
            slot: Some(slot),
            cancel: None,
        }
    }
    /// The checksum to send with a body, before that takes a slot: also its MD5
    /// where the destination has asked for one.
    async fn checksum(&self, algorithm: Algorithm, body: &Bytes) -> Result<Option<String>> {
        let md5 = algorithm == Algorithm::None && self.content_md5.load(Relaxed);
        digest(if md5 { Algorithm::Md5 } else { algorithm }, body).await
    }
    async fn pace(&self, length: u64) {
        if let Some(limit) = &self.bandwidth {
            if length != 0 {
                tokio::time::sleep_until(limit.reserve(std::time::Instant::now(), length).into())
                    .await;
            }
        }
    }
    /// The producer has been waited for `since` then, or else from now on.
    async fn read(
        input: Descriptor,
        share: &Share,
        size: u64,
        since: Option<std::time::Instant>,
    ) -> Result<(Descriptor, Bytes)> {
        // Reserve before reading, so concurrent producers cannot each retain a
        // separate full multipart window. The permit travels with the bytes.
        let room = share.room(size).await?;
        let size = usize::try_from(size)?;
        let since = since.or_else(super::diagnostics::start);
        let (input, bytes) = input.read_chunk_reusing(size, room.buffer()?).await?;
        super::diagnostics::elapsed(since, "stream_read", bytes.len() as u64);
        Ok((input, room.fill(bytes)))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

struct Plan<'a> {
    session: &'a Session,
    controls: &'a crate::descriptor_copy::controls::Controls,
    options: Options,
    key: String,
    placement: crate::descriptor_copy::StreamPlacement,
    target: String,
    source_meta: Option<crate::proto::Meta>,
}
pub(crate) fn run(
    args: &crate::cli::Args,
    key: String,
    source: Option<Source>,
    as_fd: Option<i32>,
    commit_fd: Option<i32>,
    placement: crate::descriptor_copy::StreamPlacement,
    controls: &crate::descriptor_copy::controls::Controls,
) -> Result<i32> {
    let options = args.storage.options.clone().unwrap();
    let target = key.clone();
    let key = match &placement.name {
        Some(name) => super::local::join(
            key.trim_end_matches('/'),
            std::str::from_utf8(name).context("S3 keys must be UTF-8")?,
        ),
        None => key,
    };
    let cancelled = Arc::new(AtomicBool::new(false));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let mut signals = crate::process::signals::interrupt_and_terminate()?;
        let (sigint, term) = &mut *signals;
        let interrupt = async {
            tokio::select! { _ = sigint.recv() => { }, _ = term.recv() => {} };
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(interrupt);
        let commit = commit_fd
            .map(|n| Descriptor::open(n, true, cancelled.clone()))
            .transpose()?;
        // Protect caller-owned FDs before connecting. Defer opening a named
        // FIFO until the destination conditions have been checked.
        let descriptor = match &source {
            Some(Source::Descriptor(number)) => {
                Some(Descriptor::open(*number, true, cancelled.clone())?)
            }
            Some(Source::Pipe { .. }) => None,
            None => Some(Descriptor::open(as_fd.unwrap(), false, cancelled.clone())?),
        };
        let source_meta = descriptor.as_ref().and_then(Descriptor::metadata);
        if options.route == crate::s3::Route::Upload {
            controls.metadata.source(source_meta.clone())?;
            if let Some(size) = descriptor
                .as_ref()
                .map(Descriptor::remaining_len)
                .transpose()?
                .flatten()
            {
                controls.set_size(size);
            }
        }
        if options.route == crate::s3::Route::Download {
            controls
                .metadata
                .output(descriptor.as_ref().and_then(Descriptor::metadata).is_some())?;
        }
        let authorization = tokio::select! {
            value = authorization::connect(args, &options, &target, placement.existence) => value?,
            value = &mut interrupt => { value?; bail!("stream cancelled"); }
        };
        let session = tokio::select! {
            value = Session::connect(options, controls, 1, 1, connection_room(0, 1), authorization.clone()) => value?,
            value = &mut interrupt => { value?; bail!("stream cancelled"); }
        };
        let plan = Plan {
            session: &session,
            controls,
            options: session.options.clone(),
            key,
            placement,
            target,
            source_meta,
        };
        let size = descriptor
            .as_ref()
            .map(Descriptor::remaining_len)
            .transpose()?
            .flatten();
        let prepared = session.prepare(&plan, size, false).await?;
        if let Some(authorization) = authorization {
            if let Err(error) = authorization.finish().await {
                if let Some(prepared) = &prepared {
                    session.abort_prepared(prepared).await;
                }
                return Err(error);
            }
        }
        let operation = execute(
            &plan,
            source,
            descriptor,
            commit,
            cancelled.clone(),
            None,
            prepared,
        );
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => result,
            result = &mut interrupt => {
                result?;
                cancelled.store(true, Relaxed);
                session.interrupt();
                operation.await
            }
        }
    });
    cancelled.store(true, Relaxed);
    // A quiet inherited pipe can keep a blocking worker alive indefinitely.
    // This entry point is CLI-only: main exits immediately after reporting the
    // result. Finish multipart cleanup above, then let process exit stop I/O.
    runtime.shutdown_background();
    super::diagnostics::finish();
    result.map(|()| 0)
}

async fn execute(
    plan: &Plan<'_>,
    source: Option<Source>,
    descriptor: Option<Descriptor>,
    mut commit: Option<Descriptor>,
    cancelled: Arc<AtomicBool>,
    callback: Option<&Arc<crate::stream_mapping::Payload>>,
    prepared: Option<Prepared>,
) -> Result<()> {
    let mut retirements: Vec<_> = descriptor
        .iter()
        .chain(commit.iter())
        .filter_map(Descriptor::retirement)
        .collect();
    let _cancel = crate::descriptor_copy::fd::CancelOnDrop(cancelled.clone());
    let client = &plan.session.client;
    let controls = plan.controls;
    // What signs for an upload that may need more signatures.
    let mut signer = match &prepared {
        Some(Prepared::Upload { unmeasured, id, .. })
            if *unmeasured || authorization::is_temporary(id) =>
        {
            plan.session.authorization.as_ref()
        }
        _ => None,
    };
    let mut upload_id = match &prepared {
        Some(Prepared::Upload { id, .. }) => id.clone(),
        _ => None,
    };
    let mut metadata_update = match &prepared {
        Some(Prepared::Upload {
            metadata_update, ..
        }) => metadata_update.clone(),
        _ => None,
    };
    let mut _object = None;
    let result = {
        let operation = async {
            _object = Some(plan.session.objects.acquire().await?);
            if matches!(prepared, Some(Prepared::Skipped)) {
                controls.report.skip();
                return Ok(());
            }
            if matches!(prepared, Some(Prepared::Preview)) {
                return Ok(());
            }
            if plan.options.route == crate::s3::Route::Upload {
                if prepared.is_none() {
                    check_placement(client, plan).await?;
                }
                if controls.report.skipped() || controls.report.dry_run {
                    return Ok(());
                }
                controls.report.ready();
            }
            if plan.options.route == crate::s3::Route::Download {
                return download(
                    client,
                    plan,
                    descriptor,
                    callback,
                    cancelled.clone(),
                    &mut retirements,
                    match prepared {
                        Some(Prepared::Download(head)) => Some(*head),
                        _ => None,
                    },
                )
                .await;
            }
            let slot = match callback {
                Some(callback) => callback.admit().await,
                None => None,
            };
            let mut share = plan.session.window.enter();
            let part = plan.options.part_size;
            // Read past a promised length to detect a producer that
            // keeps writing. Only a full part can require a second read.
            let first_room = controls.expected.size.map_or(part, |size| {
                window::buffer_size(part, size.saturating_add(1))
            });
            if callback.is_some()
                && (slot.is_none()
                    || controls
                        .expected
                        .size
                        .is_none_or(|size| size > SHORT as u64))
            {
                share.reserve(first_room).await?;
            }
            let since = super::diagnostics::start();
            let input = match (descriptor, callback) {
                (Some(descriptor), _) => Body::Stream(descriptor),
                (None, Some(callback)) => {
                    let inline = if can_probe(plan) {
                        callback.produce(&cancelled).await?
                    } else {
                        None
                    };
                    if let Some(data) = inline {
                        Body::Inline(data)
                    } else {
                        let (descriptor, acknowledge) = callback.open(true, cancelled.clone())?;
                        retirements.extend(descriptor.retirement());
                        retirements.extend(acknowledge.retirement());
                        commit = Some(acknowledge);
                        Body::Stream(descriptor)
                    }
                }
                (None, None) => {
                    let descriptor = source
                        .context("missing stream input")?
                        .open(cancelled.clone())
                        .await?;
                    if let Some(retired) = descriptor.retirement() {
                        retirements.push(retired);
                    }
                    Body::Stream(descriptor)
                }
            };
            upload(
                client,
                plan,
                Input {
                    body: input,
                    commit,
                    slot,
                    share,
                    first_room,
                    since,
                },
                &mut upload_id,
                prepared,
                &mut metadata_update,
                &mut signer,
            )
            .await
        };
        let mut interrupt = plan.session.interrupt.subscribe();
        tokio::select! {
            biased;
            _ = interrupt.wait_for(|stop| *stop) => Err(anyhow::anyhow!("stream cancelled")),
            result = operation => result,
        }
    };
    if result.is_err() {
        cancelled.store(true, Relaxed);
        if let Some(id) = upload_id {
            let abort = async {
                // It could wait long behind other streams' requests that the
                // service refuses. Then it goes without a slot.
                let slot = plan.session.window.requests.acquire();
                let slot = tokio::time::timeout(Duration::from_secs(2), slot).await;
                let abort =
                    super::cancel::abort_upload(client, &plan.options.bucket, &plan.key, &id);
                match slot {
                    Ok(slot) => slot.run(abort).await,
                    Err(_) => abort.await,
                }
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), abort).await,
                Ok(Ok(_))
            ) {
                crate::output::diagnostic!("syq cp: could not confirm multipart cleanup; inspect incomplete uploads for this object");
            }
        }
    }
    if let Some(update) = metadata_update {
        update.abort(client, &plan.options.bucket).await;
    }
    // A terminal rejection (even before the first part arrived) does not
    // keep the signer attached for the remaining entries. Cleanup that can
    // still require a signature must come first.
    if let Some(signer) = signer.take() {
        signer.let_go().await;
    }
    for retired in retirements {
        retired.wait().await;
    }
    result
}

/// With a source base, keys use ordinary cp's relative path semantics.
/// Without one, preserve literal raw-object key spellings.
pub(crate) fn source_key(path: &[u8], base: Option<&[u8]>) -> Result<String> {
    match base {
        Some(base) => Ok(super::local::join(
            &super::local::key_path(base)?,
            &super::local::key_path(path)?,
        )),
        None => Ok(std::str::from_utf8(path)
            .context("S3 key must be UTF-8")?
            .to_owned()),
    }
}

async fn check_placement(client: &Client, plan: &Plan<'_>) -> Result<()> {
    use crate::cli::Existence;
    // Only the write may find what someone else has put there since.
    if plan.session.container_is_new.load(Relaxed) {
        return Ok(());
    }
    let existence = plan.placement.existence;
    let report = &plan.controls.report;
    let kept = report.only_new.then_some(crate::cli::IfExists::Keep);
    plan.options
        .ensure_replaces_nothing(kept.or(plan.controls.metadata.if_exists), existence)?;
    let policy = report.only_new || report.only_existing;
    let inspect_placement = existence != Existence::Any || policy;
    let reject_existing = plan.controls.metadata.if_exists == Some(crate::cli::IfExists::Error);
    if !inspect_placement && !plan.controls.metadata.skip_newer && !reject_existing {
        return Ok(());
    }
    let window = &plan.session.window;
    // Match ordinary S3 cp: a new target must have neither an exact object
    // nor descendants; an existing container needs at least one prefixed key.
    // Existence checks do not need to decode object metadata.
    // Timestamp selection alone needs only the exact destination's HEAD.
    // An S3 key and a prefix with the same spelling can coexist.
    let container = inspect_placement && plan.placement.name.is_some();
    let target = if container {
        plan.target.trim_end_matches('/')
    } else {
        &plan.key
    };
    if existence == Existence::New {
        let (requests, bucket) = (&window.requests, &plan.options.bucket);
        let exists = client::target_exists(client, requests, bucket, target).await?;
        anyhow::ensure!(!exists, "S3 destination existence condition failed");
        return Ok(());
    }
    let exact_head = if target.is_empty() {
        None
    } else {
        let head = client::head_output(client, &plan.options.bucket, target, None);
        let head = window.request(head).await;
        if inspect_placement || plan.controls.metadata.skip_newer {
            head?
        } else {
            // This optional preflight avoids reading and uploading a rejected
            // stream. Write-only credentials can still use conditional writes:
            // a failed HEAD is not proof of absence, and publication below
            // always retains If-None-Match for this policy.
            head.unwrap_or(None)
        }
    };
    let exact = exact_head.is_some();
    let mut final_head = if container { None } else { exact_head };
    if inspect_placement {
        let prefix = if target.is_empty() {
            String::new()
        } else {
            format!("{target}/")
        };
        let present = (!(existence == Existence::Existing && container) && exact)
            || window
                .request(client::prefix_exists(client, &plan.options.bucket, &prefix))
                .await?;
        anyhow::ensure!(
            existence != Existence::Existing || present,
            "S3 destination existence condition failed"
        );
        if policy {
            let final_present = if container {
                let head = client::head_output(client, &plan.options.bucket, &plan.key, None);
                final_head = window.request(head).await?;
                let prefix = format!("{}/", plan.key.trim_end_matches('/'));
                final_head.is_some()
                    || window
                        .request(client::prefix_exists(client, &plan.options.bucket, &prefix))
                        .await?
            } else {
                present
            };
            if (report.only_new && final_present) || (report.only_existing && !final_present) {
                report.skip();
                return Ok(());
            }
        }
        if !container && present && !exact {
            bail!("S3 destination is a prefix, not an object");
        }
    }
    if container && !policy && (plan.controls.metadata.skip_newer || reject_existing) {
        let head = client::head_output(client, &plan.options.bucket, &plan.key, None);
        let head = window.request(head).await;
        final_head = if plan.controls.metadata.skip_newer {
            head?
        } else {
            head.unwrap_or(None)
        };
    }
    anyhow::ensure!(
        !reject_existing || final_head.is_none(),
        "destination already exists: {} (--if-exists=error)",
        plan.key
    );
    if plan.controls.metadata.skip_newer {
        // Match pathname S3 copies: only a strictly newer destination is protected.
        if let Some(head) = final_head {
            let stored = client::Metadata::decode(head.metadata())?;
            let mtime = stored.map_or_else(
                || (head.last_modified().map_or(0, |t| t.secs()), 0),
                |m| (m.mtime, m.nsec),
            );
            let source = plan
                .source_meta
                .as_ref()
                .context("missing source timestamp")?;
            if mtime > (source.mtime, source.mtime_nsec) {
                report.skip();
            }
        }
    }
    Ok(())
}

/// `--if-exists=error-if-different` compares an existing object with the
/// uploaded parts after the stream's bytes are gone, so keep a digest of each.
fn comparison_digest(plan: &Plan<'_>, data: &[u8]) -> Option<String> {
    let policy = plan.controls.metadata.if_exists;
    let compares = policy == Some(crate::cli::IfExists::ErrorIfDifferent) && !is_new(plan);
    compares.then(|| {
        crate::hashing::Digest::hash_bytes(crate::hashing::HashAlgorithm::Blake3, data).value
    })
}

fn upload_metadata(plan: &Plan<'_>) -> Option<HashMap<String, String>> {
    let controls = plan.controls;
    plan.source_meta
        .clone()
        .or_else(|| {
            controls.metadata.overrides.map(|_| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                crate::proto::Meta {
                    inode_metadata: None,
                    mode: 0o666 & !crate::fsops::process_umask(),
                    uid: unsafe { libc::geteuid() },
                    gid: unsafe { libc::getegid() },
                    mtime: now.as_secs() as i64,
                    mtime_nsec: now.subsec_nanos(),
                }
            })
        })
        .map(|mut m| {
            if let Some(overrides) = controls.metadata.overrides {
                overrides.apply(&mut m);
            }
            client::Metadata {
                kind: client::ObjectKind::File,
                mode: m.mode,
                uid: m.uid,
                gid: m.gid,
                mtime: m.mtime,
                nsec: m.mtime_nsec,
                hash: None,
                hash_algorithm: Default::default(),
            }
            .encode()
        })
}

enum Body {
    Inline(Bytes),
    Stream(Descriptor),
}

// A short prefix is conclusive only if it cannot be a full multipart part.
fn can_probe(plan: &Plan<'_>) -> bool {
    plan.options.part_size > SHORT as u64
        && plan
            .controls
            .expected
            .size
            .is_none_or(|length| length <= SHORT as u64)
}

struct Input {
    body: Body,
    commit: Option<Descriptor>,
    slot: Option<crate::stream_mapping::Slot>,
    share: Share,
    first_room: u64,
    /// For diagnostics: when syq began to wait for the producer.
    since: Option<std::time::Instant>,
}

impl Body {
    // Avoid allocating a multipart buffer for each tiny object. A long
    // stream continues from the same pipe, including the bytes read here.
    async fn first(
        self,
        plan: &Plan<'_>,
        batched: bool,
        share: &Share,
        room: u64,
        since: Option<std::time::Instant>,
    ) -> Result<(Option<Descriptor>, Bytes)> {
        let read = |data: &Bytes| {
            super::diagnostics::elapsed(since, "stream_read", data.len() as u64);
        };
        let mut input = match self {
            Body::Inline(data) => {
                read(&data);
                return Ok((None, data));
            }
            Body::Stream(input) => input,
        };
        if batched && can_probe(plan) {
            let (mut stream, prefix) = input.read_chunk(SHORT + 1).await?;
            // A declared short input that overflows must fail the size
            // check without waiting for unreserved multipart memory.
            if prefix.len() <= SHORT || plan.controls.expected.size.is_some() {
                read(&prefix);
                return Ok((Some(stream), prefix));
            }
            stream.prepend(prefix);
            input = stream;
        }
        let (input, first) = Session::read(input, share, room, since).await?;
        Ok((Some(input), first))
    }
}

async fn upload(
    client: &Client,
    plan: &Plan<'_>,
    input: Input,
    upload_id: &mut Option<String>,
    prepared: Option<Prepared>,
    metadata_update: &mut Option<Box<super::metadata_copy::Prepared>>,
    signer: &mut Option<&Arc<super::authorization::Authorization>>,
) -> Result<()> {
    let controls = plan.controls;
    let options = &plan.options;
    let metadata = match prepared {
        Some(Prepared::Upload { metadata, .. }) => metadata,
        _ => upload_metadata(plan),
    };

    let size = usize::try_from(options.part_size)?;
    // An offline stream's bytes are unknown when signing. Content-MD5 can
    // remain an unsigned request header and still checks each provider upload.
    let algorithm = if plan.session.authorization.is_some() {
        Algorithm::Md5
    } else {
        Algorithm::None
    };
    let mut check = controls.expected.start();
    let Input {
        body,
        commit,
        slot,
        share,
        first_room,
        since,
    } = input;
    let batched = slot.is_some();
    let (input, first) = body.first(plan, batched, &share, first_room, since).await?;
    check.add(&first)?;
    if signer.is_some() && upload_id.is_none() && first.len() == size {
        plan.session
            .prepare_remaining_parts(plan, &metadata, upload_id)
            .await?;
    }
    if !authorization::is_temporary(upload_id) {
        if let Some(signer) = signer.take() {
            signer.let_go().await;
        }
    }
    if first.len() < size {
        drop(share);
        let length = check.finish()?;
        let _all_read = plan.session.window.all_read();
        if let Some(id) = upload_id.as_ref() {
            plan.session.abort(&plan.key, id).await?;
            *upload_id = None;
        }
        // What is left to send has its signature.
        if let Some(signer) = signer.take() {
            signer.let_go().await;
        }
        crate::descriptor_copy::fd::await_commit(commit).await?;
        drop(input);
        drop(slot);
        plan.session.pace(length).await;
        let checksum = plan.session.checksum(algorithm, &first).await?;
        let comparison = comparison_digest(plan, &first);
        let (mut request, socket) = plan.session.window.data_request(length).await;
        let unsure = super::upload_send::Unsure::default();
        let marks = must_create(plan) && plan.session.authorization.is_none();
        let own = marks.then(copy_id::random).flatten();
        let mut fields = metadata.clone();
        if own.is_some() {
            copy_id::mark(fields.get_or_insert_default(), own.as_deref());
        }
        let published = plan
            .session
            .upload_request(&plan.key, None, algorithm, checksum.as_deref(), &request)
            .send(
                async { Ok(digest(Algorithm::Md5, &first).await?.unwrap()) },
                |content_md5| {
                    let fields = fields.clone();
                    let (checksum, unsure) = (&checksum, &unsure);
                    let body = ByteStream::new(file_body::part(&first));
                    async move {
                        let put = client
                            .put_object()
                            .set_metadata(fields)
                            .bucket(&options.bucket)
                            .key(&plan.key)
                            .set_checksum_sha256(
                                algorithm.header(Algorithm::Sha256, checksum.as_deref()),
                            )
                            .set_content_md5(content_md5)
                            .set_if_none_match(must_be_new(plan).then(|| "*".into()))
                            .body(body)
                            .customize()
                            .config_override(client::upload_config())
                            .disable_payload_signing()
                            .send();
                        Ok(unsure.follow(client::callback_request(batched, put)).await)
                    }
                },
            )
            .await?;
        if published.is_ok() {
            request.completed(length);
        }
        drop((request, socket));
        if let Err(error) = published {
            let refused = must_be_new(plan) && tuning::fails_condition(&error);
            if refused && compares(plan) {
                // Only a conditional conflict needs the comparison and
                // possible metadata rewrite. Keep that state out of the
                // future for every pending request.
                Box::pin(accept_existing(
                    client,
                    plan,
                    &[(comparison, length)],
                    metadata.as_ref(),
                    metadata_update,
                ))
                .await?;
            } else {
                let error = anyhow::Error::new(error.into_service_error()).context("upload object");
                if !refused {
                    return Err(error);
                }
                created(client, plan, (own.as_deref(), length), unsure.any(), error).await?;
            }
        }
        controls.add_bytes(length);
        return Ok(());
    }
    let mut input = input.context("missing multipart input")?;
    if let Some(signer) = signer {
        signer.ask_to_stay();
    }
    let id = if let Some(id) = upload_id.as_ref() {
        id.clone()
    } else {
        let new = multipart::New::of(options, &plan.key, must_be_new(plan))?;
        let create = client
            .create_multipart_upload()
            .set_metadata(metadata.clone())
            .bucket(&options.bucket)
            .key(&new.key)
            .set_checksum_algorithm(
                algorithm
                    .is_sha256()
                    .then_some(aws_sdk_s3::types::ChecksumAlgorithm::Sha256),
            )
            .send();
        let created = (plan.session.window.request(create))
            .await
            .map_err(|e| e.into_service_error())
            .context("create multipart upload")?;
        new.id(created.upload_id().context("S3 omitted upload ID")?)
    };
    *upload_id = Some(id.clone());
    let mut pending = FuturesUnordered::new();
    let mut completed = Vec::new();
    let mut number = 1;
    let mut data = first;
    loop {
        if number > 10_000 {
            bail!("stream exceeds 10,000 multipart parts; rerun with a larger --performance-tuning s3-part-size=SIZE");
        }
        let last = data.len() < size;
        let bytes = data.len() as u64;
        let part = upload_part(client, plan, &id, number, data, algorithm, false);
        pending.push(share.send(bytes, part));
        number += 1;
        if last {
            break;
        }
        while !share.may_read(pending.len()) {
            completed.push(pending.try_next().await?.unwrap());
        }
        // Poll network futures while reading a possibly slow producer.
        let read = Session::read(input, &share, options.part_size, None);
        tokio::pin!(read);
        let next = loop {
            tokio::select! {
                next = &mut read => break next?,
                part = pending.try_next(), if !pending.is_empty() => { completed.push(part?.unwrap()); }
            }
        };
        input = next.0;
        data = next.1;
        check.add(&data)?;
        if data.is_empty() {
            drop(data);
            break;
        }
    }
    // EOF ends our use of the payload descriptor. The last parts, the
    // producer's commit and publication can each take much longer.
    drop(input);
    let _all_read = plan.session.window.all_read();
    while let Some(part) = pending.try_next().await? {
        completed.push(part);
    }
    drop(share);
    check.finish()?;
    completed.sort_by_key(|sent| sent.part.part_number());
    crate::descriptor_copy::fd::await_commit(commit).await?;
    drop(slot);
    let mut resends = 2;
    let (published, doubt) = loop {
        let doubt = must_be_new(plan).then(multipart::Doubt::default);
        let publish = multipart::complete(
            client,
            options,
            plan.session.authorization.as_ref(),
            &plan.key,
            &id,
            completed.iter().map(|sent| sent.part.clone()).collect(),
            doubt.as_ref(),
        );
        let published = plan.session.window.request(publish).await;
        let doubtful = completed.iter_mut().filter(|sent| sent.twice.is_some());
        let again: FuturesUnordered<_> = doubtful
            .filter(|_| resends > 0 && multipart::lacks_a_part(&published))
            .map(|sent| async {
                let (number, data) = (sent.part.part_number(), sent.twice.clone());
                let (number, data) = (number.unwrap(), data.unwrap());
                *sent = upload_part(client, plan, &id, number, data, algorithm, true).await?;
                anyhow::Ok(())
            })
            .collect();
        if again.is_empty() {
            break (published, doubt);
        }
        resends -= 1;
        again.try_collect::<()>().await.context(MAY_BE_COMPLETE)?;
    };
    if let Err(error) = published {
        // Nothing was stored then.
        let sure = doubt.as_ref().is_some_and(|doubt| !doubt.maybe_done());
        let failed = if sure {
            "complete multipart upload"
        } else {
            MAY_BE_COMPLETE
        };
        let doubt = doubt.filter(|doubt| doubt.may_be_taken(&error));
        let refused = tuning::fails_condition(&error);
        // The upload may be complete, although the answer to that was lost. Some services find
        // that it is gone before they look at the condition.
        let code = error.as_service_error().and_then(|e| e.meta().code());
        let gone = code == Some("NoSuchUpload");
        let error = anyhow::Error::new(error.into_service_error()).context(failed);
        if compares(plan) && (refused || gone) {
            let hashes = completed
                .iter()
                .map(|sent| (sent.comparison.clone(), sent.length))
                .collect::<Vec<_>>();
            let accepted = Box::pin(accept_existing(
                client,
                plan,
                &hashes,
                metadata.as_ref(),
                metadata_update,
            ))
            .await;
            accepted.map_err(|other| match refused {
                true => other,
                // The upload is gone, and that may have another reason.
                false => other.context(format!("{error:#}")),
            })?;
            plan.session.abort(&plan.key, &id).await?;
        } else {
            return Err(match doubt {
                Some(doubt) => not_new(error, doubt.maybe_done()),
                None => error,
            });
        }
    }
    *upload_id = None;
    Ok(())
}

const MAY_BE_COMPLETE: &str =
    "complete multipart upload (destination may have completed if the response was lost)";

/// Whether nothing was at the target.
fn is_new(plan: &Plan<'_>) -> bool {
    plan.placement.existence == crate::cli::Existence::New
        || plan.session.container_is_new.load(Relaxed)
}

/// Whether the write is refused if an object is there by then.
fn must_be_new(plan: &Plan<'_>) -> bool {
    is_new(plan) || plan.controls.report.only_new || protects_existing(plan)
}

fn protects_existing(plan: &Plan<'_>) -> bool {
    matches!(
        plan.controls.metadata.if_exists,
        Some(crate::cli::IfExists::ErrorIfDifferent | crate::cli::IfExists::Error)
    )
}

/// The service has refused an object that must be new with this `error`. Look whether an earlier
/// attempt has created what is there, if one may have, and its [`copy_id`] tells.
async fn created(
    client: &Client,
    plan: &Plan<'_>,
    (own, size): (Option<&str>, u64),
    maybe_own: bool,
    error: anyhow::Error,
) -> Result<()> {
    let Some(own) = own.filter(|_| maybe_own) else {
        return Err(not_new(error, maybe_own));
    };
    let head = client::head_output(client, &plan.options.bucket, &plan.key, None);
    match plan.session.window.request(head).await {
        Ok(there) => match copy_id::whose(there.as_ref(), own, size)? {
            Whose::Own => Ok(()),
            Whose::SomebodyElses => Err(not_new(error, false)),
            Whose::Unknown => Err(not_new(error, maybe_own)),
        },
        Err(look) => Err(not_new(because(error, &could_not(&look), false), maybe_own)),
    }
}

/// Whether what is there is an error, also if it is the same.
fn must_create(plan: &Plan<'_>) -> bool {
    is_new(plan) || plan.controls.metadata.if_exists == Some(crate::cli::IfExists::Error)
}

/// Whether an object that is there by then is fine if it is the same.
fn compares(plan: &Plan<'_>) -> bool {
    plan.controls.metadata.if_exists == Some(crate::cli::IfExists::ErrorIfDifferent)
        && !is_new(plan)
}

async fn accept_existing(
    client: &Client,
    plan: &Plan<'_>,
    parts: &[(Option<String>, u64)],
    desired: Option<&HashMap<String, String>>,
    metadata_update: &mut Option<Box<super::metadata_copy::Prepared>>,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let expected_len: u64 = parts.iter().map(|(_, len)| *len).sum();
    let (mut request, socket) = plan.session.window.data_request(expected_len).await;
    let mut captured_etag: Option<String> = None;
    let etag = {
        let mut attempt = 0;
        loop {
            let get = client
                .get_object()
                .bucket(&plan.options.bucket)
                .key(&plan.key)
                .customize()
                .config_override(client::without_sdk_retries())
                .send();
            let object = match request.run(get).await {
                Ok(object) => object,
                Err(e) if super::transfer::retryable(&e) && attempt < plan.options.retries => {
                    request
                        .back_off(super::retry::error_delay(attempt, &e))
                        .await;
                    attempt += 1;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            anyhow::ensure!(
                object.content_range().is_none(),
                "S3 returned only a part of the destination object, which may differ: {}",
                plan.key
            );
            anyhow::ensure!(
                object.content_length() == Some(expected_len as i64),
                "destination contents differ: {} (--if-exists=error-if-different)",
                plan.key
            );
            anyhow::ensure!(
                client::Metadata::decode(object.metadata())?
                    .is_none_or(|m| m.kind == client::ObjectKind::File),
                "destination object is not a regular file"
            );
            let etag = object
                .e_tag()
                .context("S3 omitted destination ETag")?
                .to_owned();
            if let Some(captured) = &captured_etag {
                anyhow::ensure!(
                    *captured == etag,
                    "S3 destination changed during comparison"
                );
            } else {
                captured_etag = Some(etag.clone());
            }
            let mut input = object.body.into_async_read();
            let mut buffer = vec![0u8; 64 * 1024];
            let mut retry_error: Option<anyhow::Error> = None;
            for (expected, length) in parts {
                use crate::hashing::{Digest, HashAlgorithm};
                let mut remaining = *length;
                let mut hash = HashAlgorithm::Blake3.hasher();
                while remaining > 0 {
                    let n = remaining.min(buffer.len() as u64) as usize;
                    let got = match client::body_read(input.read(&mut buffer[..n])).await {
                        Ok(Ok(0)) => {
                            retry_error =
                                Some(anyhow::anyhow!("S3 destination response was truncated"));
                            break;
                        }
                        Ok(Ok(got)) => got,
                        Ok(Err(error)) if error.kind() == std::io::ErrorKind::Interrupted => {
                            return Err(error.into());
                        }
                        Ok(Err(error)) => {
                            retry_error = Some(error.into());
                            break;
                        }
                        Err(stalled) => {
                            retry_error = Some(stalled.into());
                            break;
                        }
                    };
                    hash.update(&buffer[..got]);
                    remaining -= got as u64;
                }
                if retry_error.is_some() {
                    break;
                }
                let actual = Digest::from_hash(HashAlgorithm::Blake3, &hash.finalize()).value;
                anyhow::ensure!(
                    expected.as_deref() == Some(actual.as_str()),
                    "destination contents differ: {} (--if-exists=error-if-different)",
                    plan.key
                );
            }
            if let Some(error) = retry_error {
                if attempt < plan.options.retries {
                    drop(input);
                    request.back_off(super::retry::delay(attempt, false)).await;
                    attempt += 1;
                    continue;
                }
                return Err(error);
            }
            break etag;
        }
    };
    request.completed(expected_len);
    drop((request, socket));
    let window = &plan.session.window;
    if metadata_update_flags(plan) != 0 {
        let head = client::head_output(client, &plan.options.bucket, &plan.key, None);
        let head = (window.request(head).await?)
            .context("S3 destination disappeared before metadata update")?;
        anyhow::ensure!(
            head.e_tag() == Some(&etag),
            "S3 destination changed before metadata update"
        );
        if let Some(fields) = metadata_update_fields(plan, &head, desired)? {
            if let Some(update) = metadata_update.as_ref() {
                anyhow::ensure!(
                    update.matches(&etag),
                    "S3 destination changed after metadata preparation"
                );
            } else {
                anyhow::ensure!(
                    plan.session.authorization.is_none(),
                    "S3 destination changed after metadata preparation"
                );
                let update = super::metadata_copy::Prepared::prepare(
                    client,
                    &plan.options,
                    &plan.key,
                    &head,
                    fields,
                    plan.options.part_size,
                    metadata_copy_limit(plan),
                );
                *metadata_update = Some(Box::new(window.request(update).await?));
            }
            let result = metadata_update
                .as_ref()
                .unwrap()
                .execute(
                    client,
                    &plan.options.bucket,
                    plan.options.concurrency,
                    || async { Ok(window.requests.acquire().await) },
                )
                .await;
            metadata_update.take();
            result?;
        }
    }
    Ok(())
}

fn metadata_update_flags(plan: &Plan<'_>) -> u8 {
    let policy = plan.controls.metadata;
    policy.preserve | policy.overrides.map_or(0, |m| m.apply_flags())
}

fn metadata_copy_limit(plan: &Plan<'_>) -> u64 {
    super::metadata_copy::single_limit(&plan.options, plan.options.part_size)
}

fn metadata_update_fields(
    plan: &Plan<'_>,
    head: &aws_sdk_s3::operation::head_object::HeadObjectOutput,
    desired: Option<&HashMap<String, String>>,
) -> Result<Option<HashMap<String, String>>> {
    let flags = metadata_update_flags(plan);
    if flags == 0 {
        return Ok(None);
    }
    let source = client::Metadata::decode(desired)?.context("missing requested source metadata")?;
    let mut metadata = head.metadata().cloned().unwrap_or_default();
    let mut stored = client::Metadata::decode(Some(&metadata))?.unwrap_or(client::Metadata {
        kind: client::ObjectKind::File,
        mode: 0o666,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        mtime: head.last_modified().map_or(0, |t| t.secs()),
        nsec: 0,
        hash: None,
        hash_algorithm: Default::default(),
    });
    anyhow::ensure!(
        stored.kind == client::ObjectKind::File,
        "destination object is not a regular file"
    );
    if flags & crate::proto::flags::TIMES != 0 {
        stored.mtime = source.mtime;
        stored.nsec = source.nsec;
    }
    if flags & crate::proto::flags::MODE != 0 {
        stored.mode = source.mode;
    }
    if flags & crate::proto::flags::OWNER != 0 {
        stored.uid = source.uid;
    }
    if flags & crate::proto::flags::GROUP != 0 {
        stored.gid = source.gid;
    }
    metadata.extend(stored.encode());
    if head.metadata() == Some(&metadata) {
        return Ok(None);
    }
    Ok(Some(metadata))
}

/// Hash a part on a thread of its own, as the parts of a stream share a task.
async fn digest(algorithm: Algorithm, bytes: &Bytes) -> Result<Option<String>> {
    if algorithm == Algorithm::None {
        return Ok(None);
    }
    let bytes = bytes.clone();
    Ok(tokio::task::spawn_blocking(move || algorithm.digest(&bytes)).await?)
}

/// A part that the service has.
struct Sent {
    part: CompletedPart,
    comparison: Option<String>,
    length: u64,
    /// Its contents, if the service may have got it twice. They keep their room in memory,
    /// for which nothing else waits any more.
    twice: Option<Bytes>,
}

/// Upload a part, or send one `again` that came twice.
async fn upload_part(
    client: &Client,
    plan: &Plan<'_>,
    id: &str,
    number: i32,
    data: Bytes,
    algorithm: Algorithm,
    again: bool,
) -> Result<Sent> {
    let controls = plan.controls;
    let place = &multipart::Place::of(&plan.key, id);
    let length = data.len() as u64;
    plan.session.pace(length).await;
    let checksum = plan.session.checksum(algorithm, &data).await?;
    let comparison = comparison_digest(plan, &data);
    let window = &plan.session.window;
    let (mut request, socket) = window.data_request(length).await;
    // If another part fails, nothing waits for this one any more.
    let failed = &tokio::sync::watch::Sender::new(false);
    let second_try = &AtomicBool::new(false);
    let unanswered = &AtomicBool::new(false);
    let held = &request;
    let output = plan
        .session
        .upload_request(
            &plan.key,
            Some(number),
            algorithm,
            checksum.as_deref(),
            held,
        )
        .send(
            async { Ok(digest(Algorithm::Md5, &data).await?.unwrap()) },
            |content_md5: Option<String>| {
                let (checksum, data) = (&checksum, &data);
                let part = tuning::Part {
                    failed,
                    second_try,
                    again,
                    helper: socket.as_ref().and(window.helper.as_ref()),
                };
                held.upload(length, Some(part), move |report| {
                    let content_md5 = content_md5.clone();
                    let body = report.on(ByteStream::new(file_body::part(data)));
                    async move {
                        let sent = client
                            .upload_part()
                            .bucket(&plan.options.bucket)
                            .key(&*place.key)
                            .upload_id(place.id)
                            .part_number(number)
                            .set_checksum_sha256(
                                algorithm.header(Algorithm::Sha256, checksum.as_deref()),
                            )
                            .set_content_md5(content_md5)
                            .body(body)
                            .customize()
                            .config_override(client::upload_config())
                            .disable_payload_signing()
                            .send()
                            .await;
                        // The service may store it all the same, and after the next try.
                        if matches!(&sent, Err(error) if error.raw_response().is_none()) {
                            unanswered.store(true, Relaxed);
                        }
                        // This answer is of no use, but that to another try can be.
                        if let Ok(output) = &sent {
                            output.e_tag().context("S3 part omitted ETag")?;
                        }
                        Ok(sent)
                    }
                })
            },
        )
        .await?
        .map_err(|e| e.into_service_error())
        .context("upload stream part")?;
    request.completed(length);
    drop((request, socket));
    if !again {
        controls.add_bytes(length);
    }
    let part = CompletedPart::builder()
        .part_number(number)
        .e_tag(output.e_tag().context("S3 part omitted ETag")?)
        .set_checksum_sha256(algorithm.header(Algorithm::Sha256, checksum.as_deref()))
        .build();
    // While streams are read, their next parts need the room.
    let twice = again
        || second_try.load(Relaxed)
        || unanswered.load(Relaxed) && plan.session.window.is_all_read();
    Ok(Sent {
        part,
        comparison,
        length,
        twice: twice.then_some(data),
    })
}

async fn download(
    client: &Client,
    plan: &Plan<'_>,
    output: Option<Descriptor>,
    callback: Option<&Arc<crate::stream_mapping::Payload>>,
    cancelled: Arc<AtomicBool>,
    retirements: &mut Vec<Arc<crate::descriptor_copy::fd::Retirement>>,
    mut prepared: Option<HeadObjectOutput>,
) -> Result<()> {
    let controls = plan.controls;
    let pipeline = callback.is_some_and(|payload| payload.pipelined());
    // A small object normally needs just one request. A larger one can
    // continue at the next byte with the version and ETag from this GET.
    // Preauthorized ranges must stay exactly as they were signed.
    let mut prefix = Bytes::new();
    if pipeline
        && prepared.is_none()
        && plan.session.authorization.is_none()
        && !controls.report.only_new
        && !controls.report.dry_run
        && controls.metadata.preserve == 0
    {
        let share = plan.session.window.enter();
        let room = share.room(SHORT as u64).await?;
        let part = client::callback_request(
            true,
            read_part(
                client,
                plan,
                Object::First(&mut prepared),
                0..SHORT as u64,
                room,
            ),
        )
        .await?;
        // Release part memory before waiting for a callback. All the
        // callback slots might belong to uploads waiting for that memory.
        prefix = Bytes::copy_from_slice(&part);
    }
    // Read raw objects, including objects carrying another tool's metadata.
    let head = if let Some(head) = prepared {
        head
    } else {
        let head = client
            .head_object()
            .bucket(&plan.options.bucket)
            .key(&plan.key)
            .set_version_id(plan.options.source_version.clone())
            .send();
        (plan.session.window.request(head).await)
            .map_err(|e| e.into_service_error())
            .context("inspect source object")?
    };
    client::check_version(plan.options.source_version.as_deref(), head.version_id())?;
    let size = u64::try_from(
        head.content_length()
            .context("S3 HEAD omitted Content-Length")?,
    )?;
    controls.set_size(size);
    if controls.report.only_new {
        controls.report.skip();
        return Ok(());
    }
    // Raw output needs no object attributes, even when the FD is a file.
    let source_meta = if controls.metadata.preserve != 0 {
        let stored = client::Metadata::decode(head.metadata())?;
        let meta = stored
            .filter(|m| m.kind == client::ObjectKind::File)
            .map_or_else(
                || crate::proto::Meta {
                    inode_metadata: None,
                    mode: 0o666,
                    uid: unsafe { libc::geteuid() },
                    gid: unsafe { libc::getegid() },
                    mtime: head.last_modified().map_or(0, |t| t.secs()),
                    mtime_nsec: 0,
                },
                |m| crate::proto::Meta {
                    inode_metadata: None,
                    mode: m.mode,
                    uid: m.uid,
                    gid: m.gid,
                    mtime: m.mtime,
                    mtime_nsec: m.nsec,
                },
            );
        Some(meta)
    } else {
        None
    };
    if controls.report.dry_run {
        return Ok(());
    }
    controls.report.ready();
    head.e_tag().context("S3 omitted ETag")?;
    let part_size = window::download_part(&plan.options, size);
    if pipeline && prefix.is_empty() && size > 0 && size <= (SHORT as u64).min(part_size) {
        let share = plan.session.window.enter();
        // One reusable buffer size for small objects of every length.
        let room = share.room(SHORT as u64).await?;
        let part = client::callback_request(
            true,
            read_part(client, plan, Object::Known(&head), 0..size, room),
        )
        .await?;
        prefix = Bytes::copy_from_slice(&part);
    }
    let slot = match callback {
        Some(callback) => callback.admit().await,
        None => None,
    };
    // Only offer complete, verified objects. A failed digest still takes
    // the pipe path, which delivers the validation error at the reader's EOF.
    if let Some(callback) = callback.filter(|payload| {
        payload.short_batches()
            && prefix.len() as u64 == size
            && size <= SHORT as u64
            && controls.metadata.preserve == 0
    }) {
        let mut check = controls.expected.start();
        check.add(&prefix)?;
        if check.finish().is_ok() && callback.consume(prefix.clone(), &cancelled).await? {
            controls.add_bytes(size);
            return Ok(());
        }
    }
    let mut check = controls.expected.start();
    let mut ready = VecDeque::<Bytes>::new();
    let offset = prefix.len() as u64;
    let count = size.div_ceil(part_size);
    if offset != 0 {
        check.add(&prefix)?;
        ready.push_back(prefix);
    }
    let mut share = plan.session.window.enter();
    let room_size = window::buffer_size(part_size, size - offset);
    if callback.is_some() && offset < size {
        share.reserve(room_size).await?;
    }
    let (output, commit) = match callback {
        Some(callback) => {
            let (output, commit) = callback.open(false, cancelled)?;
            retirements.extend(output.retirement());
            retirements.extend(commit.retirement());
            (output, Some(commit))
        }
        None => (output.context("missing stream output")?, None),
    };
    let mut next = if offset == size {
        count
    } else {
        offset / part_size
    };
    let mut room = std::pin::pin!(Fuse::terminated());
    let mut reads = FuturesUnordered::new();
    // The finished parts: those that came before an earlier one, and in order
    // those that wait for the one that is being written. The requests go on
    // meanwhile, so that a slow reader does not make them look slow.
    let mut early = BTreeMap::new();
    let mut expected = next;
    let mut output = Some(output);
    let mut write = std::pin::pin!(Fuse::terminated());
    let output = loop {
        if !ready.is_empty() {
            if let Some(descriptor) = output.take() {
                let part = ready.pop_front().unwrap();
                write.set(write_part(descriptor, part).fuse());
            }
        }
        let waiting = ready.len() + usize::from(output.is_none());
        let more = next < count && room.is_terminated();
        if more && share.may_ask(reads.len(), early.len(), waiting) {
            room.set(share.room(room_size).fuse());
        }
        if next == count && reads.is_empty() && waiting == 0 && room.is_terminated() {
            break output.unwrap();
        }
        tokio::select! {
            room = &mut room, if !room.is_terminated() => {
                // Continue the partial first range. All subsequent parts
                // keep the same alignment as a download planned with HEAD.
                let start = next * part_size;
                let range = start.max(offset)..start + part_size.min(size - start);
                let (index, room) = (next, room?);
                // With a fixed callback limit the application has already
                // been admitted. Its first small GET can still share a socket.
                let batched = slot.is_some() && range.start == 0 && range.end <= SHORT as u64;
                let part = read_part(client, plan, Object::Known(&head), range, room);
                let read = client::callback_request(batched, part);
                reads.push(share.ask(read.map_ok(move |part| (index, part))));
                next += 1;
            }
            Some(part) = reads.next(), if !reads.is_empty() => {
                let (index, part) = part?;
                early.insert(index, part);
                while let Some(part) = early.remove(&expected) {
                    check.add(&part)?;
                    ready.push_back(part);
                    expected += 1;
                }
            }
            written = &mut write, if output.is_none() => {
                let (descriptor, length) = written?;
                output = Some(descriptor);
                controls.add_bytes(length);
            }
            () = share.changed(), if next < count => {}
        }
    };
    drop(share);
    check.finish()?;
    output.apply_metadata(controls.metadata, source_meta)?;
    drop(output); // Consumers must see EOF before their success acknowledgement.
    if let Some(callback) = callback {
        callback.transferred(None)?;
    }
    crate::descriptor_copy::fd::await_commit(commit).await
}

/// Write one part, then give up its room in memory.
async fn write_part(output: Descriptor, part: Bytes) -> Result<(Descriptor, u64)> {
    let length = part.len() as u64;
    Ok((output.write_chunk(part).await?, length))
}

enum Object<'a> {
    Known(&'a HeadObjectOutput),
    First(&'a mut Option<HeadObjectOutput>),
}

impl Object<'_> {
    fn head(&self) -> Option<&HeadObjectOutput> {
        match self {
            Self::Known(head) => Some(head),
            Self::First(head) => head.as_ref(),
        }
    }
}

async fn read_part(
    client: &Client,
    plan: &Plan<'_>,
    mut source: Object<'_>,
    mut part: std::ops::Range<u64>,
    room: Room,
) -> Result<Bytes> {
    let mut buffer = room.buffer()?;
    plan.session.pace(part.end - part.start).await;
    let (mut request, socket) = plan
        .session
        .window
        .data_request(part.end - part.start)
        .await;
    for attempt in 0..=plan.options.retries {
        // MinIO omits the header for the literal null version.
        let version = plan
            .options
            .source_version
            .as_deref()
            .or_else(|| source.head()?.version_id());
        let range = format!("bytes={}-{}", part.start, part.end - 1);
        let get = plan.session.source_version.request(version, |version| {
            client
                .get_object()
                .bucket(&plan.options.bucket)
                .key(&plan.key)
                .range(&range)
                .set_version_id(version)
                .customize()
                .config_override(client::without_sdk_retries())
                .send()
        });
        let mut response = match request.run(get).await {
            Ok(response) => response,
            // An empty object has no satisfiable byte range. Confirm its
            // existence and size with HEAD before starting its consumer.
            Err(error)
                if source.head().is_none()
                    && error
                        .raw_response()
                        .is_some_and(|r| r.status().as_u16() == 416) =>
            {
                return Ok(Bytes::new());
            }
            Err(e) if super::transfer::retryable(&e) && attempt < plan.options.retries => {
                request
                    .back_off(super::retry::error_delay(attempt, &e))
                    .await;
                continue;
            }
            Err(e) => {
                drop((request, socket));
                let error = client::archive_error(
                    client::get_error(e),
                    plan.session.authorization.is_none().then_some(client),
                    &plan.options.bucket,
                    &plan.key,
                    plan.options.source_version.as_deref(),
                )
                .await;
                return Err(error).context("download stream part");
            }
        };
        // Some services ignore Range on empty objects. As for 416,
        // confirm with HEAD rather than trusting a zero-length response.
        if source.head().is_none() && response.content_length() == Some(0) {
            return Ok(Bytes::new());
        }
        // A range that no longer confirms the version learned from HEAD
        // (or a previous part) is a source change, just like a new ETag.
        client::check_version(version, response.version_id())
            .context("S3 object changed or returned an unexpected range")?;
        if let Object::First(head) = &mut source {
            if head.is_none() {
                let size = response
                    .content_range()
                    .and_then(|value| value.rsplit_once('/'))
                    .and_then(|(_, size)| size.parse::<u64>().ok())
                    .filter(|&size| size > 0)
                    .context("S3 did not return the source object size")?;
                part.end = part.end.min(size);
                **head = Some(
                    HeadObjectOutput::builder()
                        .content_length(i64::try_from(size)?)
                        .e_tag(response.e_tag().context("S3 omitted ETag")?)
                        .set_version_id(response.version_id().map(String::from))
                        .build(),
                );
            }
        }
        let head = source.head().context("missing S3 range identity")?;
        let size = head.content_length().context("S3 omitted object size")?;
        let length = part.end - part.start;
        let expected = format!("bytes {}-{}/{size}", part.start, part.end - 1);
        if response.content_length() != Some(length as i64)
            || response.content_range() != Some(expected.as_str())
            || response.e_tag() != head.e_tag()
        {
            if response.e_tag() == head.e_tag() {
                super::surprises::check_bytes(response.content_range(), part.start, part.end);
            }
            bail!("S3 object changed or returned an unexpected range");
        }
        buffer.clear();
        let mut failed = false;
        loop {
            let next = match client::body_read(response.body.next()).await {
                Ok(next) => next,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            let Some(chunk) = next else { break };
            match chunk {
                Ok(chunk) => {
                    if chunk.len() as u64 > length - buffer.len() as u64 {
                        bail!("S3 range returned too many bytes");
                    }
                    buffer.extend_from_slice(&chunk);
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed && buffer.len() as u64 == length {
            request.completed(length);
            return Ok(room.fill(buffer));
        }
        if attempt == plan.options.retries {
            bail!("S3 range was interrupted or truncated");
        }
        drop(response);
        request.back_off(super::retry::delay(attempt, false)).await;
    }
    unreachable!()
}

#[cfg(test)]
mod tests;
