//! Bounded pipe adapters over the normal data transports and range frames.
use super::{
    controls::Controls,
    fd,
    session::{Entry, Session, Worker},
    Operation, Plan, BUFFER_BYTES, GRANULE,
};
use crate::{
    cli::Args,
    conn::{self, Conn, Endpoint},
    descriptor_broker::DescriptorTicket,
    proto::{Request, Response},
    resources::Descriptors,
    tune,
};
use anyhow::{bail, Context, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    time::Instant,
};
use tokio::sync::{mpsc, Mutex, OwnedSemaphorePermit, Semaphore};

// Bound queued input and out-of-order output independently of tuning products.
// Allocation is lazy; a short stream never allocates the entire window.
struct Job {
    off: u64,
    len: usize,
    data: Vec<u8>,
    _credit: OwnedSemaphorePermit,
}
/// How much of a stream over SSH waits for the one worker on the login that is
/// there already before others log in. For less, a login takes longer than it
/// saves, also on a path that loses packets.
const ONE_LOGIN: u64 = 4 << 20;
/// How long the producer may take before the others log in meanwhile. It may
/// be about to write much.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(1);
/// If so much waits, the stream is long enough to wait for all logins.
const LONG: u64 = 32 << 20;
/// The tuner is done after so many trials in which a worker got no connection. A
/// server may block an address after too many failed logins.
const FAILED_TRIALS: usize = 3;
/// How many jobs can wait for a worker, or for the consumer.
const QUEUE: usize = 64;

struct Prepared {
    entry: Entry,
    ticket: DescriptorTicket,
    size: Option<u64>,
    source_meta: Option<crate::proto::Meta>,
    workers: usize,
    worker_limit: usize,
    /// How many of the `workers` start at once. The others wait until the
    /// first one cannot keep up with the input.
    first: usize,
    /// How many are sessions on the first login. More than a short stream
    /// needs connections of its own.
    sharing: usize,
}
fn prepare(
    session: Arc<Session>,
    plan: &Plan,
    controls: &Controls,
    input_meta: Option<crate::proto::Meta>,
    single: bool,
) -> Result<Option<Prepared>> {
    let args = &session.args;
    let endpoint = &session.endpoint;
    let mut entry = session.entry()?;
    // Excluded uploads still check explicit placement conditions, but must not
    // create a container or a staged destination. Reuse the inspection path.
    let inspect_only = args.dry_run || controls.report.skipped();
    let (size, ticket, source_meta) = match conn::ok(
        session.call(Request::DescriptorCopy(Operation::Open {
            entry: entry.id,
            dry_run: inspect_only,
            only_new: args.ignore_existing,
            only_existing: args.existing,
            path: plan.location.as_ref().unwrap().path.clone(),
            write: plan.source.is_some(),
            follow: plan.follow,
            root: plan.root.clone(),
            placement: plan.placement.clone(),
            settings: controls.settings,
            metadata: controls.metadata,
            source_meta: input_meta,
        }))?,
        "open stream",
    )? {
        Response::DescriptorOpened {
            size,
            ticket,
            metadata,
        } => (size, ticket, metadata),
        Response::DescriptorInspected {
            size,
            skipped,
            metadata,
        } => {
            anyhow::ensure!(inspect_only || skipped, "stream was not opened");
            if plan.source.is_none() {
                if let Some(size) = size {
                    controls.set_size(size);
                }
                controls.metadata.source(metadata)?;
            }
            if skipped {
                controls.report.skip();
            }
            return Ok(None);
        }
        _ => bail!("unexpected stream open response"),
    };
    entry.opened();
    anyhow::ensure!(
        plan.source.is_some() || size.is_some(),
        "stream source did not report its length"
    );
    if plan.source.is_none() {
        controls.metadata.source(source_meta.clone())?;
        if let Some(size) = size {
            controls.set_size(size);
        }
    }
    session.start_data()?;
    if let Some(history) = controls.progress.tuning_history.get() {
        if let Endpoint::Remote(spec) = endpoint {
            if let Some(probe) = spec.diagnostics().tcp_probe {
                let role = if plan.source.is_some() {
                    "destination"
                } else {
                    "source"
                };
                history.tcp_probe(role, &spec.label(), &probe);
            }
        }
    }
    let start = match endpoint {
        Endpoint::Remote(spec) if spec.data_transport() != conn::DataTransport::Ssh => {
            tune::START_TCP
        }
        Endpoint::Remote(_) => tune::START_SSH,
        _ => tune::start_local(),
    };
    let worker_limit = if args.transfer.connections_default {
        // A download's complete range count is known. More workers cannot
        // take useful work, even if a slow consumer keeps the tuner running.
        let ranges = size.map_or(usize::MAX, |size| {
            usize::try_from(size.div_ceil(controls.settings.request_size as u64))
                .unwrap_or(usize::MAX)
                .max(1)
        });
        args.automatic_worker_limit().min(ranges)
    } else {
        args.transfer.connections
    };
    let worker_limit = worker_limit.min(session.resources().per_entry);
    let workers = if args.transfer.connections_default {
        start.min(worker_limit)
    } else {
        worker_limit
    };
    let over_ssh = matches!(endpoint, Endpoint::Remote(spec) if spec.data_transport() == conn::DataTransport::Ssh);
    let length = controls.length();
    let first = if args.transfer.connections_default
        && plan.source.is_some()
        && over_ssh
        // The entries of a mapping together can need more than one login.
        && single
        // With a set depth, a worker waits for replies.
        && args.transfer.tuning_options.is_none_or(|tuning| tuning.pipeline_depth.is_none())
        && length.is_none_or(|length| length <= ONE_LOGIN)
        // The copy would have to wait for any others.
        && endpoint.separate_logins().is_some()
    {
        1
    } else {
        workers
    };
    let is_short = size.or(length).is_some_and(|length| length <= ONE_LOGIN);
    let sharing = if !single || !args.transfer.connections_default {
        0
    } else if is_short {
        2
    } else if first == 1 {
        // It has nobody to share the bandwidth with.
        1
    } else {
        0
    };
    if !args.transfer.connections_default {
        crate::fsops::require_source_descriptor_capacity(1, workers, 0, 0)?;
    }
    if args.tcp_congestion.is_some() && !endpoint.is_remote() {
        bail!("--tcp-congestion applies only to copies with a remote endpoint");
    }
    say_workers(args, first);
    Ok(Some(Prepared {
        entry,
        ticket,
        size,
        source_meta,
        workers,
        worker_limit,
        first,
        sharing,
    }))
}

/// How many workers both ends have room for, by the estimates that other copies
/// use.
struct Room {
    memory: usize,
    files: usize,
    /// The machine with room for the fewest files, if not this one, and its limit.
    tightest: (Option<String>, u64),
}
impl Room {
    /// `local` is from before any worker started.
    fn of(session: &Session, local: Option<Descriptors>, upload: bool) -> Self {
        let mut memory = crate::resources::Capacity::current();
        let mut files = local.map_or(usize::MAX, |files| files.source_workers(0));
        let mut tightest = (None, local.map_or(0, |files| files.limit));
        if let Endpoint::Remote(spec) = &session.endpoint {
            let ask = Request::ConfigureTransferHashing(session.args.hashing);
            if let Ok(Response::Configured(there)) = session.call(ask) {
                memory = memory.combine(there);
            }
            let there = spec.diagnostics().peer.and_then(|peer| peer.descriptors);
            // Over SSH, each worker there is a process of its own.
            let shared = spec.data_transport() != conn::DataTransport::Ssh;
            if let Some(there) = there.filter(|_| shared) {
                let room = match upload {
                    true => there.receiver_workers(1),
                    false => there.source_workers(1),
                };
                if room < files {
                    files = room;
                    tightest = (spec.machine(), there.limit);
                }
            }
        }
        Self {
            memory: memory.workers(),
            files,
            tightest,
        }
    }
}

fn without_worker(id: usize, error: &anyhow::Error) {
    if crate::output::debug() {
        crate::output::diagnostic!("syq: the stream goes on without data worker {id}: {error:#}");
    }
}

fn say_workers(args: &Args, workers: usize) {
    if args.verbose > 0 && !args.quiet {
        crate::output::diagnostic!(
            "stream: {workers} data worker{}{}",
            if workers == 1 { "" } else { "s" },
            if args.transfer.connections_default {
                " (automatic)"
            } else {
                ""
            }
        );
    }
}

#[derive(Clone)]
struct Workers {
    session: Arc<Session>,
    ticket: DescriptorTicket,
    args: Arc<Args>,
    controls: Arc<Controls>,
    jobs: Arc<Mutex<mpsc::Receiver<Job>>>,
    results: mpsc::Sender<Job>,
    gate: Arc<tune::Gate>,
    cancelled: Arc<AtomicBool>,
    draining: tokio::sync::watch::Receiver<bool>,
    /// There will be no more jobs.
    all_taken: Arc<AtomicBool>,
    ready: Arc<tokio::sync::Notify>,
    upload: bool,
    single: bool,
    runtime: tokio::runtime::Handle,
    logins: FirstAttempt,
    channels: FirstAttempt,
    /// The first login that the tuner's last trial made.
    trial: Arc<std::sync::Mutex<FirstAttempt>>,
    /// Much waits for the workers, or all that can.
    long: Arc<tokio::sync::watch::Sender<bool>>,
    /// The first worker that joins others, instead of starting with them.
    first: usize,
    sharing: usize,
    /// The user knows that there are fewer workers than there should be.
    told: Arc<AtomicBool>,
}
/// How a worker that joins the first one gets its connection.
enum Joining {
    Joined(Box<dyn Conn>),
    /// It connects as the workers of other copies do. The copy waits for it.
    Connects,
    /// It gets none, and the tuner need not wait for it.
    Refused,
    /// It gets none, or has nothing left to do.
    Unneeded,
}
/// What became of an attempt that the copy can do without.
enum Login {
    Made(Box<dyn Conn>),
    Failed,
    /// There is nothing left to do.
    Unneeded,
}
/// Whether the first attempt at something worked, once it has been made.
type FirstAttempt = Arc<Mutex<Option<bool>>>;
type Attempted<'a> = tokio::sync::MutexGuard<'a, Option<bool>>;
impl Workers {
    /// The copy neither waits for a login that it turns out not to need nor
    /// fails for want of one. But that takes a first attempt alone, for which a
    /// long stream need not wait.
    async fn join(&self, id: usize) -> Result<Joining> {
        let Some(turn) = self.turn(&self.logins).await else {
            return Ok(self.join_long());
        };
        let mut login = self.after_first(turn, self.log_in(id)).await?;
        if let Login::Failed = login {
            let Some(turn) = self.turn(&self.channels).await else {
                return Ok(self.join_long());
            };
            login = self.after_first(turn, self.open_channel(id)).await?;
        }
        Ok(match login {
            Login::Made(conn) => Joining::Joined(conn),
            Login::Unneeded => Joining::Unneeded,
            Login::Failed => tokio::select! {
                () = self.has_ended() => Joining::Unneeded,
                () = self.is_long() => self.join_long(),
            },
        })
    }
    /// The same for a worker that the tuner only tries, which the copy can
    /// always do without.
    async fn try_out(&self, id: usize) -> Result<Joining> {
        let first = self.trial.lock().unwrap().clone();
        // A login can take so long that the tuner is at its next trial.
        let is_over = || {
            let last = self.trial.lock().unwrap();
            self.none_left() || !self.gate.connection_needed(id) || !Arc::ptr_eq(&first, &last)
        };
        if is_over() {
            return Ok(Joining::Unneeded);
        }
        // The entries of a mapping hand their connections on.
        if !self.single || self.session.endpoint.separate_logins().is_none() {
            return Ok(Joining::Connects);
        }
        let turn = tokio::select! {
            () = self.has_ended() => return Ok(Joining::Unneeded),
            turn = first.lock() => turn,
        };
        if is_over() {
            return Ok(Joining::Unneeded);
        }
        let mut login = self.after_first(turn, self.log_in(id)).await?;
        // If the first one worked, there may have been too many at once.
        let mut wait = conn::CONNECT_RETRY;
        for _ in 1..conn::CONNECT_ATTEMPTS {
            if !matches!(login, Login::Failed) || *first.lock().await == Some(false) {
                break;
            }
            tokio::select! {
                () = self.has_ended() => return Ok(Joining::Unneeded),
                () = tokio::time::sleep(wait) => wait *= 2,
            }
            // Then it may not even have tried.
            if is_over() {
                break;
            }
            conn::tighten_connect_limit();
            login = self.log_in(id).await?;
        }
        Ok(match login {
            Login::Made(conn) => Joining::Joined(conn),
            Login::Failed if !is_over() => Joining::Refused,
            _ => Joining::Unneeded,
        })
    }
    fn join_long(&self) -> Joining {
        if self.none_left() {
            Joining::Unneeded
        } else {
            Joining::Connects
        }
    }
    /// Wait for what became of the first attempt, but no longer once the stream
    /// is long.
    async fn turn<'a>(&self, first: &'a FirstAttempt) -> Option<Attempted<'a>> {
        tokio::select! {
            biased;
            () = self.is_long() => None,
            turn = first.lock() => Some(turn),
        }
    }
    async fn is_long(&self) {
        // It holds the sender itself.
        let _ = self.long.subscribe().wait_for(|long| *long).await;
    }
    /// Make `attempt` unless the first one failed, for which the others wait. A
    /// server may refuse an address for a while after several failed logins.
    async fn after_first(
        &self,
        mut worked: Attempted<'_>,
        attempt: impl std::future::Future<Output = Result<Login>>,
    ) -> Result<Login> {
        if self.none_left() {
            return Ok(Login::Unneeded);
        }
        match *worked {
            Some(false) => return Ok(Login::Failed),
            Some(true) => {
                drop(worked);
                return attempt.await;
            }
            None => {}
        }
        let login = attempt.await?;
        *worked = match login {
            Login::Made(_) => Some(true),
            Login::Failed => Some(false),
            Login::Unneeded => None,
        };
        Ok(login)
    }
    /// Another session on the first login.
    async fn open_channel(&self, id: usize) -> Result<Login> {
        let worker = self.clone();
        let channel = tokio::task::spawn_blocking(move || {
            let (compress, settings) = (worker.args.compress, worker.controls.settings);
            let endpoint = &worker.session.endpoint;
            endpoint.connect_stream_channel(compress, worker.ticket.clone(), settings)
        });
        Ok(match channel.await? {
            Ok(Some(conn)) => Login::Made(conn),
            Ok(None) => Login::Failed,
            Err(error) => {
                without_worker(id, &error);
                Login::Failed
            }
        })
    }
    async fn log_in(&self, id: usize) -> Result<Login> {
        let Some(logins) = self.session.endpoint.separate_logins() else {
            return Ok(Login::Failed);
        };
        let (compress, settings) = (self.args.compress, self.controls.settings);
        let (ticket, gate, trial) = (self.ticket.clone(), self.gate.clone(), self.trial.clone());
        let first = trial.lock().unwrap().clone();
        let (made, login) = tokio::sync::oneshot::channel();
        // It holds nothing that has to be closed before syq ends.
        let thread = std::thread::Builder::new()
            .name(format!("stream-login-{id}"))
            .spawn(move || {
                // It may first wait for others, until the tuner is at its next trial.
                let is_last = || Arc::ptr_eq(&first, &trial.lock().unwrap());
                let needed = || !made.is_closed() && gate.connection_needed(id) && is_last();
                let login = logins.connect(compress, ticket, settings, needed);
                let _ = made.send(login);
            });
        if let Err(error) = thread {
            without_worker(id, &error.into());
            return Ok(Login::Failed);
        }
        tokio::select! {
            login = login => Ok(match login.context("stream login stopped")? {
                Ok(conn) => Login::Made(conn),
                Err(error) => {
                    without_worker(id, &error);
                    Login::Failed
                }
            }),
            () = self.has_ended() => Ok(Login::Unneeded),
        }
    }
    async fn has_ended(&self) {
        while !self.none_left() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
    /// Whether all of the stream has gone to a worker, or the copy has failed.
    fn none_left(&self) -> bool {
        // A worker that waits for a job holds the lock.
        let taken = |jobs: &mpsc::Receiver<Job>| jobs.is_closed() && jobs.is_empty();
        if self.jobs.try_lock().is_ok_and(|jobs| taken(&jobs)) {
            self.all_taken.store(true, Relaxed);
        }
        self.cancelled.load(Relaxed) || self.all_taken.load(Relaxed)
    }
    /// Whether the tuner only wants to see if this worker makes the stream
    /// faster.
    fn is_trial(&self, id: usize) -> bool {
        id >= self.gate.active()
    }
    /// Whether the stream goes only as fast as its producer or consumer, so that
    /// its speed says nothing about the number of workers.
    fn is_held_up(&self) -> bool {
        let request = self.controls.settings.request_size;
        if self.upload {
            // A worker that waits for a job holds the lock. With many workers,
            // it can also be that nearly all the memory is under way.
            self.jobs.try_lock().is_err()
                && self.session.budget.available_permits()
                    >= (BUFFER_BYTES / 4).max(request).div_ceil(GRANULE)
        } else {
            let waiting = self.results.max_capacity() - self.results.capacity();
            waiting > (QUEUE / 4).min(BUFFER_BYTES / 4 / request).max(1)
        }
    }
    /// `joined` is the connection of a worker that joins others. False if the
    /// worker gets none, and nothing depends on it.
    fn run(
        &self,
        id: usize,
        joined: Option<Box<dyn Conn>>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<bool> {
        self.gate.mark_warming(id);
        let worker = self.session.worker(
            self.ticket.clone(),
            self.controls.settings,
            id < self.sharing,
            joined,
            &self.cancelled,
            permit,
        );
        let mut worker = match worker {
            Err(error) if self.is_trial(id) && !self.cancelled.load(Relaxed) => {
                without_worker(id, &error);
                return Ok(false);
            }
            // The first one goes on.
            Err(error) if id >= self.first && !self.cancelled.load(Relaxed) => {
                if !self.args.quiet && !self.told.swap(true, Relaxed) {
                    crate::output::diagnostic!(
                        "syq: cannot open more SSH connections, continuing with fewer ({error:#})"
                    );
                }
                return Ok(true);
            }
            worker => worker?,
        };
        self.gate.mark_ready(id);
        self.ready.notify_one();
        if self.args.verbose > 1 && !self.args.quiet {
            let transport = match &self.session.endpoint {
                Endpoint::Remote(spec) if spec.file_path.is_some() => "explicit data path".into(),
                Endpoint::Remote(spec) => format!("{:?}", spec.data_transport()),
                Endpoint::Local { .. } => "local".into(),
            };
            crate::output::diagnostic!("stream data worker {id} ready ({transport})");
        }
        let Some(first) = self.next(id)? else {
            // Nothing depends on this connection, even if it is broken.
            let _ = self.release(&mut worker, id);
            return Ok(true);
        };
        if self.upload {
            self.write(worker.connection(), id, first)?;
        } else {
            self.read(worker.connection(), id, first)?;
        }
        self.release(&mut worker, id)?;
        Ok(true)
    }
    /// If the tuner wants fewer workers, the stream closes their connections. One
    /// could die unnoticed while nobody uses it. The entries of a mapping hand
    /// theirs on.
    fn release(&self, worker: &mut Worker, id: usize) -> Result<()> {
        if self.single && !self.gate.allowed(id) {
            worker.connection().detach();
            return Ok(());
        }
        worker.completed()
    }
    fn next(&self, id: usize) -> Result<Option<Job>> {
        anyhow::ensure!(!self.cancelled.load(Relaxed), "stream cancelled");
        // This path pools completed connections in Session. Release surplus
        // workers to that pool rather than parking with shared worker permits
        // that another entry could use. The connection remains reusable.
        if !self.gate.park(id, || {
            *self.draining.borrow()
                || self.cancelled.load(Relaxed)
                || !self.gate.connection_needed(id)
        }) {
            return Ok(None);
        }
        self.runtime.block_on(async {
            let mut jobs = self.jobs.lock().await;
            loop {
                anyhow::ensure!(!self.cancelled.load(Relaxed), "stream cancelled");
                tokio::select! {
                    job = jobs.recv() => return Ok(job),
                    _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {},
                }
            }
        })
    }
    fn write(&self, connection: &mut dyn Conn, id: usize, first: Job) -> Result<()> {
        let streaming = self
            .args
            .transfer
            .tuning_options
            .unwrap_or_default()
            .pipeline_depth
            .is_none();
        if streaming {
            connection.begin_streaming_writes()?;
        }
        let mut sent = 0;
        let mut bytes = 0;
        let mut pending = 0;
        let mut first = Some(first);
        let result = (|| {
            // Each job has to be gone before the wait for the next one, which may
            // need its share of the memory.
            while let Some(job) = match first.take() {
                None => self.next(id)?,
                first => first,
            } {
                self.session.pace(job.len as u64);
                if streaming {
                    connection.check_streaming_writes()?;
                }
                let hash = self.controls.settings.hash(&job.data);
                let buffer = connection.send_recycling(Request::WriteRange {
                    path: Vec::new(),
                    inplace: true,
                    copy_id: [0; 16],
                    attempt: 0,
                    off: job.off,
                    hash,
                    data: job.data.into(),
                })?;
                if let Some(buffer) = buffer {
                    self.session.recycle(buffer);
                }
                sent += 1;
                bytes += job.len as u64;
                if !streaming {
                    pending += 1;
                    if pending >= self.controls.pipeline {
                        let reply = connection.recv()?;
                        pending -= 1;
                        conn::ok(reply, "write stream range")?;
                    }
                }
                self.controls.add_bytes(job.len as u64);
            }
            Ok(())
        })();
        if self.args.verbose > 1 && !self.args.quiet {
            crate::output::diagnostic!("stream worker {id}: sent {bytes} bytes in {sent} requests");
        }
        if streaming {
            let fence = connection.fence_streaming_writes();
            let finish = connection.finish_streaming_writes(sent, fence);
            result.and(finish)
        } else {
            let finish = conn::drain_range_replies(connection, pending, "write stream range")
                .and_then(|()| {
                    // The fence also says whether the writes were kept.
                    connection.begin_streaming_writes()?;
                    let fence = connection.fence_streaming_writes();
                    connection.finish_streaming_writes(0, fence)
                });
            result.and(finish)
        }
    }
    fn read(&self, connection: &mut dyn Conn, id: usize, first: Job) -> Result<()> {
        let mut first = Some(first);
        let mut pending = VecDeque::new();
        let mut bytes = 0u64;
        let window = if connection.supports_request_pipelining() {
            self.controls.pipeline
        } else {
            1
        };
        // A connection starts slowly. One that joins others takes on more only as
        // it delivers, or their output would wait for it.
        let joins = self.controls.progress.bytes_done.load(Relaxed) > 0;
        let mut depth = if joins { 1 } else { window };
        let mut ended = false;
        loop {
            // The output waits for the slowest worker, so none may take more than
            // its share of the requests that there is memory for.
            let share = BUFFER_BYTES / self.controls.settings.request_size / self.gate.active();
            while !ended && pending.len() < depth.min(share.max(1)) {
                let job = if first.is_some() {
                    first.take()
                } else if pending.is_empty() {
                    self.next(id)?
                } else if !self.gate.allowed(id) {
                    break;
                } else {
                    // Another idle worker may be waiting for the next job.
                    // Do not wait behind it while holding unread responses:
                    // those responses can own all available reorder credits.
                    let Ok(mut jobs) = self.jobs.try_lock() else {
                        break;
                    };
                    match jobs.try_recv() {
                        Ok(job) => Some(job),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => None,
                    }
                };
                let Some(job) = job else {
                    ended = true;
                    break;
                };
                self.session.pace(job.len as u64);
                connection.send(Request::ReadRange {
                    path: Vec::new(),
                    source: None,
                    attempt: 0,
                    off: job.off,
                    len: job.len as u32,
                })?;
                pending.push_back(job);
            }
            let Some(mut job) = pending.pop_front() else {
                break;
            };
            match conn::ok(connection.recv()?, "read stream range")? {
                Response::Block { off, hash, data }
                    if off == job.off
                        && data.len() == job.len
                        && self.controls.settings.matches(&data, hash) =>
                {
                    job.data = data.into_vec()
                }
                _ => bail!("invalid stream range response"),
            }
            bytes += job.len as u64;
            depth = window.min(depth + 1);
            self.results
                .blocking_send(job)
                .map_err(|_| anyhow::anyhow!("stream output closed"))?;
        }
        if self.args.verbose > 1 && !self.args.quiet {
            crate::output::diagnostic!("stream worker {id}: read {bytes} bytes");
        }
        Ok(())
    }
}
async fn credit(
    budget: &Arc<Semaphore>,
    reserved: Option<&Arc<Semaphore>>,
    bytes: usize,
    cancelled: &AtomicBool,
) -> Result<OwnedSemaphorePermit> {
    let needed = bytes.div_ceil(GRANULE) as u32;
    let acquire = async {
        let shared = budget.clone().acquire_many_owned(needed);
        let Some(reserved) = reserved else {
            return shared.await;
        };
        // Normally use full requests. When the shared window fills,
        // even one data worker must be able to make an independent
        // round trip using just this entry's slice of the window.
        let small = needed.min((super::session::Resources::RESERVED / GRANULE) as u32);
        tokio::select! {
            biased;
            permit = shared => permit,
            permit = reserved.clone().acquire_many_owned(small) => permit,
        }
    };
    tokio::pin!(acquire);
    loop {
        anyhow::ensure!(!cancelled.load(Relaxed), "stream cancelled");
        tokio::select! {
            permit = &mut acquire => return Ok(permit?),
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {},
        }
    }
}

pub(super) async fn run(
    args: Args,
    plan: Plan,
    controls: Arc<Controls>,
    cancelled: Arc<AtomicBool>,
) -> Result<()> {
    // Duplicate inherited descriptors before launching helpers; check placement
    // before opening a named FIFO, which can wait indefinitely for its writer.
    let commit = plan
        .commit_fd
        .map(|fd| fd::Descriptor::open(fd, true, cancelled.clone()))
        .transpose()?;
    let mut input = match &plan.source {
        Some(fd::Source::Descriptor(fd)) => {
            Some(fd::Descriptor::open(*fd, true, cancelled.clone())?)
        }
        _ => None,
    };
    let output = plan
        .as_fd
        .map(|fd| fd::Descriptor::open(fd, false, cancelled.clone()))
        .transpose()?;
    let input_meta = input.as_ref().and_then(fd::Descriptor::metadata);
    if let Some(output) = &output {
        controls.metadata.output(output.metadata().is_some())?;
    }
    if plan.source.is_some() {
        controls.metadata.source(input_meta.clone())?;
        if let Some(size) = input
            .as_ref()
            .map(fd::Descriptor::remaining_len)
            .transpose()?
            .flatten()
        {
            controls.set_size(size);
        }
    }
    if plan.location.is_none() {
        if args.ignore_existing || controls.report.skipped() {
            controls.report.skip();
            return Ok(());
        }
        if args.dry_run {
            return Ok(());
        }
        controls.report.ready();
        if input.is_none() {
            input = Some(
                plan.source
                    .context("missing stream source")?
                    .open(cancelled.clone())
                    .await?,
            );
        }
        return direct(
            input.context("missing stream input")?,
            output.context("missing stream output")?,
            commit,
            controls,
            None,
        )
        .await;
    }
    let session = if plan.location.as_ref().unwrap().host.is_none() {
        Session::connect(&args, plan.location.as_ref().unwrap())?
    } else {
        let (args, location) = (args.clone(), plan.location.clone().unwrap());
        tokio::task::spawn_blocking(move || Session::connect(&args, &location)).await??
    };
    execute(
        session, plan, controls, cancelled, input, output, commit, input_meta, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute(
    session: Arc<Session>,
    plan: Plan,
    controls: Arc<Controls>,
    cancelled: Arc<AtomicBool>,
    mut input: Option<fd::Descriptor>,
    mut output: Option<fd::Descriptor>,
    mut commit: Option<fd::Descriptor>,
    input_meta: Option<crate::proto::Meta>,
    callback: Option<Arc<crate::stream_mapping::Payload>>,
) -> Result<()> {
    let _cancel = fd::CancelOnDrop(cancelled.clone());
    let args = &session.args;
    let single = callback.is_none();
    if !single {
        Controls::record_ranges(args, &controls.progress, controls.settings.request_size);
    }
    let background = session.endpoint.is_remote() || !single;
    let prepared = if !background {
        prepare(session.clone(), &plan, &controls, input_meta, single)?
    } else {
        let (s, p, c) = (session.clone(), plan.clone(), controls.clone());
        tokio::task::spawn_blocking(move || prepare(s, &p, &c, input_meta, single)).await??
    };
    let Some(mut prepared) = prepared else {
        anyhow::ensure!(
            callback.is_none() || input.is_none(),
            "stream destination changed after producer admission"
        );
        crate::process::signals::mark_operation_complete();
        return Ok(());
    };
    controls.report.ready();
    if let Some(payload) = callback.as_ref().filter(|_| input.is_none()) {
        let upload = plan.source.is_some();
        let (descriptor, acknowledge) = payload.open(upload, cancelled.clone())?;
        if upload {
            input = Some(descriptor);
        } else {
            output = Some(descriptor);
        }
        commit = Some(acknowledge);
    }
    if let Some(source @ fd::Source::Pipe { .. }) = plan.source.clone() {
        input = Some(source.open(cancelled.clone()).await?);
    }
    let retirements: Vec<_> = input
        .iter()
        .chain(output.iter())
        .chain(commit.iter())
        .filter_map(fd::Descriptor::retirement)
        .collect();
    let metadata_output = output
        .as_ref()
        .filter(|_| controls.metadata.preserve != 0)
        .map(fd::Descriptor::metadata_file)
        .transpose()?
        .flatten();
    // The entries of a mapping share their workers. One that took more than it
    // starts with could leave none to another.
    let mut most = if single {
        prepared.worker_limit
    } else {
        prepared.workers
    };
    let mut knows_most = most == prepared.workers;
    let files = if knows_most {
        None
    } else {
        Descriptors::current()
    };
    let budget = session.budget.clone();
    let reserved = session.reserved();
    let (jobs_tx, jobs_rx) = mpsc::channel(QUEUE);
    let (results_tx, mut results_rx) = mpsc::channel(QUEUE);
    if let Some(history) = controls.progress.tuning_history.get() {
        let local = crate::conn::Endpoint::local();
        let (source, destination) = if input.is_some() {
            (&local, &session.endpoint)
        } else {
            (&session.endpoint, &local)
        };
        let key = tune::history::endpoint_context_key(
            history,
            source,
            destination,
            None,
            None,
            "descriptor".into(),
        );
        history.context(&key);
        history.event("context", serde_json::json!({"key":key}));
    }
    let gate = tune::Gate::new(prepared.first);
    if let Some(history) = controls.progress.tuning_history.get() {
        gate.set_history(history.clone());
        history.event("workers_start",serde_json::json!({"workers":prepared.workers,"active":prepared.first,"automatic":args.transfer.connections_default}));
    }
    let (finish_workers, draining) = tokio::sync::watch::channel(false);
    let alone = prepared.first < prepared.workers;
    let ready = Arc::new(tokio::sync::Notify::new());
    let workers = Workers {
        session: session.clone(),
        ticket: prepared.ticket,
        args: Arc::new(args.clone()),
        controls: controls.clone(),
        jobs: Arc::new(Mutex::new(jobs_rx)),
        results: results_tx,
        gate: gate.clone(),
        cancelled: cancelled.clone(),
        draining,
        all_taken: Arc::default(),
        ready: ready.clone(),
        upload: input.is_some(),
        single,
        runtime: tokio::runtime::Handle::current(),
        logins: Arc::default(),
        channels: Arc::default(),
        trial: Arc::default(),
        long: Arc::default(),
        first: if alone { prepared.first } else { usize::MAX },
        sharing: prepared.sharing,
        told: Arc::default(),
    };
    let mut tasks = tokio::task::JoinSet::new();
    // How many workers no longer care whether the stream drains.
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let spawn = |tasks: &mut tokio::task::JoinSet<Result<()>>, id| {
        let worker = workers.clone();
        let started = started.clone();
        tasks.spawn(async move {
            let result = async {
                let Some(permit) = worker
                    .session
                    .worker_permit(id, &worker.cancelled, worker.draining.clone())
                    .await?
                else {
                    return Ok(true);
                };
                started.fetch_add(1, Relaxed);
                let joining = if worker.is_trial(id) {
                    worker.try_out(id).await?
                } else if id >= worker.first {
                    worker.join(id).await?
                } else {
                    Joining::Connects
                };
                let joined = match joining {
                    Joining::Joined(conn) => Some(conn),
                    Joining::Connects => None,
                    Joining::Refused => return Ok(false),
                    Joining::Unneeded => return Ok(true),
                };
                let (result_tx, result_rx) = tokio::sync::oneshot::channel();
                let running = worker.clone();
                // Reserve shared capacity before creating a thread. Workers
                // cannot use Tokio's blocking pool: payload I/O needs it too.
                let thread = std::thread::Builder::new()
                    .name(format!("stream-{id}"))
                    .spawn(move || {
                        let _ = result_tx.send(running.run(id, joined, permit));
                    });
                let thread = match thread {
                    Err(error) if worker.is_trial(id) => {
                        without_worker(id, &error.into());
                        return Ok(false);
                    }
                    thread => thread.context("start stream data worker")?,
                };
                let result = result_rx.await;
                thread
                    .join()
                    .map_err(|_| anyhow::anyhow!("stream worker panicked"))?;
                result.context("stream worker stopped")?
            }
            .await;
            match result {
                Ok(false) => worker.gate.mark_failed(id),
                _ => worker.gate.mark_absent(id),
            }
            result.map(drop)
        });
    };
    for id in gate.begin_warming(prepared.first) {
        spawn(&mut tasks, id);
    }
    // The queue may hold less, if the requests are small.
    let one_login = ONE_LOGIN.min((QUEUE / 2 * controls.settings.request_size) as u64);
    let behind = Arc::new(tokio::sync::Notify::new());
    let first_is_behind = behind.clone();
    let tuner = |workers, most| tune::Policy::new(workers, 1, most).require_gain();
    let mut policy = tuner(prepared.first, most);
    let sample = tune::sample_interval();
    let mut trace = tune::trace::Trace::new(
        controls.progress.tuning_history.get().cloned(),
        &policy,
        sample,
    );
    let mut sampler = tune::Sampler::default();
    let mut interval = tokio::time::interval(sample);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last = (Instant::now(), controls.progress.bytes_done.load(Relaxed));
    let transfer = async {
        // An entry must have a worker before reserving shared payload memory:
        // queued entries must not starve the entries holding the connections.
        // A single stream has no others. How much of it there is decides how
        // many workers it needs, so find that out meanwhile.
        if !alone {
            ready.notified().await;
        }
        let size = if let Some(mut input) = input {
            // It may block for as long as the producer does, so it must not
            // hold the session.
            let (controls, budget, resources, cancelled) = (
                controls.clone(),
                budget.clone(),
                session.resources(),
                cancelled.clone(),
            );
            let runtime = tokio::runtime::Handle::current();
            let long = workers.long.clone();
            let size = tokio::task::spawn_blocking(move || -> Result<u64> {
                let mut off = 0u64;
                let mut check = controls.expected.start();
                // One worker is at it, and may get others.
                let (began_alone, mut alone) = (alone, alone);
                loop {
                    let needed = controls.settings.request_size.div_ceil(GRANULE);
                    let waiting = off - controls.progress.bytes_done.load(Relaxed).min(off);
                    if waiting > LONG
                        || jobs_tx.capacity() == 0
                        || budget.available_permits() < needed
                    {
                        long.send_if_modified(|long| !std::mem::replace(long, true));
                    }
                    // Reserve one request, not request-size times depth. Only
                    // bytes actually read become initialized buffer contents.
                    let permit = runtime.block_on(credit(
                        &budget,
                        reserved.as_ref(),
                        controls.settings.request_size,
                        &cancelled,
                    ))?;
                    // How much waits for that worker shows whether it keeps up,
                    // and later, whether the stream is long. Small pieces would
                    // fill the queue before, and while others wait, one can as
                    // well become larger.
                    let unsent = |more: usize| {
                        let sent = controls.progress.bytes_done.load(Relaxed);
                        (off + more as u64).saturating_sub(sent)
                    };
                    let data = input.read_while(
                        controls
                            .settings
                            .request_size
                            .min(permit.num_permits() * GRANULE),
                        resources.buffer(),
                        |piece| {
                            let room = jobs_tx.capacity();
                            if alone && room < QUEUE && unsent(piece) <= one_login
                                || began_alone && room <= QUEUE / 2
                            {
                                fd::More::Wait
                            } else {
                                fd::More::Stop
                            }
                        },
                    )?;
                    if data.is_empty() {
                        break;
                    }
                    let len = data.len();
                    if alone && unsent(len) > one_login {
                        alone = false;
                        first_is_behind.notify_one();
                    }
                    check.add(&data)?;
                    jobs_tx
                        .blocking_send(Job {
                            off,
                            len,
                            data,
                            _credit: permit,
                        })
                        .map_err(|_| anyhow::anyhow!("stream workers stopped"))?;
                    off = off
                        .checked_add(len as u64)
                        .context("stream length overflow")?;
                }
                check.finish()
            })
            .await??;
            // It may have ended right after it asked for others. They come
            // before this in the loop below.
            tokio::task::yield_now().await;
            size
        } else {
            let size = prepared
                .size
                .context("stream source did not report its length")?;
            let feeder = async {
                let mut off = 0;
                while off < size {
                    let len = (size - off).min(controls.settings.request_size as u64) as usize;
                    let permit = credit(&budget, reserved.as_ref(), len, &cancelled).await?;
                    let len = len.min(permit.num_permits() * GRANULE);
                    jobs_tx
                        .send(Job {
                            off,
                            len,
                            data: Vec::new(),
                            _credit: permit,
                        })
                        .await
                        .map_err(|_| anyhow::anyhow!("stream workers stopped"))?;
                    off += len as u64;
                }
                drop(jobs_tx);
                Ok::<_, anyhow::Error>(())
            };
            let writer = async {
                let mut output = output.context("missing stream output")?;
                let mut next = 0u64;
                let mut check = controls.expected.start();
                let mut ready = BTreeMap::new();
                while next < size {
                    let job = results_rx
                        .recv()
                        .await
                        .context("stream workers stopped before EOF")?;
                    anyhow::ensure!(
                        job.off >= next && !ready.contains_key(&job.off),
                        "duplicate stream range"
                    );
                    ready.insert(job.off, job);
                    while let Some(job) = ready.remove(&next) {
                        check.add(&job.data)?;
                        output = output.write_chunk(job.data.into()).await?;
                        controls.add_bytes(job.len as u64);
                        next += job.len as u64;
                    }
                }
                check.finish()?;
                if output.metadata().is_none() {
                    return Ok(());
                }
                tokio::task::spawn_blocking(move || output.check_writes()).await?
            };
            tokio::try_join!(feeder, writer)?;
            size
        };
        Ok::<_, anyhow::Error>(size)
    };
    let mut transfer = Box::pin(transfer);
    let result = async {
        let mut others_start = !alone;
        let mut room = None;
        let mut failed_trials = 0;
        let mut one_is_enough = std::pin::pin!(tokio::time::timeout(PATIENCE, behind.notified()));
        let size = loop {
            tokio::select! {
                biased;
                value = tasks.join_next(), if !tasks.is_empty() => { value.unwrap()??; }
                // Unless the one is done already.
                _ = &mut one_is_enough, if !others_start && !tasks.is_empty() => {
                    others_start = true;
                    say_workers(args, prepared.workers);
                    policy = tuner(prepared.workers, most);
                    gate.set_active(policy.n);
                    trace.transition(&policy, "one_worker_is_not_enough");
                    last = (Instant::now(), controls.progress.bytes_done.load(Relaxed));
                    for id in gate.begin_warming(policy.n) { spawn(&mut tasks, id); }
                }
                value = &mut transfer => break value?,
                _ = interval.tick(), if args.transfer.connections_default && others_start && failed_trials < FAILED_TRIALS => {
                    let now = (Instant::now(), controls.progress.bytes_done.load(Relaxed));
                    let elapsed = now.0.duration_since(last.0).as_secs_f64();
                    if policy.n > gate.active() {
                        if gate.permanent_failure_through(policy.n) {
                            trace.cancel(&mut policy, "candidate_setup_failed", None, sample);
                            let active = gate.active();
                            failed_trials += 1;
                            // It may have wanted to go back up after a trial with fewer.
                            if policy.n != active { policy = tuner(active, most); }
                            gate.set_connect_target(active);
                            sampler.reset(); last = now; continue;
                        }
                        // One that was still leaving when the trial began. Any
                        // other has left since there is nothing more to do.
                        for id in gate.begin_warming(policy.n) {
                            if workers.is_trial(id) { spawn(&mut tasks, id); } else { gate.mark_absent(id); }
                        }
                    }
                    if !gate.ready_through(policy.n) {
                        trace.sample((last.1,0),(now.1,0),elapsed,&policy,&gate,"workers_connecting",None);
                        trace.waiting("workers_connecting",&policy);
                        continue;
                    }
                    if gate.active() != policy.n {
                        trace.sample((last.1,0),(now.1,0),elapsed,&policy,&gate,"partial_before_activation",None);
                        gate.set_active(policy.n); policy.activated();
                        trace.transition(&policy,"candidate_ready");
                        sampler.reset(); last = (Instant::now(), controls.progress.bytes_done.load(Relaxed)); continue;
                    }
                    if elapsed < sample.as_secs_f64() / 2.0 { continue; }
                    if !knows_most {
                        // The copy goes on meanwhile.
                        let asked = room.get_or_insert_with(|| {
                            let (session, upload) = (session.clone(), workers.upload);
                            tokio::task::spawn_blocking(move || Room::of(&session, files, upload))
                        });
                        if asked.is_finished() {
                            let room = asked.await?;
                            knows_most = true;
                            // It has as many as it starts with.
                            let there_is = room.memory.min(room.files).max(prepared.workers);
                            if there_is < most {
                                most = there_is;
                                policy = tuner(gate.active(), most);
                                if room.files < room.memory {
                                    let quiet = args.quiet;
                                    let (machine, limit) = room.tightest;
                                    gate.limit_descriptors(there_is, move || if !quiet {
                                        crate::output::diagnostic!("{}", crate::open_files::few_workers(machine.as_deref(), limit, there_is));
                                    });
                                }
                            }
                        }
                    }
                    if workers.is_held_up() {
                        trace.sample((last.1,0),(now.1,0),elapsed,&policy,&gate,"work_limited",None);
                        sampler.reset(); last = now; continue;
                    }
                    let rate = (now.1.saturating_sub(last.1)) as f64 / elapsed;
                    let score = sampler.push(rate);
                    trace.sample((last.1,0),(now.1,0),elapsed,&policy,&gate,sampler.last_status,score);
                    last = now;
                    if let Some(score) = score.filter(|_| knows_most) {
                        trace.observe(&mut policy,score,sampler.last_status);
                        let target = policy.n;
                        if target != gate.active() {
                            if target < gate.active() {
                                gate.set_active(target); gate.set_connect_target(target); policy.activated();
                                trace.transition(&policy,"decrease_activated");
                            } else {
                                // Also of workers that failed after their trial.
                                gate.clear_failed_from(gate.active());
                                *workers.trial.lock().unwrap() = Default::default();
                                // Otherwise the new workers would leave again.
                                gate.set_connect_target(target);
                            }
                            for id in gate.begin_warming(target) { spawn(&mut tasks, id); }
                            sampler.reset();
                        }
                    }
                }
            }
        };
        let unsent = || size.saturating_sub(controls.progress.bytes_done.load(Relaxed));
        // While draining, no worker starts any more. The first has to write
        // what was read ahead, and the others help while much still waits.
        let missing = || match started.load(Relaxed) {
            0 => size > 0,
            started => others_start && started < prepared.workers && unsent() > one_login,
        };
        while alone && missing() {
            tokio::select! {
                value = tasks.join_next(), if !tasks.is_empty() => { value.unwrap()??; }
                () = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
            }
        }
        finish_workers.send_replace(true);
        // Those that wait for the tuner now leave at once, and no others begin.
        gate.set_connect_target(gate.active());
        while let Some(result) = tasks.join_next().await { result??; }
        let mut commit = commit;
        if workers.upload {
            fd::await_commit(commit.take()).await?;
        }
        let is_cancelled = cancelled.clone();
        let mut finish = move || prepared.entry.finish(size, &is_cancelled);
        if background {
            tokio::task::spawn_blocking(finish).await??;
        } else {
            finish()?;
        }
        if !workers.upload {
            if let Some(payload) = &callback { payload.transferred(None)?; }
            fd::await_commit(commit).await?;
        }
        if let Some(output) = metadata_output {
            controls.metadata.apply(&output, prepared.source_meta)?;
        }
        crate::process::signals::mark_operation_complete();
        Ok(())
    }.await;
    finish_workers.send_replace(true);
    if result.is_err() {
        cancelled.store(true, Relaxed);
        // The shared session budget remains available to other entries.
    }
    drop(transfer);
    // Nor can one go on to wait for the consumer.
    drop(results_rx);
    while let Some(joined) = tasks.join_next().await {
        // Preserve the first copy error; these joins only retire its workers.
        let _ = joined;
    }
    // No worker can consume queued jobs now. Release the remaining receiver
    // so a producer blocked in blocking_send wakes and drops its descriptor.
    drop(workers);
    for retired in retirements {
        retired.wait().await;
    }
    let callback_result = callback
        .map(|payload| payload.transferred(result.as_ref().err()))
        .transpose();
    trace.sample(
        (last.1, 0),
        (controls.progress.bytes_done.load(Relaxed), 0),
        last.0.elapsed().as_secs_f64(),
        &policy,
        &gate,
        "final_partial",
        None,
    );
    trace.end(&policy, result.is_err() || callback_result.is_err());
    callback_result?;
    result
}
pub(crate) async fn direct(
    mut input: fd::Descriptor,
    mut output: fd::Descriptor,
    commit: Option<fd::Descriptor>,
    controls: Arc<Controls>,
    budget: Option<Arc<Semaphore>>,
) -> Result<()> {
    let source_meta = input.metadata();
    let mut check = controls.expected.start();
    loop {
        let mut size = controls.settings.request_size;
        // A direct pair has only one outstanding buffer. If sibling
        // streams filled the window, use this entry's reserved slice.
        let credit = budget.as_ref().and_then(|shared| {
            shared
                .clone()
                .try_acquire_many_owned(size.div_ceil(GRANULE) as u32)
                .ok()
        });
        if budget.is_some() && credit.is_none() {
            size = size.min(super::session::Resources::RESERVED);
        }
        let (next, data) = input.read_available(size).await?;
        input = next;
        if data.is_empty() {
            break;
        }
        controls.pace(data.len() as u64).await;
        let len = data.len();
        check.add(&data)?;
        output = output.write_chunk(data).await?;
        controls.add_bytes(len as u64);
    }
    check.finish()?;
    fd::await_commit(commit).await?;
    output.apply_metadata(controls.metadata, source_meta)
}

#[cfg(test)]
mod tests;
