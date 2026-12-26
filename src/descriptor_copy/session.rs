//! Endpoint lifetime and transport resources shared by stream entries.
mod batches;
use super::{Settings, BUFFER_BYTES, GRANULE};
use crate::{
    cli::{Args, Location},
    conn::{self, Conn, Endpoint},
    descriptor_broker::{DescriptorSessionSlot, DescriptorTicket},
    proto::{Request, Response},
};
use anyhow::Result;
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::sync::Semaphore;

struct Control {
    connection: Box<dyn Conn>,
    pending_abort: bool,
}
impl Control {
    fn send_aborts(&mut self, entries: Vec<u64>) -> Result<()> {
        // Many producers can abandon their reservations in one control
        // turn. Sending one abort per entry could fill the reply queue
        // before we have a chance to drain it.
        if !entries.is_empty() {
            self.connection
                .send(Request::DescriptorCopy(super::Operation::Abort(entries)))?;
            self.pending_abort = true;
        }
        Ok(())
    }
    fn drain(&mut self) -> Result<()> {
        if self.pending_abort {
            let reply = self.connection.recv()?;
            self.pending_abort = false;
            conn::ok(reply, "abort stream entry")?;
        }
        Ok(())
    }
    fn flush_aborts(&mut self, entries: Vec<u64>) -> Result<()> {
        self.drain()?;
        self.send_aborts(entries)?;
        self.drain()
    }
}

struct LocalSession(DescriptorSessionSlot);
impl Drop for LocalSession {
    fn drop(&mut self) {
        self.0.close();
    }
}
pub(crate) struct Resources {
    workers: Arc<Semaphore>,
    first: Option<Arc<Semaphore>>,
    dedicated: Option<Arc<Semaphore>>,
    pub(super) per_entry: usize,
    pub budget: Arc<Semaphore>,
    buffers: Mutex<VecDeque<Vec<u8>>>,
    bandwidth: Option<Arc<crate::bwlimit::BandwidthLimit>>,
}
impl Resources {
    pub fn new(args: &Args) -> Arc<Self> {
        Self::for_entries(args, 1)
    }

    // Part of the existing window, enough to keep one pipe moving even
    // when other callbacks have stopped consuming their buffered ranges.
    pub(super) const RESERVED: usize = 64 << 10;

    // Take the callback's reservation before application code can start.
    // Only when the first-worker and extra pools overlap do we need to
    // account for this here. Borrowing one shared worker for each entry
    // beyond the dedicated pool keeps their sum within the copy ceiling.
    pub(super) async fn reserve_worker(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let dedicated = self.dedicated.as_ref()?;
        let permit = tokio::select! {
            biased;
            permit = dedicated.clone().acquire_owned() => permit,
            permit = self.workers.clone().acquire_owned() => permit,
        };
        Some(permit.expect("worker pool stays open"))
    }

    pub fn worker_limit(args: &Args) -> usize {
        if args.transfer.connections_default {
            let limit = args.automatic_worker_limit();
            if args.streams.mapping_fd.is_some() {
                limit.min(crate::server::MAX_WORKER_CONNECTIONS)
            } else {
                limit
            }
        } else {
            args.transfer.connections
        }
        .min(Semaphore::MAX_PERMITS)
    }

    pub fn for_entries(args: &Args, live: usize) -> Arc<Self> {
        let workers = Self::worker_limit(args);
        // A producer can be waiting at a barrier after a write. A
        // consumer can be holding a lock across reads. Neither may
        // depend on getting a worker back from a sibling. Reserve one
        // per admitted entry within the user's worker limit. The live
        // callback bound already budgets descriptors for that worker.
        let first = if live > 1 { live.min(workers) } else { 0 };
        // Only the starting cohort needs unconditional reservations.
        // A worker for a future callback is still available for ranges
        // of a running one until we choose to admit that callback.
        let mut extra = workers - first.min(args.streams.concurrency());
        if first != 0 && args.transfer.connections_default {
            // Every large entry starts its own range workers. Share
            // the remaining capacity across the entire mapping,
            // including streams promoted from unknown-length input.
            let request =
                args.transfer
                    .tuning_options
                    .unwrap_or_default()
                    .streaming_request_size(super::CHUNK as u64, None) as usize;
            extra = extra
                .min(BUFFER_BYTES.div_ceil(request))
                .min(crate::resources::Capacity::current().workers());
            if let Some(files) = crate::resources::Descriptors::current() {
                extra = extra.min(files.source_workers(1));
            }
        }
        let dedicated = workers - extra;
        let shared = BUFFER_BYTES - if first == 0 { 0 } else { live * Self::RESERVED };
        Arc::new(Self {
            first: (first > 0).then(|| Arc::new(Semaphore::new(first))),
            dedicated: (dedicated < first).then(|| Arc::new(Semaphore::new(dedicated))),
            per_entry: extra + usize::from(first > 0),
            workers: Arc::new(Semaphore::new(extra)),
            budget: Arc::new(Semaphore::new(shared / GRANULE)),
            buffers: Mutex::new(VecDeque::new()),
            bandwidth: (args.transfer.bwlimit_bytes != 0).then(|| {
                Arc::new(crate::bwlimit::BandwidthLimit::new(
                    args.transfer.bwlimit_bytes,
                ))
            }),
        })
    }
    pub fn buffer(&self) -> Vec<u8> {
        let mut buffers = self.buffers.lock().unwrap();
        buffers.pop_front().unwrap_or_default()
    }
    pub fn bandwidth(&self) -> Option<Arc<crate::bwlimit::BandwidthLimit>> {
        self.bandwidth.clone()
    }
}
pub(crate) struct Session {
    pub args: Args,
    abandoned: Mutex<Vec<u64>>,
    next_entry: AtomicU64,
    // Idle data connections. Callers hold a `Resources.workers` permit for
    // each leased one, so that semaphore bounds them.
    connections: Mutex<Vec<Box<dyn Conn>>>,
    // Closed after those connections: some of them can be sessions on its SSH
    // login, which ends only after them.
    control: Mutex<Control>,
    /// Range opens and finishes use the same connection as the batch pump.
    waiting: std::sync::atomic::AtomicUsize,
    turn: std::sync::Condvar,
    batches: Mutex<Option<std::sync::mpsc::Sender<batches::Submission>>>,
    // It holds the directory with that login's socket.
    pub endpoint: Endpoint,
    data_started: Mutex<bool>,
    pub budget: Arc<Semaphore>,
    // Keep the previous FIFO reuse order as entries share the buffer cache.
    resources: Arc<Resources>,
    // Drop connections before closing the broker.
    _local: Option<LocalSession>,
    #[cfg(test)]
    pub connections_created: AtomicU64,
}
impl Session {
    pub fn connect(args: &Args, location: &Location) -> Result<Arc<Self>> {
        Self::connect_shared(args, location, Resources::new(args))
    }
    pub fn connect_shared(
        args: &Args,
        location: &Location,
        resources: Arc<Resources>,
    ) -> Result<Arc<Self>> {
        let local = location
            .host
            .is_none()
            .then(DescriptorSessionSlot::managed)
            .transpose()?
            .map(LocalSession);
        let endpoint = match &local {
            Some(local) => Endpoint::Local {
                descriptor_session: local.0.clone(),
            },
            None => match crate::destination::account_copy::approved_operation(location, args)? {
                Some(spec) => Endpoint::Remote(spec),
                None => crate::transfer::endpoint(location, args)?,
            },
        };
        anyhow::ensure!(
            args.tcp_congestion.is_none() || endpoint.is_remote(),
            "--tcp-congestion applies only to copies with a remote endpoint"
        );
        let control = endpoint.connect_control(args.compress)?;
        Ok(Arc::new(Self {
            endpoint,
            args: args.clone(),
            control: Mutex::new(Control {
                connection: control,
                pending_abort: false,
            }),
            batches: Mutex::new(None),
            waiting: Default::default(),
            turn: Default::default(),
            abandoned: Mutex::new(Vec::new()),
            next_entry: AtomicU64::new(1),
            connections: Mutex::new(Vec::new()),
            data_started: Mutex::new(false),
            budget: resources.budget.clone(),
            resources,
            _local: local,
            #[cfg(test)]
            connections_created: AtomicU64::new(0),
        }))
    }
    pub(super) fn entry(self: &Arc<Self>) -> Result<Entry> {
        let id = self
            .next_entry
            .fetch_update(Relaxed, Relaxed, |id| id.checked_add(1))
            .map_err(|_| anyhow::anyhow!("stream entry identifiers exhausted"))?;
        Ok(Entry {
            session: self.clone(),
            id,
            complete: true,
        })
    }
    fn abandoned(&self) -> Vec<u64> {
        std::mem::take(&mut *self.abandoned.lock().unwrap())
    }
    pub fn call(&self, request: Request) -> Result<Response> {
        self.call_unless(&AtomicBool::new(false), request)
    }
    fn control(&self) -> std::sync::MutexGuard<'_, Control> {
        self.waiting.fetch_add(1, Relaxed);
        let control = self.control.lock().unwrap();
        if self.waiting.fetch_sub(1, Relaxed) == 1 {
            self.turn.notify_one();
        }
        control
    }
    /// The same unless the copy is `cancelled` by the time it is this call's
    /// turn, or all copies are.
    fn call_unless(&self, cancelled: &AtomicBool, request: Request) -> Result<Response> {
        let mut control = self.control();
        control.flush_aborts(self.abandoned())?;
        let is_cancelled =
            cancelled.load(Relaxed) || crate::process::signals::operation_is_cancelled();
        anyhow::ensure!(!is_cancelled, "stream cancelled");
        control.connection.call(request)
    }
    fn abandon(&self, entry: u64) {
        self.abandoned.lock().unwrap().push(entry);
        // Dropping an entry must not wait behind another entry's control call,
        // or wait for an abort reply from an unresponsive helper. Flush now if
        // idle; otherwise the next control call flushes and checks the replies.
        // Closing the session itself also discards all unpublished entries.
        if let Ok(mut control) = self.control.try_lock() {
            if !control.pending_abort {
                let _ = control.send_aborts(self.abandoned());
            }
        }
    }
    pub fn start_data(&self) -> Result<()> {
        let mut started = self.data_started.lock().unwrap();
        if *started {
            return Ok(());
        }
        if let Endpoint::Remote(spec) = &self.endpoint {
            if !self.args.no_tcp && spec.tcp.lock().unwrap().is_none() {
                let mut control = self.control();
                control.flush_aborts(self.abandoned())?;
                // Serialize both the check and listener setup across entry opens.
                if spec.tcp.lock().unwrap().is_some() {
                    return Ok(());
                }
                let result = spec
                    .begin_tcp_setup(
                        &mut *control.connection,
                        self.args.no_tcp_encryption,
                        conn::parse_ports(&self.args.tcp_ports)?,
                        self.args.tcp_congestion.as_deref(),
                        None,
                    )
                    .and_then(|pending| spec.finish_tcp_setup(pending));
                if let Err(error) = result {
                    if conn::is_tcp_congestion_error(&error) {
                        return Err(error);
                    }
                    if !self.args.quiet && !crate::process::signals::operation_is_cancelled() {
                        crate::output::diagnostic!(
                            "syq: stream data over SSH (TCP setup failed: {error:#})"
                        );
                    }
                }
            }
        }
        *started = true;
        Ok(())
    }
    pub(super) async fn worker_permit(
        &self,
        id: usize,
        cancelled: &AtomicBool,
        mut draining: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        // Queue once, before creating an OS thread. Entries waiting for shared
        // capacity must neither consume threads nor jump ahead of one another.
        let permits = if id == 0 {
            self.resources
                .first
                .as_ref()
                .unwrap_or(&self.resources.workers)
        } else {
            &self.resources.workers
        };
        let acquire = permits.clone().acquire_owned();
        tokio::pin!(acquire);
        loop {
            anyhow::ensure!(!cancelled.load(Relaxed), "stream cancelled");
            if *draining.borrow() {
                return Ok(None);
            }
            tokio::select! {
                permit = &mut acquire => {
                    let permit = permit?;
                    anyhow::ensure!(!cancelled.load(Relaxed), "stream cancelled");
                    return Ok((!*draining.borrow()).then_some(permit));
                },
                // A sibling may own all spare permits. Publication must
                // not wait for it or for the cancellation timer.
                _ = draining.changed() => return Ok(None),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {},
            }
        }
    }
    pub(super) fn worker(
        self: &Arc<Self>,
        ticket: DescriptorTicket,
        settings: Settings,
        first: bool,
        login: Option<Box<dyn Conn>>,
        cancelled: &AtomicBool,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<Worker> {
        anyhow::ensure!(!cancelled.load(Relaxed), "stream cancelled");
        let cached = match &login {
            Some(_) => None,
            None => self.connections.lock().unwrap().pop(),
        };
        let mut worker = Worker {
            session: self.clone(),
            connection: None,
            reusable: false,
            _permit: permit,
        };
        worker.connection = Some(if let Some(login) = login {
            login
        } else if let Some(mut connection) = cached {
            // Release was sent after the previous entry's checked fence. Send
            // the new bind before draining both replies, costing just one RTT.
            connection.send(Request::BindStream(Some((ticket, settings))))?;
            conn::ok(connection.recv()?, "release stream entry")?;
            conn::ok(connection.recv()?, "bind stream entry")?;
            connection
        } else {
            let connection =
                self.endpoint
                    .connect_stream(self.args.compress, ticket, settings, first)?;
            #[cfg(test)]
            self.connections_created.fetch_add(1, Relaxed);
            connection
        });
        Ok(worker)
    }
    pub fn resources(&self) -> Arc<Resources> {
        self.resources.clone()
    }

    pub(super) fn reserved(&self) -> Option<Arc<Semaphore>> {
        self.resources
            .first
            .as_ref()
            .map(|_| Arc::new(Semaphore::new(Resources::RESERVED / GRANULE)))
    }
    pub fn recycle(&self, mut buffer: Vec<u8>) {
        let mut buffers = self.resources.buffers.lock().unwrap();
        let held = buffers.iter().map(Vec::capacity).sum::<usize>();
        if held.saturating_add(buffer.capacity()) <= BUFFER_BYTES {
            buffer.clear();
            buffers.push_back(buffer);
        }
    }
    pub fn pace(&self, bytes: u64) {
        if let Some(limit) = &self.resources.bandwidth {
            limit.wait(bytes);
        }
    }
}

pub(super) struct Entry {
    pub session: Arc<Session>,
    pub id: u64,
    complete: bool,
}
impl Entry {
    pub fn opened(&mut self) {
        self.complete = false;
    }
    pub fn consumed(&mut self) {
        self.complete = true;
    }
    /// Publish what was copied. A signal does not end the thread that does this.
    pub fn finish(&mut self, size: u64, cancelled: &AtomicBool) -> Result<()> {
        let finish = Request::DescriptorCopy(super::Operation::Finish {
            entry: self.id,
            size,
        });
        conn::ok(
            self.session.call_unless(cancelled, finish)?,
            "finish stream",
        )?;
        self.complete = true;
        Ok(())
    }
}
impl Drop for Entry {
    fn drop(&mut self) {
        if !self.complete {
            self.session.abandon(self.id);
        }
    }
}
pub(super) struct Worker {
    // Closed before what may be the last use of the session.
    connection: Option<Box<dyn Conn>>,
    session: Arc<Session>,
    reusable: bool,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl Worker {
    pub fn connection(&mut self) -> &mut dyn Conn {
        &mut **self.connection.as_mut().unwrap()
    }
    pub fn completed(&mut self) -> Result<()> {
        // Do not keep old files (or aborted staging disk space) pinned while
        // idle. Its reply is drained before this connection serves a new job.
        self.connection().send(Request::BindStream(None))?;
        self.reusable = true;
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        if self.reusable {
            self.session
                .connections
                .lock()
                .unwrap()
                .push(self.connection.take().expect("completed worker connection"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_finished_stream_immediately_retires_queued_workers() {
        let dir = crate::test_support::tempdir().unwrap();
        let session = upload_to(dir.path());
        let permits = &session.resources.workers;
        permits.forget_permits(permits.available_permits());
        let (finish, draining) = tokio::sync::watch::channel(false);
        let cancelled = AtomicBool::new(false);
        let mut queued = std::pin::pin!(session.worker_permit(1, &cancelled, draining));
        tokio::select! {
            biased;
            _ = &mut queued => panic!("a worker started while the pool was full"),
            _ = std::future::ready(()) => (),
        }
        let now = tokio::time::Instant::now();
        finish.send_replace(true);
        assert!(queued.await.unwrap().is_none());
        assert_eq!(now.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn future_callbacks_leave_idle_workers_available_to_active_ranges() {
        let mut args = Args::parse_args(&[
            "cp".into(),
            "--src-fd".into(),
            "0".into(),
            "--as".into(),
            "file".into(),
        ])
        .unwrap();
        args.streams.mapping_fd = Some(3);
        assert!(Resources::worker_limit(&args) <= crate::server::MAX_WORKER_CONNECTIONS);
        args.transfer.connections_default = false;
        args.transfer.connections = 16;
        let resources = Resources::for_entries(&args, 16);
        let mut reservations = Vec::new();
        for n in 1usize..=16 {
            reservations.push(resources.reserve_worker().await);
            assert_eq!(resources.workers.available_permits(), 16 - n.max(4));
        }
        assert!(resources.workers.try_acquire().is_err());
        reservations.truncate(4);
        assert_eq!(resources.workers.available_permits(), 12);
        // A callback in the original group can finish while the later
        // ones are working. We can still admit its replacement.
        let ranges = resources.workers.try_acquire_many(12).unwrap();
        drop(reservations.pop());
        let _next = resources.reserve_worker().await;
        drop(ranges);
        assert_eq!(resources.workers.available_permits(), 12);
    }

    #[derive(Default)]
    pub(super) struct Unresponsive {
        reads: Arc<AtomicU64>,
    }
    impl Conn for Unresponsive {
        fn send(&mut self, _: Request) -> Result<()> {
            Ok(())
        }
        fn recv(&mut self) -> Result<Response> {
            self.reads.fetch_add(1, Relaxed);
            anyhow::bail!("unresponsive helper")
        }
        fn try_recv_with_arrival(&mut self) -> Option<Result<(Response, std::time::Instant)>> {
            Some(self.recv().map(|reply| (reply, std::time::Instant::now())))
        }
        fn scan(
            &mut self,
            _: &[u8],
            _: Option<&crate::proto::RegisteredPath>,
            _: bool,
            _: &[String],
            _: bool,
            _: &mut dyn FnMut(Vec<crate::proto::Entry>) -> Result<()>,
            _: &mut dyn FnMut(Vec<crate::proto::PathBytes>) -> Result<()>,
            _: &mut dyn FnMut(crate::proto::ScanWarning),
        ) -> Result<u64> {
            unreachable!("stream control does not scan")
        }
        fn native_remove(
            &mut self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            _: &[crate::proto::NativeRemoveSelection],
            _: bool,
            _: bool,
            _: usize,
            _: &mut dyn FnMut(Vec<String>) -> Result<()>,
            _: &mut dyn FnMut(Vec<crate::proto::NativeRemoveOutcome>) -> Result<()>,
        ) -> Result<()> {
            unreachable!("stream control does not remove paths")
        }
    }
    pub(super) fn upload_to(directory: &std::path::Path) -> Arc<Session> {
        let args = Args::parse_args(&[
            "cp".into(),
            "--src-fd".into(),
            "0".into(),
            "--as".into(),
            directory.join("file").into_os_string(),
        ])
        .unwrap();
        Session::connect(
            &args,
            args.streams
                .plan
                .as_ref()
                .unwrap()
                .location
                .as_ref()
                .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn a_cancelled_copy_is_not_published() {
        let dir = crate::test_support::tempdir().unwrap();
        let session = upload_to(dir.path());
        let reads = Arc::new(AtomicU64::new(0));
        session.control.lock().unwrap().connection = Box::new(Unresponsive {
            reads: reads.clone(),
        });
        let mut entry = session.entry().unwrap();
        entry.opened();
        let cancelled = Arc::new(AtomicBool::new(false));
        // Another call takes its time, and the signal comes meanwhile.
        let turn = session.control.lock().unwrap();
        let finishes = {
            let cancelled = cancelled.clone();
            std::thread::spawn(move || entry.finish(0, &cancelled).unwrap_err().to_string())
        };
        cancelled.store(true, Relaxed);
        drop(turn);
        assert_eq!(finishes.join().unwrap(), "stream cancelled");
        assert_eq!(reads.load(Relaxed), 0);
    }
    #[tokio::test]
    async fn the_first_batch_entry_gets_the_abort_error() {
        let dir = crate::test_support::tempdir().unwrap();
        let session = upload_to(dir.path());
        session.control.lock().unwrap().connection = Box::<Unresponsive>::default();
        session.abandon(1);
        let error = session
            .submit(
                crate::descriptor_copy::batch::Item::read_for_test(),
                &Arc::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "unresponsive helper");
    }

    #[test]
    fn abandoned_entry_does_not_wait_for_a_control_reply() {
        let dir = crate::test_support::tempdir().unwrap();
        let session = upload_to(dir.path());
        let reads = Arc::new(AtomicU64::new(0));
        session.control.lock().unwrap().connection = Box::new(Unresponsive {
            reads: reads.clone(),
        });
        let mut entry = session.entry().unwrap();
        entry.opened();
        drop(entry);
        assert_eq!(reads.load(Relaxed), 0);
        // A later control operation must check the pending abort reply, so a
        // transport failure cannot be mistaken for the next entry's response.
        assert!(session
            .call(Request::DescriptorCopy(super::super::Operation::Abort(
                vec![999]
            )))
            .unwrap_err()
            .to_string()
            .contains("unresponsive"));
        assert_eq!(reads.load(Relaxed), 1);
    }
}
