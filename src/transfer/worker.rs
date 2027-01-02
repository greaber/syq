use super::*;
use crate::tune::Meter;

mod snapshots;

/// Whether the source is still the file used for snapshot lookup.
enum SnapshotSource {
    Unchanged,
    LookAgain,
    Copy,
}

/// State of the final name when rechecking the source.
pub(super) enum DestinationAtRecheck {
    Unpublished,
    Matched,
    /// This copy has written to it, perhaps not all of it.
    WrittenInPlace,
}

impl DestinationAtRecheck {
    /// After an attempt at `job` that wrote something.
    pub(super) fn written(job: &WorkerJob) -> Self {
        match job.inplace {
            true => Self::WrittenInPlace,
            false => Self::Unpublished,
        }
    }
}

#[derive(Debug)]
pub(super) enum SmallPutResult {
    Published(Option<(u64, u64)>),
    SourceChanged(Box<Option<Entry>>),
}

type SmallPutOutcome = Result<SmallPutResult>;

/// The source of a file could not be hashed to its end, and a recheck found that it has
/// changed. What is there now must replace what the scan found before staging.
#[derive(Debug)]
struct ComparedSourceChanged(Entry);

impl std::fmt::Display for ComparedSourceChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("source changed during transfer")
    }
}

/// The same for a file that the receiver was copying itself, and had begun to write.
#[derive(Debug)]
struct CopiedSourceChanged(Entry);

impl std::fmt::Display for CopiedSourceChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("source changed during transfer")
    }
}

pub(super) struct RangeFlight {
    pub(super) handle: RangeHandle,
    pub(super) start: u64,
    pub(super) pending: usize,
    /// How much of it from `start` on the receiver has written, without a gap.
    pub(super) credited: u64,
    split_block: Option<u64>,
}

impl RangeFlight {
    pub(super) fn new(handle: RangeHandle) -> Self {
        let (start, split_block) = {
            let range = handle.lock().unwrap();
            (range.pos, range.split.map(|split| split.block))
        };
        Self {
            handle,
            start,
            pending: 0,
            credited: 0,
            split_block,
        }
    }
}

/// Only writes of changed data compete for upload bandwidth. The hash
/// look-ahead and matching blocks keep their independent request limits.
#[derive(Default)]
pub(super) struct ChangedWrites {
    pending: u64,
    sender: Option<crate::sched::Upload>,
}

impl ChangedWrites {
    pub(super) fn has_room(&self) -> bool {
        self.sender
            .as_ref()
            .is_none_or(|sender| self.pending < sender.window())
    }

    pub(super) fn sent(&mut self, worker: &Worker, bytes: u64) {
        if self.pending == 0 && bytes != 0 {
            self.sender = worker.upload_window();
        }
        self.pending += bytes;
    }

    pub(super) fn acknowledged(&mut self, bytes: u64) {
        self.pending -= bytes;
        if self.pending == 0 {
            self.sender = None;
        }
    }
}

/// How a worker copies a file it took from the queue: looked up in a
/// snapshot, previewed, kept by its expected hash, or compared, in groups;
/// whole, in a batch; or by itself. Or it is there already (`ahead`).
enum Way {
    Ahead,
    Snapshot,
    Preview,
    Digest,
    HashAhead,
    Compare,
    Whole,
    Alone,
}

/// A read of small files that stops at the end of one after a while.
#[derive(Clone, Copy)]
struct Portion {
    limit: std::time::Duration,
    since: std::time::Instant,
    /// Bytes and files that the copy had delivered by then.
    delivered: (u64, u64),
}

pub(super) struct Worker {
    pub(super) id: usize,
    pub(super) src: Box<dyn Conn>,
    pub(super) dst: Box<dyn Conn>,
    pub(super) sched: Arc<Sched>,
    pub(super) progress: Arc<Progress>,
    pub(super) opts: Arc<Opts>,
    pub(super) bwlimit: Option<Arc<BandwidthLimit>>,
    pub(super) gate: Arc<Gate>,
    /// Fixed until the current operation has drained all of its replies.
    pub(super) compact_windows: bool,
    pub(super) job_access: Option<crate::sched::JobAccess>,
    pub(super) observation: Option<Arc<crate::transfer_observations::Actor>>,
    pub(super) benchmark: crate::transfer_tuning::BenchmarkStats,
    /// True once a multi-file `CopyLocal` succeeded on a receiver that may hold
    /// a reusable APFS clone staging directory until explicitly flushed.
    pub(super) cached_clone_staging: bool,
    pub(super) fast_batch_files: usize,
    /// The current batch goes in one request if its size allows that, however
    /// long it takes.
    pub(super) one_request: bool,
    /// Whether this batch has files that the receiver copies itself although
    /// they are too large for a batch of small files (`copies_grouped`).
    pub(super) grouped: bool,
    pub(super) grouped_budget: WorkBudget,
    /// The receiver staged files of this worker's last request in a directory
    /// of their own.
    pub(super) staged_apart: bool,
    /// When the current batch began, or its last request was answered.
    pub(super) answered: std::time::Instant,
    pub(super) batch_budget: WorkBudget,
    /// The small-file batch being copied, whose unread files others can take.
    pub(super) sharing: Option<crate::sched::FastBatchHandle>,
    pub(super) range_budget: Option<WorkBudget>,
    /// The round trips of the hashing configuration sent when the worker
    /// started, until both replies have been read (`settle_setup_latency`).
    pub(super) setup_latency: Option<SetupLatency>,
    /// Comparison sizes this worker has learned during the copy.
    pub(super) comparison: super::comparing::ComparisonSizing,
    pub(super) setup_elapsed: std::time::Duration,
    /// Files whose publication is in flight, oldest first
    /// (`transfer::publication`).
    pub(super) publications: std::collections::VecDeque<super::publication::Publication>,
    /// The worker can move off the shared SSH login as the copy grows.
    pub(super) on_shared_login: bool,
    /// The login of its own that a worker on the shared login opens.
    pub(super) own_login: OwnLogin,
    /// Set if one side is the control connection, lent after planning:
    /// whether that is the source.
    pub(super) lent: Option<bool>,
    /// `close_behind_files` has sent its request, whose reply is still to be
    /// read.
    pub(super) closing: bool,
    /// That login failed: the worker ends its shared sessions and logs in
    /// again through the worker loop, as every later connection does.
    pub(super) leaving_shared_login: bool,
    /// The room its own login takes under a signed grant's connection
    /// allowance (`Gate::reserve_overlap`), until the worker has closed its
    /// shared sessions. While the login is under way its thread holds it
    /// (`Login`).
    pub(super) allowance_share: Option<crate::tune::OverlapReservation>,
}

/// The connections that replace a worker's sessions on the shared SSH login:
/// a new source, a new destination, or both, already configured.
pub(super) type OwnConnections = (Option<Box<dyn Conn>>, Option<Box<dyn Conn>>);

/// A worker on the shared SSH login logs in on its own on a thread of its
/// own, while it keeps working on the shared login, and moves over between
/// requests once the new connections are ready. So the login adds no wait.
/// If that login fails, the worker leaves the shared login between requests
/// and logs in through the worker loop instead.
#[derive(Default)]
pub(super) enum OwnLogin {
    /// Nothing to open: the worker has a login of its own, or it has moved
    /// to one or is leaving the shared login.
    #[default]
    None,
    /// Opens the login when this worker needs its own stream.
    Unopened(Box<dyn FnOnce() -> Result<OwnConnections> + Send>),
    Opening(PendingLogin),
    /// The login could not even start.
    Failed(anyhow::Error),
}

/// A login under way on a thread of its own.
pub(super) struct PendingLogin(Option<std::thread::JoinHandle<Login>>);

/// What a login's thread ends with: the connections it opened, and the room
/// they take under a signed grant's connection allowance. A worker that ends
/// while its login is under way leaves both to the thread, which closes the
/// connections before giving the room back (fields drop in order): until
/// then the receiver counts them, and a new worker would be refused.
pub(super) struct Login {
    connections: Result<OwnConnections>,
    share: Option<crate::tune::OverlapReservation>,
}

impl PendingLogin {
    fn is_finished(&self) -> bool {
        self.0.as_ref().is_some_and(|login| login.is_finished())
    }

    fn join(mut self) -> std::thread::Result<Login> {
        self.0.take().expect("a pending login").join()
    }
}

impl Drop for PendingLogin {
    fn drop(&mut self) {
        // A worker that ends first leaves a login still under way to finish
        // on its thread; the copy ends it once the copy is over. Finished
        // connections nobody will use close without waiting for their peers.
        if let Some(login) = self.0.take().filter(|login| login.is_finished()) {
            if let Ok(Login {
                connections: Ok((src, dst)),
                share,
            }) = login.join()
            {
                for mut conn in [src, dst].into_iter().flatten() {
                    conn.detach();
                }
                drop(share);
            }
        }
    }
}

/// Each side's round trip for the hashing configuration a worker sends when
/// it starts, once that side's reply has been read. A remote connection's
/// reply is not waited for: it is read ahead of the first file's replies.
#[derive(Default)]
pub(super) struct SetupLatency {
    src: Option<std::time::Duration>,
    dst: Option<std::time::Duration>,
}

pub(super) struct BlockDiff {
    pub(super) ranges: Vec<(u64, u64)>,
    pub(super) held_len: Option<u64>,
    pub(super) source_hashes: Vec<ContentDigest>,
    /// Under `--in-place=update`, why the receiver will not update the held
    /// file in place, if it will not.
    pub(super) refused: Option<crate::proto::ReplaceReason>,
}

impl Worker {
    /// Every content request carries the source capability, including when
    /// the operator allowed a foreign-owned symlink in the typed root path.
    pub(super) fn source_reference(&self, job: &WorkerJob) -> Option<RegisteredPath> {
        Some(job.source())
    }

    pub(super) fn run(&mut self, setup: Option<crate::progress::Measuring<'_>>) -> Result<()> {
        let r = (|| {
            self.can_end(true);
            // Neither reply is waited for on a remote connection: the first
            // file's requests travel right behind, and a refusal fails the
            // first reply read from that connection.
            let configure = Request::ConfigureHashing(self.opts.hash_policy);
            let channels = &self.opts.ssh_channels;
            // A control connection was configured before planning.
            let src = if self.lent == Some(true) {
                channels.setup.get().copied()
            } else {
                self.src
                    .send_timing_ok(configure.clone(), "configure hashing")?
            };
            let dst = if self.lent == Some(false) {
                channels.setup.get().copied()
            } else {
                self.dst.send_timing_ok(configure, "configure hashing")?
            };
            self.setup_latency = Some(SetupLatency { src, dst });
            // A file that is created in place, or grows there, gets its size before
            // its contents. It would keep that if these cannot come.
            let in_place = self.opts.inplace || self.opts.inplace_update;
            if in_place {
                self.src.wait_until_open()?;
            }
            if in_place || self.opts.publishes_conditionally {
                self.dst.wait_until_open()?;
            }
            self.settle_setup_latency();
            if self.progress.observations.enabled.load(Relaxed) {
                let actor = self.progress.observations.workers.actor("worker");
                self.src
                    .observe(&self.progress.observations, &actor, true, self.id)?;
                self.dst
                    .observe(&self.progress.observations, &actor, false, self.id)?;
                self.observation = Some(actor);
            }
            if let Some(socket) = self.src.tcp_socket() {
                self.progress
                    .observations
                    .register_tcp_socket(self.id, socket);
            }
            if let Some(socket) = self.dst.tcp_socket() {
                self.progress
                    .observations
                    .register_tcp_socket(self.id, socket);
            }
            // A prepared connection has sent its helper configuration before
            // the tuner can activate it or use its setup time as a forecast.
            self.gate.mark_ready(self.id);
            // The control may already be sending. Whichever finishes last,
            // this setup or Prepare, can now request the optional channel.
            if self.id == 0 && self.opts.ssh_channels.whole_upload.load(Relaxed) {
                self.sched.request_worker_count(SHARED_UPLOAD_WORKERS);
            }
            drop(setup);
            let _working = self
                .observation
                .as_ref()
                .map(|a| a.span(crate::transfer_observations::Stage::Work));
            self.can_end(false);
            self.run_inner()?;
            if self.cached_clone_staging {
                match self.dst.call(Request::Apply { ops: Vec::new() })? {
                    Response::Applied(errors) => {
                        if let Some(error) = errors.into_iter().find_map(Result::err) {
                            return Err(endpoint_error(error));
                        }
                    }
                    Response::EndpointError(error) => return Err(endpoint_error(error)),
                    Response::Err(error) => bail!("{error}"),
                    other => bail!("unexpected response {other:?}"),
                }
            }
            Ok(())
        })();
        if let Err(error) = &r {
            self.leave_after(error);
        }
        self.job_access = None;
        r
    }

    fn leave_after(&mut self, error: &anyhow::Error) {
        if error.is::<RangeReplyMismatch>() || !self.transport_dead() {
            // Fatal local/protocol failures cannot be healed by reopening a
            // transport. Wake peers so the whole transfer unwinds.
            self.sched.abort();
        }
        self.abandon_publications(error);
    }

    /// Take the first latency allowance from the hashing configuration's
    /// round trips, once the replies of both sides have been read: the sum,
    /// as when each was waited for in turn. Returns it that once.
    pub(super) fn settle_setup_latency(&mut self) -> Option<std::time::Duration> {
        let setup = self.setup_latency.as_mut()?;
        if setup.src.is_none() {
            setup.src = self.src.take_timed_round_trip();
        }
        if setup.dst.is_none() {
            setup.dst = self.dst.take_timed_round_trip();
        }
        let round_trip = setup.src? + setup.dst?;
        self.setup_latency = None;
        self.apply_setup_latency(round_trip);
        Some(round_trip)
    }

    /// Start the latency allowance from `round_trip`: for small-file
    /// batches, and for a range allowance kept from before it was known.
    fn apply_setup_latency(&mut self, round_trip: std::time::Duration) {
        self.batch_budget.set_latency(round_trip);
        let target = self.range_latency_target();
        if let Some(budget) = &mut self.range_budget {
            budget.set_latency_target(target);
        }
    }

    fn range_latency_target(&self) -> std::time::Duration {
        if self.automatic_upload() {
            self.batch_budget.upload_latency_target()
        } else {
            self.batch_budget.latency_target()
        }
    }

    /// Pair the connections, whenever one of them is new. If the source's fails,
    /// others do again what this worker has asked the receiver for.
    pub(super) fn pair_connections(&mut self) {
        self.src.set_partner(self.dst.replaced());
    }

    pub(super) fn transport_dead(&self) -> bool {
        self.src.is_dead() || self.dst.is_dead()
    }

    fn replaceable(&self) -> impl Iterator<Item = &crate::conn::Replaceable> {
        // It cannot replace a connection that it borrowed.
        let own = self.lent.is_none().then_some([&self.src, &self.dst]);
        own.into_iter()
            .flatten()
            .filter_map(|conn| conn.replaceable())
    }

    /// Whether the worker, which could replace its connections now, should,
    /// because another kind is faster.
    pub(super) fn should_reconnect(&self) -> bool {
        // One that the tuner parks tries nothing.
        self.is_outdated()
            || self.gate.allowed(self.id)
                && self.replaceable().any(|conn| conn.should_be_replaced())
    }

    /// Whether the worker leaves work that it has not begun to others: the
    /// tuner parked it, or it should reconnect.
    pub(super) fn retires(&self) -> bool {
        !self.gate.allowed(self.id) || self.should_reconnect()
    }

    /// Mark `h` finished. Returns what publishing its file takes, if that is
    /// what the worker is to do next.
    fn completes_file(&self, h: &RangeHandle) -> Option<crate::sched::PublicationGuard> {
        if self.src.is_dead() {
            // It has closed its source, which publishing takes. Nothing of the
            // range is left to copy, so if the others have finished meanwhile,
            // this only leaves the publication to one of them.
            let end = h.lock().unwrap().end;
            self.sched.retry_range(h, end);
            return None;
        }
        self.sched.range_done_for_publish(h)
    }

    /// How large a block to send at most, and how much to have on its way. A
    /// connection that is on trial may turn out to be slow, and should be able
    /// to finish what it has begun in about the time it has had so far.
    fn trial_limits(&self) -> (u64, u64) {
        let trying = self.dst.replaceable();
        let carried = trying.and_then(|conn| conn.carried_on_trial());
        carried.map_or((u64::MAX, u64::MAX), |carried| {
            (256 << 10, carried.max(512 << 10))
        })
    }

    /// Whether the worker is leaving its connections for that reason.
    pub(super) fn is_outdated(&self) -> bool {
        self.replaceable().any(|conn| conn.is_outdated())
    }

    /// Whether one of them was ended for that.
    pub(super) fn was_ended(&self) -> bool {
        self.replaceable().any(|conn| conn.was_ended())
    }

    /// Whether they can be ended from now on, since the worker can send all that it
    /// has under way again. That is so while it sends or gets data that takes long
    /// because of the connection. Before anything else is sent, such as to publish a
    /// file or set its times, the connection sees to it that it cannot be ended any
    /// more (`Request::can_be_repeated`).
    pub(super) fn can_end(&self, can: bool) {
        let can = can && self.publications.is_empty();
        self.replaceable().for_each(|conn| conn.can_end(can));
    }

    pub(super) fn collect_transport_stats(&mut self) -> Vec<TcpPairStats> {
        let mut stats = Vec::new();
        if let Some(value) = self.src.transport_stats() {
            stats.push(value);
        }
        if let Some(value) = self.dst.transport_stats() {
            stats.push(value);
        }
        stats
    }

    pub(super) fn run_inner(&mut self) -> Result<()> {
        let mut works = self.sched.works();
        let result = self.work(&mut works);
        if let Err(error) = &result {
            // Before others could find what it has left.
            self.leave_after(error);
        }
        result
    }

    fn work(&mut self, works: &mut crate::sched::Works) -> Result<()> {
        let mut first_item = true;
        let upload_only = self.lent.and_then(|_| self.sched.upload_with_companions());
        loop {
            if self.is_outdated() {
                // Every reply must be read before the connections close.
                return self.settle_between_items(true);
            }
            if !self.gate.allowed(self.id) {
                // A parked worker keeps no publication waiting, nor a range
                // read buffer.
                self.settle_between_items(true)?;
                self.job_access = None;
                self.src.release_read_buffer();
                let _parked = self
                    .observation
                    .as_ref()
                    .map(|a| a.span(crate::transfer_observations::Stage::Parked));
                // Parked by the tuner: keep the connections, take no work.
                let sched = self.sched.clone();
                works.park();
                if !self
                    .gate
                    .park(self.id, || sched.is_aborted() || sched.finished())
                {
                    return Ok(());
                }
                works.unpark();
            }
            if !self.publications.is_empty() {
                // Take further work while publications are in flight, but
                // settle them before waiting for work or leaving: settling
                // can queue a changed file again.
                match self.sched.take(false, upload_only) {
                    Some(Item::Exit) | None => self.settle_between_items(true)?,
                    Some(item) => {
                        let Some(item) = self.take_own_login_before(item)? else {
                            return Ok(());
                        };
                        self.work_on(item)?;
                    }
                }
                continue;
            }
            let item = {
                let _awaiting = self
                    .observation
                    .as_ref()
                    .map(|a| a.span(crate::transfer_observations::Stage::AwaitingWork));
                let mut item = self.sched.take(false, upload_only);
                if item.is_none() && self.replaceable().any(|conn| conn.needs_work()) {
                    item = self.sched.take_part();
                    if item.is_none() {
                        self.pause();
                        continue;
                    }
                }
                item.unwrap_or_else(|| {
                    // A worker waiting for work keeps no range read buffer.
                    self.src.release_read_buffer();
                    self.job_access = None;
                    self.sched
                        .take(true, upload_only)
                        .expect("waiting for work")
                })
            };
            if matches!(item, Item::Exit) {
                return Ok(());
            }
            if std::mem::take(&mut first_item) && self.sched.slow_batch_reads() {
                self.batch_budget.start_with_one_file();
            }
            if self.job_access.is_none() {
                self.job_access = self.sched.access_jobs();
            }
            let Some(item) = self.take_own_login_before(item)? else {
                return Ok(());
            };
            if self.replaceable().any(|conn| conn.leaves_work()) {
                self.sched.return_unstarted(item);
                self.pause();
                continue;
            }
            self.work_on(item)?;
        }
    }

    /// Look for work again in a moment. Like a worker that waits for work, this one
    /// holds nothing meanwhile that the scan needs to go on.
    pub(super) fn pause(&mut self) {
        self.src.release_read_buffer();
        self.job_access = None;
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    fn work_on(&mut self, item: Item) -> Result<()> {
        // Publishing alone carries next to nothing.
        let works = !matches!(item, Item::Finish { .. });
        self.replaceable().for_each(|conn| conn.works(works));
        self.process_item(item)?;
        self.settle_between_items(false)?;
        self.replaceable().for_each(|conn| conn.works(false));
        Ok(())
    }

    /// Whether the worker's own login has finished: the worker moves to it,
    /// or leaves the shared login if it failed.
    pub(super) fn own_login_ready(&self) -> bool {
        match &self.own_login {
            OwnLogin::Opening(login) => login.is_finished(),
            OwnLogin::Failed(_) => true,
            OwnLogin::None | OwnLogin::Unopened(_) => false,
        }
    }

    /// Whether the worker hands back the rest of the range it is copying:
    /// the tuner parked it, its own login has finished, or it should
    /// reconnect.
    pub(super) fn hands_back_ranges(&self) -> bool {
        self.retires() || self.own_login_ready()
    }

    /// Move to the worker's own login, if it is ready, before it works on
    /// `item`. If that fails, or the worker leaves its connections instead
    /// (`None`), `item` goes back to the queue unstarted.
    pub(super) fn take_own_login_before(&mut self, item: Item) -> Result<Option<Item>> {
        if self.should_reconnect() {
            self.sched.return_unstarted(item);
            // Every reply must be read before the connections close.
            return self.settle_between_items(true).map(|()| None);
        }
        // A signed grant counts every worker connection, so a login made
        // alongside the shared session needs room under it, or the receiver
        // refuses it. Without room the worker ends its shared session first,
        // as before logins overlapped.
        if matches!(self.own_login, OwnLogin::Unopened(_))
            && self.allowance_share.is_none()
            && self.needs_own_login(&item)
        {
            match self.gate.reserve_overlap() {
                Some(share) => self.allowance_share = Some(share),
                None => {
                    self.own_login = OwnLogin::Failed(anyhow::anyhow!(
                        "the signed connection allowance has no room for a login alongside the shared one"
                    ))
                }
            }
        }
        let moved = self.take_own_login_if_ready();
        if moved.is_err() || self.leaving_shared_login {
            self.sched.return_unstarted(item);
            return moved.map(|()| None);
        }
        Ok(Some(item))
    }

    /// The worker's own login failed. It ends its shared sessions between
    /// requests and logs in through the worker loop, with that loop's
    /// retries. Ending them first also frees their share of a signed grant's
    /// connection limit, which refuses a login made alongside them when the
    /// copy runs as many workers as the grant allows.
    fn leave_shared_login(&mut self, why: std::fmt::Arguments<'_>) -> Result<()> {
        self.on_shared_login = false;
        self.leaving_shared_login = true;
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event(
            "SYQ_TEST_WORKER_EVENTS",
            format_args!("leaving {}", self.id),
        )?;
        if debug() {
            crate::output::diagnostic!(
                "syq: worker {}: leaving the shared SSH login to log in on its own ({why})",
                self.id
            );
        }
        Ok(())
    }

    /// Move to the worker's own login once it is ready, between requests.
    pub(super) fn take_own_login_if_ready(&mut self) -> Result<()> {
        if !self.own_login_ready() {
            return Ok(());
        }
        // Every reply on the shared sessions must be read before they close.
        self.settle_between_items(true)?;
        let opened = match std::mem::take(&mut self.own_login) {
            OwnLogin::Opening(login) => {
                let Login { connections, share } = login
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                // The worker keeps the room until its shared sessions close.
                self.allowance_share = share;
                connections
            }
            OwnLogin::Failed(error) => Err(error),
            OwnLogin::None | OwnLogin::Unopened(_) => unreachable!("a ready login has ended"),
        };
        let (mut src, mut dst) = match opened {
            Ok(connections) => connections,
            Err(error) => return self.leave_shared_login(format_args!("{error:#}")),
        };
        // The login thread already subscribed the new connections' telemetry
        // with an actor of its own; this only gives them the worker's actor,
        // which only this thread may use, without another round trip.
        let attached = match &self.observation {
            Some(actor) => [(true, &mut src), (false, &mut dst)]
                .into_iter()
                .try_for_each(|(source, conn)| match conn {
                    Some(conn) => conn.observe(&self.progress.observations, actor, source, self.id),
                    None => Ok(()),
                }),
            None => Ok(()),
        };
        if let Err(error) = attached {
            for mut conn in [src, dst].into_iter().flatten() {
                conn.detach();
            }
            return self.leave_shared_login(format_args!("{error:#}"));
        }
        // The shared sessions hold the setup round trips read on them until
        // the worker takes them: take them before those sessions close.
        self.settle_setup_latency();
        self.on_shared_login = false;
        for (source, new) in [(true, src), (false, dst)] {
            if let Some(new) = new {
                if let Some(socket) = new.tcp_socket() {
                    self.progress
                        .observations
                        .register_tcp_socket(self.id, socket);
                }
                let old = if source { &mut self.src } else { &mut self.dst };
                std::mem::replace(old, new).detach();
            }
        }
        self.pair_connections();
        // A session that closed before its setup reply was read gives no
        // round trip. The allowance then starts from the other side's alone
        // and is checked again like any that proves too small.
        if let Some(setup) = self.setup_latency.take() {
            self.apply_setup_latency(setup.src.unwrap_or_default() + setup.dst.unwrap_or_default());
        }
        // The shared sessions are closed. A worker that leaves gives its
        // share back once the worker loop has closed them (`Worker` drop).
        self.allowance_share = None;
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event(
            "SYQ_TEST_WORKER_EVENTS",
            format_args!("connected {} 0", self.id),
        )?;
        if debug() {
            crate::output::diagnostic!(
                "syq: worker {}: moved from the shared SSH login to its own",
                self.id
            );
        }
        Ok(())
    }

    /// Start the worker's own login, on a thread of its own, if it has not.
    pub(super) fn open_own_login(&mut self) {
        let own_login = std::mem::take(&mut self.own_login);
        let OwnLogin::Unopened(open) = own_login else {
            self.own_login = own_login;
            return;
        };
        // Telemetry for the new connections is subscribed there too, so its
        // round trip doesn't hold up the worker. It uses an actor of its own:
        // the worker's actor belongs to the worker's thread, which is busy.
        let observe = self.observation.is_some().then(|| self.progress.clone());
        let id = self.id;
        let share = self.allowance_share.take();
        let login = move || {
            let connections = (|| -> Result<OwnConnections> {
                let (mut src, mut dst) = open()?;
                if let Some(progress) = &observe {
                    let actor = crate::transfer_observations::Actor::new("worker");
                    for (source, conn) in [(true, &mut src), (false, &mut dst)] {
                        if let Some(conn) = conn {
                            conn.observe(&progress.observations, &actor, source, id)?;
                        }
                    }
                }
                Ok((src, dst))
            })();
            Login { connections, share }
        };
        match std::thread::Builder::new()
            .name(format!("syq-login-{}", self.id))
            .spawn(login)
        {
            Ok(login) => {
                self.own_login = OwnLogin::Opening(PendingLogin(Some(login)));
                if debug() {
                    crate::output::diagnostic!(
                        "syq: worker {}: logging in on its own for data transfer",
                        self.id
                    );
                }
            }
            Err(error) => {
                // No login opened anything, so its share went with it.
                self.own_login = OwnLogin::Failed(
                    anyhow::Error::new(error).context("cannot start its own login"),
                );
            }
        }
    }

    /// With an SSH channel plan, a worker can outgrow the shared
    /// login even with small files. Otherwise it moves when it gets
    /// a file too large for a small-file batch.
    pub(super) fn needs_own_login(&self, item: &Item) -> bool {
        if !self.on_shared_login {
            return false;
        }
        let idx = match item {
            Item::File(idx) => *idx,
            Item::Range(handle) => handle.lock().unwrap().idx,
            Item::Patch(patch) => patch.idx,
            // Publishing moves no file data.
            Item::Exit | Item::Finish { .. } => return false,
        };
        let shared = self.opts.ssh_channels.shared(&self.progress);
        if shared != 0 {
            return self.opts.ssh_channels.position(self.id) >= shared;
        }
        let size = self.sched.jobs.lock().unwrap()[idx].entry.size;
        size > fast_file_size_limit(&self.opts, None)
    }

    /// A scheduled operation can keep contributing progress after the tuner
    /// lowers the active count. Cover every path, including protocol drains,
    /// publication and retry bookkeeping, until control returns to the queue.
    pub(super) fn process_item(&mut self, item: Item) -> Result<()> {
        let _work = self.gate.work(self.id);
        // The count may have fallen while next() waited for work. Register
        // before checking the gate so any later reduction sees this operation.
        if !self.gate.allowed(self.id) {
            self.sched.return_unstarted(item);
            return Ok(());
        }
        self.select_windows();
        if self.needs_own_login(&item) {
            // Keep working on the shared login until the new one is ready.
            self.open_own_login();
        }
        match item {
            Item::Exit => {
                return Ok(());
            }
            Item::File(idx) => {
                // Tests make a worker forget that it has taken a file.
                #[cfg(debug_assertions)]
                if std::env::var_os("SYQ_TEST_WORKER_FORGETS")
                    .is_some_and(|name| name.as_encoded_bytes() == self.job(idx).dst().as_slice())
                {
                    return Ok(());
                }
                // And fail unexpectedly while it holds one.
                #[cfg(debug_assertions)]
                if std::env::var_os("SYQ_TEST_WORKER_PANIC")
                    .is_some_and(|name| name.as_encoded_bytes() == self.job(idx).dst().as_slice())
                {
                    panic!("injected worker panic");
                }
                let progress = self.progress.clone();
                let _copying = progress.copying_interval();
                let way = self.way(idx);
                let mut directory = self.sched.in_directory(idx);
                if !matches!(way, Way::Whole) {
                    // Comparing files leaves room for others.
                    directory = None;
                }
                match way {
                    Way::Ahead => self.settle_done_ahead(idx)?,
                    Way::Snapshot => self.snapshot_batch(idx)?,
                    Way::Preview => self.preview_batch(idx)?,
                    Way::Digest => self.keep_by_digest(idx)?,
                    Way::HashAhead => self.compare_whole_files(idx)?,
                    Way::Compare => self.compare_small_batch(idx)?,
                    Way::Whole => {
                        let first_bytes = self.job(idx).entry.size;
                        // The whole-file batch may be in flight at once. Size
                        // it when claiming work, before reading any payload.
                        let upload = self.upload_window();
                        let mut batch_bytes = self.opts.tuning.batch_bytes();
                        if let Some(upload) = &upload {
                            batch_bytes = batch_bytes.min(upload.window());
                        }
                        // A shared upload has at most one startup batch of
                        // companions. Don't split it into more round trips for
                        // senders that are still busy with the large file.
                        let peers = if self.sched.is_upload_companion(idx) {
                            1
                        } else {
                            self.gate.active()
                        };
                        let target = self.sched.begin_fast_batch(peers, self.fast_batch_files);
                        let share = (self.sched).directory_batch(idx, peers, self.staged_apart);
                        self.one_request = share.is_some();
                        let target = share.map_or(target, |files| files.min(self.fast_batch_files));
                        // Share at most one normal write window across active
                        // workers, even at high rates. A larger first file
                        // still goes alone.
                        if let Some(limit) = &self.bwlimit {
                            let window = FAST_GROUP_BYTES
                                * crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH as u64;
                            let share = limit.burst_bytes().min(window) / peers.max(1) as u64;
                            batch_bytes = batch_bytes.min(share).min(FAST_GROUP_BYTES);
                        }
                        let mut batch = vec![idx];
                        let most = fast_file_size_limit(&self.opts, self.bwlimit.as_deref());
                        if first_bytes > most {
                            // Take no more than one request can, so that
                            // workers go through the queue in its order.
                            let files = target.min(crate::sched::SLOW_PORTION_FILES);
                            let bytes = batch_bytes.min(FAST_GROUP_BYTES);
                            batch.extend(self.sched.take_sizes_near(
                                idx,
                                LOCAL_FAST_FILE_BYTES + 1..=LOCAL_GROUPED_FILE_BYTES,
                                files - 1,
                                bytes.saturating_sub(first_bytes),
                            ));
                        } else if self.bwlimit.is_none()
                            || (self.opts.same_host && first_bytes < batch_bytes)
                        {
                            // A worker-paced push must not accumulate data locally
                            // and then hit the network in a burst.
                            batch.extend(self.sched.take_small_near(
                                idx,
                                most,
                                target - batch.len(),
                                batch_bytes.saturating_sub(first_bytes),
                            ));
                        }
                        let (fast, mut slow): (Vec<usize>, Vec<usize>) =
                            batch.into_iter().partition(|&i| self.fast_eligible(i));
                        // A fresh file can lead a batch of existing neighbours.
                        // Give those that are compared, checked or looked up in a
                        // snapshot in groups back while the leader still holds
                        // its probe, so that they can go together.
                        slow.retain(|&i| {
                            if self.compare_candidate(i)
                                || self.is_done_ahead(i)
                                || self.digest_candidate(i)
                                || self.snapshot_candidate(i)
                                // Others have to go alone, so leave them to
                                // idle workers.
                                || first_bytes > most
                            {
                                self.sched.return_unstarted(Item::File(i));
                                false
                            } else {
                                true
                            }
                        });
                        self.sched.mark_fast(fast.len() - 1);
                        let copied = self.copy_claimed(fast, slow, upload, directory);
                        self.one_request = false;
                        copied?;
                    }
                    Way::Alone => {
                        let res = if self.opts.dry_run {
                            self.preview_file(idx)
                        } else {
                            self.handle_file(idx)
                        };
                        if let Err(e) = res {
                            self.file_error(idx, e)?;
                        }
                    }
                }
            }
            Item::Range(h) => {
                let progress = self.progress.clone();
                let _copying = progress.copying_interval();
                let (idx, start) = {
                    let range = h.lock().unwrap();
                    (range.idx, range.pos)
                };
                let mut credited = 0;
                let res = self.transfer_range(&h, &mut credited);
                if let Err(e) = res {
                    if self.transport_dead() {
                        self.sched.retry_range(&h, start + credited);
                        return Err(e);
                    }
                    // Keep this range outstanding until failure is visible:
                    // another worker must not elect itself to publish it.
                    self.file_error(idx, e)?;
                    self.sched.range_done(&h);
                    return Ok(());
                }
                if let Some(guard) = self.completes_file(&h) {
                    self.publish_with(idx, None, guard)?;
                }
            }
            Item::Patch(patch) => {
                let progress = self.progress.clone();
                let _copying = progress.copying_interval();
                self.stream_shared_patch(patch)?;
            }
            Item::Finish { idx, matched } => {
                let progress = self.progress.clone();
                let _copying = progress.copying_interval();
                let result = self
                    .publish(idx, matched)
                    .and_then(|()| self.settle_publications(true));
                // Include error handling and retry publication in the claim's
                // lifetime; even an early error return must release it.
                self.sched.finish_done();
                result?;
            }
        }
        Ok(())
    }

    /// How to copy a file taken from the queue.
    fn way(&self, idx: usize) -> Way {
        if self.is_done_ahead(idx) {
            Way::Ahead
        } else if self.snapshot_candidate(idx) {
            Way::Snapshot
        } else if self.previews_in_group(idx) {
            Way::Preview
        } else if self.digest_candidate(idx) {
            Way::Digest
        } else if self.look_ahead_hash(idx) {
            Way::HashAhead
        } else if self.compare_candidate(idx) {
            Way::Compare
        } else if self.fast_eligible(idx) {
            Way::Whole
        } else {
            Way::Alone
        }
    }

    fn is_done_ahead(&self, idx: usize) -> bool {
        let jobs = self.sched.jobs.lock().unwrap();
        self.opts.done_ahead.has_job(&jobs[idx])
    }

    /// The receiver has published this file as it prepared the destination.
    fn settle_done_ahead(&mut self, idx: usize) -> Result<()> {
        let job = self.job(idx);
        self.sched.begin_fast_batch(self.gate.active(), 1);
        let settled = if self.opts.done_ahead.take(&job).is_some() {
            job.done().store(job.entry.size, Relaxed);
            self.progress.add_bytes(job.entry.size);
            self.complete_file(job, None)
        } else {
            // Another worker has taken it, so this is another attempt.
            self.sched.requeue(idx);
            Ok(())
        };
        self.sched.complete_fast_batch(1);
        settled
    }

    /// Copy files claimed together: `fast` as one batch, whose claims are
    /// marked as such, then each of `slow` on its own.
    fn copy_claimed(
        &mut self,
        mut fast: Vec<usize>,
        slow: Vec<usize>,
        upload: Option<crate::sched::Upload>,
        directory: Option<crate::sched::InDirectory>,
    ) -> Result<()> {
        if !fast.is_empty() {
            let fast_result = self.fast_batch(&mut fast);
            // A slower neighbour can start its own upload below, and leaves
            // room for others in its directory.
            drop((upload, directory));
            let requeue = fast_result.is_err() && self.transport_dead();
            if requeue && !self.keeps_confirmed() {
                for &i in &fast {
                    self.sched.requeue(i);
                }
            }
            self.sched.complete_fast_batch(fast.len());
            if let Err(e) = fast_result {
                if requeue {
                    for &i in &slow {
                        self.sched.requeue_probed(i);
                    }
                    return Err(e);
                }
                // Not these files' failure (`file_error`).
                if crate::conn::is_deferred_request_error(&e) {
                    return Err(e);
                }
                let hint = self.opts.failure_hint().filter(|_| {
                    fast.iter()
                        .all(|&i| self.opts.failure_hint_at(&self.job(i).dst()).is_some())
                });
                let message = copy_error_message(&e, hint);
                let corrupted = crate::fsops::corrupted_in_transit(&e);
                for &i in &fast {
                    let error = if corrupted {
                        anyhow::Error::new(crate::fsops::CorruptedInTransit)
                    } else {
                        anyhow::anyhow!(message.clone())
                    };
                    self.file_error(i, error)?;
                }
            }
        }
        for (position, &i) in slow.iter().enumerate() {
            let reconnects = self.should_reconnect();
            if self.opts.same_host || reconnects {
                // A previous neighbour can still have a Finalize
                // in flight. Settle it before preparing another
                // neighbour, which can truncate a file in place.
                let settled = self.settle_publications(true);
                if settled.is_err() || self.sched.is_aborted() || self.retires() {
                    for &pending in &slow[position..] {
                        self.sched.return_unstarted(Item::File(pending));
                    }
                    return settled;
                }
            }
            if let Err(e) = self.handle_file(i) {
                if self.transport_dead() {
                    for &pending in &slow[position + 1..] {
                        self.sched.requeue_probed(pending);
                    }
                }
                self.file_error(i, e)?;
            }
        }
        Ok(())
    }

    /// Whether a batch keeps the files that were confirmed before a
    /// connection failed, even if a peer aborts before the retry, and queues
    /// only those without replies again. The receiver is on this machine,
    /// so the lost connection is the source's, and every file sent has been
    /// answered. Copied again, a file could look like one that its
    /// existing-file policy keeps. A batch for a remote receiver is retried
    /// as a whole.
    fn keeps_confirmed(&self) -> bool {
        self.transport_dead() && (self.opts.same_host || !self.opts.dst_remote)
    }

    /// Small files are sent without a per-file protocol round trip. The
    /// default publishes sidecars atomically; `--in-place=new` writes a new
    /// file at its name directly when no placement guard requires staging.
    pub(super) fn fast_eligible(&self, idx: usize) -> bool {
        let jobs = self.sched.jobs.lock().unwrap();
        let j = &jobs[idx];
        self.past_snapshots(&jobs, idx) && !self.opts.dry_run
            && !self.opts.done_ahead.has_job(j)
            // A source-change retry may have a completed partial to reuse,
            // even when the new source is small enough for a batch.
            && j.attempt == 0
            && self.batches_expected(j, jobs.destination(idx))
            && !self.opts.tuning.force_ranges()
            && (j.entry.size <= fast_file_size_limit(&self.opts, self.bwlimit.as_deref())
                // `CopyLocal` looks more closely for holes in an only file.
                || jobs.multiple_files() && self.copies_grouped(j, jobs.destination(idx)))
            && !j.compare_per_file
            && jobs.destination(idx).map_or_else(
                || !self.streams_new_file(j),
                |existing| self.replaces_in_batch(j, existing),
            )
    }

    /// A remote upload or download of a new file can use the streamed
    /// patch pipeline after checking for resumable data. Keep tiny files
    /// together in whole-file batches. Both paths must agree here, even
    /// when a tiny file leads a batch of larger neighbours.
    fn streams_new_file(&self, job: &FileJobData) -> bool {
        job.entry.size >= crate::fsops::RESUMABLE_PARTIAL_MIN
            && !job.compared
            && !job.inplace
            && matches!(job.target_condition, TargetCondition::Any)
            && !self.inspects_destination(job, None)
            && self.automatic_remote_batches()
    }

    /// These uploads have a synchronous local reader, so waiting for
    /// write acknowledgments also limits the data at the source.
    pub(super) fn automatic_upload(&self) -> bool {
        self.opts.dst_remote
            && !self.src.supports_request_pipelining()
            && self.automatic_remote_batches()
    }

    pub(super) fn upload_window(&self) -> Option<crate::sched::Upload> {
        self.automatic_upload().then(|| self.sched.start_upload())
    }

    fn one_worker_fits(&self) -> bool {
        self.opts.capacity.get().is_some_and(|c| c.workers() == 1)
    }

    fn automatic_remote_batches(&self) -> bool {
        !self.opts.same_host
            && (self.opts.src_remote || self.opts.dst_remote)
            && !self.opts.restricted_source
            && !self.opts.restricted_receiver
            && !self.opts.inplace
            && !self.opts.sparse
            && !self.opts.block_explicit
            && self.bwlimit.is_none()
            && self.opts.tuning == Default::default()
            && self.opts.reuses_blocks()
    }

    /// An existing file can take the same batch as a new file when this copy
    /// replaces it whole. With block reuse, that is once the file is known to
    /// share nothing with its destination: it was compared first
    /// (`compare_candidate`), or it is a single block whose size changed.
    /// Explicit comparison, protected contents, conditional placement,
    /// hardlink representatives kept unread and files too large to compare
    /// in groups keep the per-file path, which inspects the destination
    /// before deciding what to write.
    fn replaces_in_batch(&self, job: &FileJobData, existing: &Destination) -> bool {
        // `--in-place=update` writes the file where it is, on the per-file
        // path.
        if job.inplace {
            return false;
        }
        let inspects_destination = self.inspects_destination(job, Some(existing))
            || self.opts.protects_existing_contents()
            // It differs, and the per-file path copies it in the kernel.
            || (job.compared && self.compares_whole_here())
            || (!job.compared
                && (self.compares_first(job, existing)
                    || (self.opts.reuses_blocks()
                        && job.entry.size > self.compare_group_limits().0)
                    // Not compared, it is large enough that an interrupted
                    // copy can have left a partial to resume. Only the
                    // per-file path looks for one.
                    || (self.opts.hardlinks
                        && job.entry.nlink > 1
                        && job.entry.size >= crate::fsops::RESUMABLE_PARTIAL_MIN)));
        // Publication replaces only the file the scan found under
        // `--only-existing` (`TargetCondition::Matches`), batched or not.
        existing.kind() == Kind::File
            && matches!(
                job.target_condition,
                TargetCondition::Any | TargetCondition::Matches { .. }
            )
            && !inspects_destination
    }

    fn inspects_destination(&self, job: &FileJobData, existing: Option<&Destination>) -> bool {
        job.compare_per_file || existing.is_some_and(|existing| self.keeps_unread(job, existing))
    }

    /// Whether `job` is a hardlink representative that the planner found the
    /// receiver would not keep (`SmallPatch::replace`).
    pub(super) fn replaces_representative(&self, job: &FileJobData) -> bool {
        job.replace && self.opts.hardlinks && job.entry.nlink > 1
    }

    /// Whether `job` is a hardlink representative that is kept for its size
    /// and time once its other metadata is changed in place, as the planner
    /// does for other files (`try_expected_match`). A grouped comparison
    /// would read it.
    pub(super) fn keeps_unread(&self, job: &FileJobData, existing: &Destination) -> bool {
        self.opts.hardlinks
            && job.entry.nlink > 1
            && !job.replace
            && !job.compared
            && self.opts.trusts_size_and_time()
            && self
                .opts
                .metadata_matches(job.rel_bytes(), &job.entry, existing)
    }

    /// Whether to compare a file with its destination before copying it:
    /// with block reuse, when the destination can hold any of its blocks
    /// (its size matches, or the file spans more than one comparison block);
    /// with --compare hash or --if-exists=error-if-different, when the
    /// destination could be identical (its size matches).
    fn compares_first(&self, job: &FileJobData, existing: &Destination) -> bool {
        let same_size = existing.size() == job.entry.size;
        existing.kind() == Kind::File
            // Without block reuse one that has to be replaced is sent whole,
            // whatever it holds.
            && (self.opts.reuses_blocks() || !self.replaces_representative(job))
            && ((self.opts.reuses_blocks() && (same_size || job.entry.size > self.patch_block()))
                || ((self.opts.checksum || self.opts.protects_existing_contents()) && same_size))
    }

    /// Whether files are compared on the per-file path, although a group could
    /// hold them. Under --if-exists=error-if-different that is every file on the
    /// same host, where that path hashes both at once, and every file from an
    /// approved source, whose limit on bytes read charges a grouped comparison
    /// but not hashes. Without it, on the same host, those to be replaced
    /// whatever they hold, which are not compared at all, and those between two
    /// network mounts: a group would wait for one side after the other.
    fn probes_per_file(&self, job: &FileJobData) -> bool {
        if self.opts.protects_existing_contents() {
            return self.opts.same_host || self.opts.restricted_source;
        }
        self.compares_whole_here() && (job.replace || self.sched.between_mounts.load(Relaxed))
    }

    /// Whether --compare hash only decides whether to keep a file on the same
    /// host, where one that differs is then copied whole, in the kernel. The
    /// per-file path does all that for larger files (`LOCAL_MAX_FILE`): it reads
    /// both a window at a time and stops at the first difference.
    pub(super) fn compares_whole_here(&self) -> bool {
        self.opts.same_host && !self.opts.reuses_blocks()
    }

    /// A replaced file small enough to compare in groups is compared before
    /// any contents are sent, in pipelined groups (see `small_compare`): the
    /// destination keeps a file that already matches and is sent only the
    /// blocks it lacks. Under a bandwidth limit this costs only hashes for
    /// unchanged files, and elsewhere it saves sending and rewriting them.
    /// An existing file `--in-place=update` writes in place goes in the same
    /// groups, where the receiver writes only the blocks that differ, so
    /// that it costs no round trips of its own.
    pub(super) fn compare_candidate(&self, idx: usize) -> bool {
        // Tests of the per-file comparison path select it with this.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_PER_FILE_COMPARISON").is_some() {
            return false;
        }
        let jobs = self.sched.jobs.lock().unwrap();
        let j = &jobs[idx];
        self.past_snapshots(&jobs, idx) && !j.compared
            && !self.opts.done_ahead.has_job(j)
            && !self.opts.dry_run
            && j.attempt == 0
            && self.batches_expected(j, jobs.destination(idx))
            && !self.opts.tuning.force_ranges()
            && j.entry.size
                <= if j.inplace {
                    self.in_place_group_limit()
                } else {
                    self.compare_group_limits().0
                }
            // A file may be held to the one the scan found, as under
            // `--existing`: the receiver checks it against the file it opens
            // to update or replace.
            && matches!(
                j.target_condition,
                TargetCondition::Any | TargetCondition::Matches { .. }
            )
            && !self.inspects_destination(j, jobs.destination(idx))
            // The per-file path compares a protected file again before it
            // replaces one the receiver will not keep, or links other names
            // to it.
            && !(self.opts.protects_existing_contents()
                && (j.replace || (self.opts.hardlinks && j.entry.nlink > 1)))
            && jobs.destination(idx).map_or_else(|| {
                self.streams_new_file(j)
                    && !self.split_new_upload(idx)
                    && !self.opts.ssh_channels.split_download.load(Relaxed)
            }, |existing| {
                // An in-place file is written whether or not it is worth
                // comparing first. On the same host without block reuse,
                // the per-file path copies it in the kernel.
                (j.inplace && !self.compares_whole_here() || self.compares_first(j, existing))
                    && !self.probes_per_file(j)
            })
    }

    /// Whether a file's expected hash, if it has one, lets it go in a batch:
    /// the receiver checks it there, and it does not first decide whether the
    /// existing file is kept.
    fn batches_expected(&self, job: &FileJobData, existing: Option<&Destination>) -> bool {
        if !self.opts.has_expected_for(job) {
            return true;
        }
        if !self.verifies_in_batch(job) {
            return false;
        }
        if self.opts.same_host {
            #[cfg(debug_assertions)]
            if std::env::var("SYQ_TEST_CLONE_SMALL_FILES").as_deref() == Ok("0") {
                return false;
            }
            // A new local file can take the same clone as CopyLocal.
            // Keep repairs and block comparisons on their per-file path.
            return existing.is_none()
                && !self.opts.sparse
                && !job.not_cloned
                && self
                    .opts
                    .small_file_copies
                    .get()
                    .is_some_and(|which| which.checked_from == Some(job.entry.dev))
                && self
                    .opts
                    .copy_policy(self.bwlimit.is_some())
                    .prefer_whole_files();
        }
        !existing.is_some_and(|existing| self.digest_decides(job, existing))
    }

    pub(super) fn fail_small_batch(
        results: &mut [Option<SmallPutOutcome>],
        indices: impl IntoIterator<Item = usize>,
        error: &anyhow::Error,
    ) {
        let change = ChangeFailed::is(error);
        let error = crate::fsops::wire_error(error);
        for idx in indices {
            results[idx] = Some(Err(if change {
                ChangeFailed::whole(error.clone())
            } else {
                endpoint_error(error.clone())
            }));
        }
    }

    pub(super) fn record_small_batch_reply(
        sent: &[usize],
        response: Response,
        results: &mut [Option<SmallPutOutcome>],
    ) -> bool {
        let applied = change_ok(response, "put small batch").and_then(|response| match response {
            Response::Applied(applied) if applied.len() == sent.len() => Ok(applied
                .into_iter()
                .map(|e| e.map(|_| None))
                .collect::<Vec<_>>()),
            Response::PublishedBatch(applied) if applied.len() == sent.len() => Ok(applied),
            other => bail!("unexpected response {other:?}"),
        });
        let applied = match applied {
            Ok(applied) => applied,
            Err(error) => {
                Self::fail_small_batch(results, sent.iter().copied(), &error);
                return false;
            }
        };
        for (&idx, error) in sent.iter().zip(applied) {
            results[idx] = Some(
                error
                    .map(SmallPutResult::Published)
                    .map_err(|error| ChangeFailed::replying("put", error)),
            );
        }
        true
    }

    pub(super) fn receive_small_batch(
        &mut self,
        (sent, started): (Vec<usize>, std::time::Instant),
        jobs: &[WorkerJob],
        results: &mut [Option<SmallPutOutcome>],
        early: Option<&crate::conn::BatchProgress>,
    ) -> Result<bool> {
        let (response, turns) = match self.dst.recv()? {
            Response::AppliedInTurns(results, turns) => (Response::Applied(results), Some(turns)),
            response => (response, None),
        };
        let completed = match early {
            Some(early) => early.consume()?,
            None => std::time::Instant::now(),
        };
        if self.sched.spreads_over_directories() {
            // The receiver takes this worker's requests one after another.
            let took = completed.saturating_duration_since(self.answered);
            self.answered = completed;
            self.staged_apart = turns.as_ref().is_some_and(|turns| turns.apart);
            if let Some(turns) = turns {
                let busy = took.saturating_sub(turns.waited);
                self.sched
                    .note_directory_turns(sent.len(), busy, turns.held);
            }
        }
        let valid = Self::record_small_batch_reply(&sent, response, results);
        // A slow group may have waited for its source. Let the sender
        // time the next read. Never report time spent writing as reading.
        if self.batch_budget.fast_reads
            && self
                .sched
                .read_portion()
                .is_some_and(|limit| completed.saturating_duration_since(started) >= limit)
        {
            self.batch_budget.fast_reads = false;
        }
        // A valid reply can still report a full destination. Stop local
        // workers before refilling the window. Already issued writes drain
        // and their individual results are reported as usual.
        if self.opts.same_host
            && sent
                .iter()
                .any(|&i| matches!(&results[i], Some(Err(e)) if capacity_os_kind(os_kind_of(e))))
        {
            self.sched.abort();
        }
        self.settle_setup_latency();
        if self.adaptive_batches()
            && valid
            && sent.iter().all(|&i| matches!(results[i], Some(Ok(_))))
        {
            let budget = match self.grouped {
                true => &mut self.grouped_budget,
                false => &mut self.batch_budget,
            };
            budget.observe(
                WorkSize {
                    bytes: sent.iter().map(|&i| jobs[i].entry.size).sum(),
                    files: sent.len(),
                },
                completed.saturating_duration_since(started),
            );
        }
        // Remote readers already credited these acknowledgments on arrival.
        // Synchronous connections account here. Successful-file bookkeeping
        // happens after the batch drains in either case.
        if early.is_none() {
            let (bytes, files) = sent
                .iter()
                .filter(|&&idx| matches!(results[idx], Some(Ok(SmallPutResult::Published(_)))))
                .fold((0, 0), |(bytes, files), &idx| {
                    (bytes + jobs[idx].entry.size, files + 1)
                });
            if files > 0 {
                self.progress
                    .credit_small_batch(bytes, files, self.sched.initial_batch(started));
            }
        }
        Ok(valid)
    }

    pub(super) fn transfer_small_batches(
        &mut self,
        jobs: &[WorkerJob],
        mut next_group: impl FnMut(WorkSize) -> Option<std::ops::Range<usize>>,
        results: &mut [Option<SmallPutOutcome>],
    ) -> Result<()> {
        // Small files are read whole, never into a kept range buffer.
        self.src.release_read_buffer();
        // Tracking waits for older Finalize replies anyway. Act on those
        // replies before issuing a local batch or starting its neighbours.
        if self.opts.same_host {
            self.settle_publications(true)?;
        }
        if self.sched.spreads_over_directories() {
            self.answered = std::time::Instant::now();
        }
        let early = self.dst.track_small_batches(self.progress.clone())?;
        let window = if self.compact_windows {
            2
        } else {
            crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH
        };
        let window = if self.automatic_remote_batches() {
            let bytes = jobs.iter().map(|job| job.entry.size).sum::<u64>();
            let single = self.one_worker_fits();
            remote_batch_window(window, jobs.len(), bytes, single)
        } else {
            window
        };
        let depth = |conn: &dyn Conn| {
            if !conn.supports_request_pipelining() {
                1
            } else if let Some(queue) = conn.reply_queue() {
                window.min(small_compare::stream_window(queue)).max(1)
            } else {
                window
            }
        };
        let mut read_window = depth(&*self.src);
        let write_window = depth(&*self.dst);
        // Connection setup supplies a conservative latency allowance even
        // for SSH, which has no kernel RTT observation. Do not mistake an
        // ordinary WAN response for a stalled source read. Keep the conservative
        // sixteen-RTT allowance; the measured wait now ends when the reply starts,
        // before receiving its remaining payload.
        let source_rtt_us = self.src.tcp_rtt_us().unwrap_or(0);
        let read_stall_budget = self
            .setup_elapsed
            .max(std::time::Duration::from_millis(100))
            .max(std::time::Duration::from_micros(
                source_rtt_us.saturating_mul(16),
            ));
        let adaptive = self.adaptive_batches();
        let mut reads = std::collections::VecDeque::<(
            std::ops::Range<usize>,
            usize,
            std::time::Instant,
            Option<Portion>,
            // By file, what came with the listing (`early_contents`), and
            // how the receiver takes its contents.
            (
                Vec<Option<std::result::Result<SmallBlock, WireError>>>,
                Vec<Option<SmallCopy>>,
            ),
        )>::new();
        let mut writes = std::collections::VecDeque::<(Vec<usize>, std::time::Instant)>::new();
        let mut files_sent = 0;
        let result = (|| -> Result<()> {
            'issuing: loop {
                // A retired worker finishes its issued groups, but leaves the
                // unread suffix available to peers instead of refilling the pipe.
                while reads.len() < read_window {
                    let mut started = std::time::Instant::now();
                    if adaptive {
                        // Apply acknowledgments already queued by the reader
                        // before sizing more work. Waiting for a full write
                        // window delays feedback even with a fast destination.
                        let received = early.as_ref().map_or(0, |scope| scope.received_count());
                        for _ in 0..received {
                            if !self.receive_small_batch(
                                writes.pop_front().expect("acknowledged batch"),
                                jobs,
                                results,
                                early.as_ref(),
                            )? {
                                break 'issuing;
                            }
                        }
                        let oldest = reads
                            .front()
                            .map(|r| r.2)
                            .into_iter()
                            .chain(writes.front().map(|w| w.1))
                            .min();
                        if self.batch_budget.overdue(started, oldest) {
                            break;
                        }
                    }
                    // Consuming a queued reply can coincide with cancellation
                    // or retirement. Check admission after processing that reply.
                    if self.retires() || self.sched.is_aborted() {
                        break;
                    }
                    let Some(group) = next_group(self.claim_limit()) else {
                        break;
                    };
                    // Reserve the entire read together. Per-file waits could
                    // interleave across workers and release several groups at once.
                    if self.bwlimit.is_some() {
                        self.limit_read(jobs[group.clone()].iter().map(|job| job.entry.size).sum());
                        if self.opts.same_host {
                            // Time queued behind other workers on the rate
                            // limiter says nothing about storage latency.
                            started = std::time::Instant::now();
                        }
                    }
                    let listed =
                        early_contents::take(&self.opts.listed_contents, &jobs[group.clone()]);
                    // Another worker can find out meanwhile that some cannot be
                    // cloned, so this is settled once for the group.
                    let copies = if listed.is_empty() {
                        self.small_copies(&jobs[group.clone()])
                    } else {
                        vec![None; group.len()]
                    };
                    let mut requests = Vec::new();
                    for (i, job) in jobs[group.clone()].iter().enumerate() {
                        if listed.get(i).is_some_and(Option::is_some) || copies[i].is_some() {
                            continue;
                        }
                        requests.push(SmallRead {
                            path: job.src(),
                            source: self.source_reference(job),
                            attempt: job.attempt,
                            len: job.entry.size as u32,
                        });
                    }
                    // A failure that ended the pacing leaves the group
                    // unissued: a remote source would send it at the cap.
                    if self.sched.is_aborted() {
                        break;
                    }
                    let count = requests.len();
                    let mut portion = None;
                    if count > 0 {
                        // A timed sender read can return an unread suffix.
                        // Only time groups it reads in full.
                        if self.opts.same_host && self.sharing.is_some() && count == group.len() {
                            portion = self.sched.read_portion().map(|limit| Portion {
                                limit,
                                since: std::time::Instant::now(),
                                delivered: (self.progress.bytes(), self.progress.files()),
                            });
                        }
                        self.src
                            .limit_small_read(portion.map(|portion| portion.limit));
                        self.sched
                            .batch_read(|| self.src.send(Request::ReadSmallBatch(requests)))?;
                    }
                    let contents = (listed, copies);
                    reads.push_back((group.clone(), count, started, portion, contents));
                }
                let Some((mut group, count, mut started, portion, (listed, copies))) =
                    reads.pop_front()
                else {
                    // Old writes can prevent refill before this window is full.
                    // Retire their replies and retry with the updated estimate.
                    if let Some(write) = writes.pop_front() {
                        if !self.receive_small_batch(write, jobs, results, early.as_ref())? {
                            break;
                        }
                        continue;
                    }
                    break;
                };
                let (blocks, waited) = if count == 0 {
                    (Vec::new(), std::time::Duration::ZERO)
                } else {
                    let (response, waited) = self.src.recv_with_wait()?;
                    let least = portion.map_or(count, |_| 1);
                    match small_blocks(response, least..=count) {
                        Ok(blocks) => {
                            if let Some(portion) = portion {
                                self.end_portion(portion, &mut group, blocks.len());
                            }
                            (blocks, waited)
                        }
                        Err(error) => {
                            Self::fail_small_batch(results, group, &error);
                            break 'issuing;
                        }
                    }
                };
                // A group read as the copy was aborted is not published: its
                // files are left unfinished, as those not yet read.
                if self.sched.is_aborted() {
                    break;
                }
                self.settle_setup_latency();
                let read_stall_budget = if adaptive {
                    read_stall_budget.max(self.batch_budget.latency_target())
                } else {
                    read_stall_budget
                };
                if read_window > 1 && waited > read_stall_budget && self.gate.active() > 1 {
                    if debug() {
                        crate::output::diagnostic!(
                            "syq: worker {}: source reply wait {:.3}s exceeded {:.3}s allowance (RTT {}us, setup {:.3}s); draining read-ahead",
                            self.id, waited.as_secs_f64(), read_stall_budget.as_secs_f64(),
                            source_rtt_us, self.setup_elapsed.as_secs_f64()
                        );
                    }
                    // Drain existing read-ahead before claiming more. Unissued
                    // groups stay stealable, so one slow source file cannot
                    // keep a window of further work away from idle peers.
                    // The next logical batch starts with the full window again.
                    read_window = 1;
                }
                let mut blocks = blocks.into_iter();
                let mut listed = listed.into_iter();
                // While measuring storage, leave the next reads available
                // to idle workers until this receiver is ready for more.
                let receiver_reads = count < copies.len()
                    && self.sched.read_portion().is_some()
                    && copies.contains(&Some(SmallCopy::Read));
                // Larger files take so long to copy that there is little to
                // gain from a request that waits behind another.
                let receiver_reads = receiver_reads || copies.contains(&Some(SmallCopy::InKernel));
                let mut puts = Vec::new();
                let mut sent = Vec::new();
                for (idx, method) in group.zip(copies) {
                    let job = &jobs[idx];
                    let listed = listed.next().flatten();
                    let clone_of = method.map(|method| {
                        Box::new(CloneOf {
                            source: job.source(),
                            scanned: job.entry.fingerprint(),
                            mtime: job.entry.mtime(),
                            method,
                        })
                    });
                    let (data, hash) = if clone_of.is_some() {
                        Default::default()
                    } else {
                        let block = match listed.or_else(|| blocks.next()) {
                            Some(Ok(block))
                                if block.data.len() as u64 == job.entry.size
                                    || self.changed_since_scan(job, block.source.as_ref()) =>
                            {
                                Ok(block)
                            }
                            Some(Ok(_)) => Err(anyhow::anyhow!("block size mismatch on read")),
                            Some(Err(error)) => Err(endpoint_error(error).context("read")),
                            None => Err(anyhow::anyhow!("missing block in read small batch")),
                        };
                        let SmallBlock { data, hash, source } = match block {
                            Ok(block) => block,
                            Err(error) => {
                                results[idx] = Some(Err(error));
                                continue;
                            }
                        };
                        if self.changed_since_scan(job, source.as_ref()) {
                            results[idx] =
                                Some(Ok(SmallPutResult::SourceChanged(Box::new(source))));
                            continue;
                        }
                        (data, hash)
                    };
                    let mut meta = self.opts.metadata_for(job.rel_bytes(), &job.entry);
                    meta.mode = self.create_mode(job);
                    puts.push(SmallPut {
                        path: job.dst(),
                        copy_id: self.copy_id(),
                        data,
                        hash,
                        meta,
                        flags: self.publication_flags(job),
                        inplace: job.inplace,
                        condition: job.target_condition,
                        replaces: job.dst_entry.is_some(),
                        scanned: job.scanned,
                        clone_of,
                        expected_hash: self.opts.expected_hashes_for(job),
                    });
                    sent.push(idx);
                }
                if !puts.is_empty() {
                    if self.opts.same_host {
                        if self.bwlimit.is_some() {
                            let bytes = puts.iter().map(|put| put.data.len() as u64).sum();
                            let waiting = std::time::Instant::now();
                            self.limit_local_write(bytes);
                            started += waiting.elapsed();
                        }
                        if self.sched.is_aborted() {
                            break;
                        }
                    }
                    if let Some(scope) =
                        early.as_ref().filter(|_| self.sched.initial_batch(started))
                    {
                        scope.mark_next_initial();
                    }
                    self.dst.send(Request::PutSmallBatch(puts))?;
                    files_sent += sent.len();
                    writes.push_back((sent, started));
                    if files_sent == jobs.len() && self.closes_behind_files() {
                        self.close_behind_files(files_sent);
                    }
                }
                while writes.len() >= write_window || (receiver_reads && !writes.is_empty()) {
                    if !self.receive_small_batch(
                        writes.pop_front().expect("pending batch"),
                        jobs,
                        results,
                        early.as_ref(),
                    )? {
                        break 'issuing;
                    }
                }
            }
            Ok(())
        })();
        // A normal endpoint error consumes its reply. Drain only requests still
        // outstanding; a receive/transport error stops that drain immediately.
        let source_end = (|| {
            while let Some((group, count, ..)) = reads.pop_front() {
                if count > 0 {
                    let response = self.src.recv()?;
                    if let Err(error) = ok(response, "read small batch") {
                        Self::fail_small_batch(results, group, &error);
                    }
                }
            }
            Ok(())
        })();
        let destination_end = (|| {
            while let Some(sent) = writes.pop_front() {
                // A receive error ends draining even if the connection cannot
                // report a dead flag. Endpoint errors consume their reply and
                // belong only to that group; keep later acknowledgments too.
                self.receive_small_batch(sent, jobs, results, early.as_ref())?;
            }
            Ok(())
        })();
        drop(early);
        self.take_closing_reply(destination_end.is_ok());
        result.and(source_end).and(destination_end)
    }

    /// Whether this worker may still have to `close_behind_files`.
    pub(super) fn closes_behind_files(&self) -> bool {
        self.lent == Some(false) && !self.closing
    }

    /// Send the final metadata of the directories, if the `last` files that this
    /// worker has are all that is left. It has sent them all, and only the
    /// replies are missing. The caller sends nothing else until
    /// `take_closing_reply`.
    pub(super) fn close_behind_files(&mut self, last: usize) {
        if !self.sched.has_only(last) {
            return;
        }
        let lent = self.opts.ssh_channels.worker_control(self.id);
        let Some(lent) = lent else { return };
        let Some(request) = lent.closing.lock().unwrap().take() else {
            return;
        };
        let send = || self.dst.send(request).is_ok();
        // Only file data keeps to a bandwidth limit, and a file may have to go again.
        // The replies to the files say if the connection is lost.
        self.closing = match &*lent.pacing.lock().unwrap() {
            Some(pacing) => pacing.suspended(send),
            None => send(),
        };
    }

    /// If the replies to the files have all been read, take the one to
    /// `close_behind_files`. Without it, the planner sends its own request, and
    /// finds out if the connection is lost.
    pub(super) fn take_closing_reply(&mut self, is_next: bool) {
        if !std::mem::take(&mut self.closing) || !is_next {
            return;
        }
        let lent = self.opts.ssh_channels.worker_control(self.id);
        let response = self.dst.recv().ok();
        let applied = response.filter(|response| !matches!(response, Response::NotApplied));
        if let Some(lent) = lent {
            *lent.closed.lock().unwrap() = self.dst.requests_sent().zip(applied);
        }
    }

    pub(super) fn minimum_download_buffers(&self) -> bool {
        self.opts.src_remote
            && self
                .opts
                .capacity
                .get()
                .is_some_and(|c| c.minimum_buffers())
    }

    /// Only automatic sizing uses the compact windows. Re-evaluate the
    /// active count between batches and ranges, never while draining one.
    pub(super) fn select_windows(&mut self) {
        self.compact_windows = self
            .opts
            .capacity
            .get()
            .is_some_and(|capacity| capacity.compact(self.gate.active(), self.id));
    }

    /// Whether the receiver copies this file for one request with others like
    /// it, although it is too large for a batch of small files. Only a new
    /// file, which `CopyLocal` would copy the same way.
    fn copies_grouped(&self, job: &FileJobData, existing: Option<&Destination>) -> bool {
        job.entry.size > LOCAL_FAST_FILE_BYTES
            && job.entry.size <= LOCAL_GROUPED_FILE_BYTES.min(self.opts.tuning.batch_bytes())
            && existing.is_none()
            && !job.inplace
            && !job.not_cloned
            && matches!(job.target_condition, TargetCondition::Any)
            && !self.opts.has_expected_for(job)
            && self
                .opts
                .copy_policy(self.bwlimit.is_some())
                .prefer_whole_files()
            && self
                .opts
                .small_file_copies
                .get()
                .is_some_and(|which| which.grouped_from == Some(job.entry.dev))
    }

    fn reads_small(device: Option<u64>, job: &WorkerJob) -> bool {
        // On smaller files, checking the source again costs more
        // than sending its contents with the request.
        job.entry.size >= 16 << 10
            && device == Some(job.entry.dev)
            && !job.inplace
            && !job.not_cloned
            && job.dst_entry.is_none()
            && matches!(job.target_condition, TargetCondition::Any)
    }

    fn small_read_device(&self, jobs: &[WorkerJob], timed: bool) -> Option<u64> {
        let device = self.opts.small_file_copies.get()?.read_from?;
        // A worker or two benefit from the sender reading ahead.
        // During tuning, keep mixed groups on the sender so a timed
        // read can stop anywhere and hand back the unread suffix.
        (self.gate.active() > 2
            && (!timed
                || jobs.iter().all(|job| {
                    Self::reads_small(Some(device), job) && !self.opts.has_expected_for(job)
                })))
        .then_some(device)
    }

    /// Which small files the receiver takes from their sources instead of
    /// being sent their contents. Larger files can use `CopyLocal`.
    fn small_copies(&self, jobs: &[WorkerJob]) -> Vec<Option<SmallCopy>> {
        // A clone keeps zeros that are allocated.
        let Some(which) = self
            .opts
            .small_file_copies
            .get()
            .filter(|_| !self.opts.sparse)
        else {
            return vec![None; jobs.len()];
        };
        let policy = self.opts.copy_policy(self.bwlimit.is_some());
        if !policy.allows_receiver_copy() {
            return vec![None; jobs.len()];
        }
        // Let the sender time its first read before moving a group.
        let timed = self.sched.read_portion().is_some();
        let device = if timed
            && (!self.batch_budget.fast_reads || jobs.len() > crate::sched::SLOW_PORTION_FILES)
        {
            None
        } else {
            self.small_read_device(jobs, timed)
        };
        let unclonable = which
            .clone_all
            .then(|| self.opts.unclonable_devices.lock().unwrap());
        // More workers may have joined since we formed the groups.
        let mut left = crate::sched::SLOW_PORTION_FILES;
        let source = |job: &WorkerJob| {
            if self.copies_grouped(job, job.dst_entry.as_deref()) {
                return Some(SmallCopy::InKernel);
            }
            if job.entry.size == 0 || job.inplace || job.not_cloned {
                return None;
            }
            // A checked file can still use copy_file_range when an
            // ordinary one has failed to clone from the same device.
            if unclonable
                .as_ref()
                .is_some_and(|devices| !devices.contains(&job.entry.dev))
                || (which.checked_from == Some(job.entry.dev) && self.opts.has_expected_for(job))
            {
                Some(SmallCopy::TryClone)
            } else if left > 0 && Self::reads_small(device, job) && !self.opts.has_expected_for(job)
            {
                left -= 1;
                Some(SmallCopy::Read)
            } else {
                None
            }
        };
        jobs.iter().map(source).collect()
    }

    /// How many small files to claim for one request.
    fn claim_limit(&self) -> WorkSize {
        let adaptive = self.adaptive_batches() && !self.one_request;
        if self.grouped && adaptive {
            return self.grouped_budget.limit();
        }
        let mut limit = if adaptive {
            self.batch_budget.limit()
        } else {
            WorkSize::UNLIMITED
        };
        if self.sched.read_portion().is_some() {
            limit.files = limit.files.min(self.batch_budget.portion);
        }
        if self.sched.fills_requests() {
            // Fewer files would take as long.
            let least = crate::fsops::PARALLEL_WRITES;
            limit.files = limit.files.max(least);
            limit.bytes = limit.bytes.max(least as u64 * LOCAL_FAST_FILE_BYTES);
        }
        limit
    }

    /// A read of `group` ended after so many files. Let any worker read the
    /// rest, and tell the tuner about slow ones.
    fn end_portion(&mut self, portion: Portion, group: &mut std::ops::Range<usize>, files: usize) {
        let took = portion.since.elapsed();
        self.batch_budget.note_read(files, took, portion.limit);
        if took >= portion.limit {
            self.sched
                .note_slow_read(portion.since, portion.delivered, files);
        }
        let read = group.start + files;
        if let Some(batch) = self.sharing.as_ref().filter(|_| read < group.end) {
            self.sched.return_unread(batch, read..group.end);
            group.end = read;
        }
    }

    pub(super) fn adaptive_batches(&self) -> bool {
        !self.opts.tuning.batch_override()
            && self.opts.tuning.request_size.is_none()
            && self.opts.tuning.pipeline_depth.is_none()
    }

    pub(super) fn fast_batch(&mut self, batch: &mut Vec<usize>) -> Result<()> {
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event(
            "SYQ_TEST_WORKER_EVENTS",
            format_args!("batch {} {}", self.id, batch.len()),
        )?;
        self.sched.order_reads(batch);
        let mut jobs: Vec<WorkerJob> = {
            let all = self.sched.jobs.lock().unwrap();
            batch.iter().map(|&i| all.snapshot(i)).collect()
        };
        self.grouped = (jobs.iter()).any(|job| self.copies_grouped(job, job.dst_entry.as_deref()));
        let _large = self.grouped.then(|| self.sched.begin_large_batch(batch));
        self.benchmark.small_batches += 1;
        self.benchmark.max_batch_files = self.benchmark.max_batch_files.max(jobs.len() as u64);
        self.benchmark.max_batch_bytes = self
            .benchmark
            .max_batch_bytes
            .max(jobs.iter().map(|j| j.entry.size).sum());
        // Each group keeps whole files, so publication and per-file hashes
        // are unchanged. Every destination is a receiver process whose data
        // connection pipelines requests, so a batch's groups feed bounded
        // read and write windows rather than moving its whole payload before
        // the first write, and idle workers take the later groups. Return
        // the first group before collecting a full read window.
        // A same-machine copy's receiver runs on this machine, so its
        // requests cost no network round trip and its groups stay small
        // enough in files to share out when every file is queued at once.
        // When only one worker fits, it can overlap several requests
        // within the same batch. Start writing tiny files before the
        // entire batch has been read. Otherwise keep groups large so
        // that the remote end needs fewer round trips.
        let group_files = if self.opts.same_host {
            LOCAL_GROUP_FILES
        } else if self.automatic_remote_batches() && self.one_worker_fits() {
            STARTUP_BATCH_FILES
        } else {
            usize::MAX
        };
        let initial = self.claim_limit();
        // The receiver reads back each checked stage before publishing.
        // Keep only a few such reads in each group, even when the files
        // are tiny.
        let local_checks = self.opts.same_host && !self.opts.mapping_expected_hashes.is_empty();
        let mut checks = 0;
        // Limit how much a slow receiver can hold. Keep the sender's
        // usual groups intact when it reads a mix of files for the tuner.
        let device = self.small_read_device(&jobs, self.sched.read_portion().is_some());
        let mut reads = 0;
        let mut groups = Vec::new();
        let mut start = 0;
        let mut bytes = 0u64;
        let mut path_bytes = 0usize;
        // What the files' failures could add to the reply: each names its
        // destination, so a group of long paths holds fewer files.
        let mut replies = crate::proto::SmallFileReplies::default();
        let reply_hint = |job: &WorkerJob| crate::proto::failed_small_file_hint(&job.dst());
        for (i, job) in jobs.iter().enumerate() {
            let check = local_checks && self.opts.has_expected_for(job);
            let read = (Self::reads_small(device, job) && !check)
                || self.copies_grouped(job, job.dst_entry.as_deref());
            let source_bytes = job_source_request_bytes(job);
            let file_bytes = job.entry.size.saturating_add(
                job.entry
                    .inode_metadata
                    .as_ref()
                    .map_or(0, |m| m.size_hint()) as u64,
            );
            let first_limit = if start == 0 {
                initial
            } else {
                WorkSize::UNLIMITED
            };
            if i > start
                && (bytes.saturating_add(file_bytes)
                    > FAST_GROUP_BYTES
                        .min(crate::proto::MAX_READ_BYTES)
                        .min(first_limit.bytes)
                    || path_bytes.saturating_add(source_bytes) > SOURCE_BATCH_PATH_BYTES
                    || i - start >= group_files.min(first_limit.files)
                    || (check && checks >= 4)
                    || (read && reads >= crate::sched::SLOW_PORTION_FILES)
                    || !replies.fits(
                        job.paths.dst_len(),
                        || jobs[start..i].iter().map(reply_hint).sum(),
                        || reply_hint(job),
                    ))
            {
                groups.push(start..i);
                start = i;
                checks = 0;
                reads = 0;
                bytes = 0;
                path_bytes = 0;
                replies.start();
            }
            checks += usize::from(check);
            reads += usize::from(read);
            bytes += file_bytes;
            path_bytes = path_bytes.saturating_add(source_bytes);
            replies.add(job.paths.dst_len(), || reply_hint(job));
        }
        if start < jobs.len() {
            groups.push(start..jobs.len());
        }
        let (first, shared) = self.sched.share_fast_groups(
            jobs.iter()
                .zip(batch.iter())
                .map(|(job, &idx)| (job.entry.size, idx))
                .collect(),
            groups.into(),
        );
        let mut first = Some(first);
        let groups = |limit: WorkSize| {
            first
                .take()
                .or_else(|| shared.lock().unwrap().claim(limit.files, limit.bytes))
        };
        // None means no destination result: an unissued group or a read
        // drained after another group's error is still safe to requeue.
        let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
        self.sharing = Some(shared.clone());
        let result = self.transfer_small_batches(&jobs, groups, &mut results);
        self.sharing = None;
        let owned = self.sched.finish_fast_groups(&shared);
        // Fix the caller's ownership even on transport loss, before its retry
        // loop can requeue files that another worker has already taken.
        let mut keep = owned.iter();
        batch.retain(|_| *keep.next().unwrap());
        let mut keep = owned.iter();
        jobs.retain(|_| *keep.next().unwrap());
        let mut results: Vec<_> = results
            .into_iter()
            .zip(owned)
            .filter_map(|(result, own)| own.then_some(result))
            .collect();
        let result = self.recheck_ended(&jobs, &mut results, result);
        let (credited, credited_files) = jobs
            .iter()
            .zip(&results)
            .filter(|(_, result)| matches!(result, Some(Ok(SmallPutResult::Published(_)))))
            .fold((0, 0), |(bytes, files), (job, _)| {
                (bytes + job.entry.size, files + 1)
            });
        if result.is_err() && !self.keeps_confirmed() {
            self.progress.bytes_done.fetch_sub(credited, Relaxed);
            self.progress.undo_tuning_files(credited_files);
            return result;
        }
        for ((idx, j), res) in batch.iter().zip(jobs.iter()).zip(results) {
            let Some(res) = res else {
                self.sched.requeue(*idx);
                continue;
            };
            if let Err(e) = res {
                if let Some(refusal) = crate::fsops::not_cloned(&e) {
                    // Send the contents on retry, or take the per-file
                    // path for a file with an expected hash.
                    match refusal {
                        NotCloned::ThisFile => {
                            self.sched.jobs.lock().unwrap()[*idx].not_cloned = true;
                        }
                        NotCloned::ItsDevice => {
                            let mut unclonable = self.opts.unclonable_devices.lock().unwrap();
                            unclonable.insert(j.entry.dev);
                        }
                    }
                    self.sched.requeue(*idx);
                    continue;
                }
                // Only a destination reply can establish a policy skip.
                // A failed source read never reached the destination.
                let destination = ChangeFailed::is(&e);
                if destination && self.kept_by_policy(j, &e) {
                    self.skip_kept(*idx, j);
                    continue;
                }
                let failure = CopyFailure::of(&e, self.opts.failure_hint_at(&j.dst()));
                let listing = if destination {
                    crate::results::ReceiverListing::Listed
                } else {
                    crate::results::ReceiverListing::Unlisted
                };
                self.report_file_failure(j, &failure, listing);
                self.sched.fail_file(*idx);
                if capacity_os_kind(failure.os_kind) {
                    self.sched.abort();
                }
                continue;
            }
            let result = res.expect("successful read/publication checked above");
            let published = match result {
                SmallPutResult::Published(identity) => identity,
                SmallPutResult::SourceChanged(now) => {
                    self.retry_changed_small(*idx, j, *now);
                    continue;
                }
            };
            if let Err(error) = self.record_hardlink_identity(*idx, j, published) {
                self.file_error(*idx, error)?;
                continue;
            }
            j.done().store(j.entry.size, Relaxed);
            // Already counted for tuning when the destination acknowledged it.
            self.progress.files_done.fetch_add(1, Relaxed);
            self.note_replaced(j);
            if let Some(results) = self.progress.results_writer() {
                results.emit_operation_expected(
                    &crate::results::OperationRecord {
                        action: "transfer_file",
                        dst: j.rel_bytes(),
                        src: j.src_rel(),
                        kind: "file",
                        disposition: "succeeded",
                        bytes: Some(j.entry.size),
                        attempts: Some(u64::from(j.attempt) + 1),
                        retryable: None,
                        class: None,
                        os_kind: None,
                        message: None,
                    },
                    self.opts.expected_for(j.rel_bytes()),
                );
            }
            self.opts
                .settled_source_job(&self.progress, j, j.dst_entry.as_deref());
            self.report_completion(j, None);
        }
        result
    }

    /// Look again at the sources of those of these small files that ended too early, unless the
    /// batch failed: one that has changed is copied again. Without a connection, they wait for
    /// the next worker.
    fn recheck_ended(
        &mut self,
        jobs: &[WorkerJob],
        results: &mut [Option<SmallPutOutcome>],
        batch: Result<()>,
    ) -> Result<()> {
        let has_ended = |result: &Option<SmallPutOutcome>| {
            matches!(result, Some(Err(error))
                if !ChangeFailed::is(error) && crate::conn::source_ended(error))
        };
        let ended: Vec<usize> = (0..jobs.len())
            .filter(|&i| has_ended(&results[i]))
            .collect();
        if ended.is_empty() || batch.is_err() && !self.transport_dead() {
            return batch;
        }
        let asked: Vec<WorkerJob> = ended.iter().map(|&i| jobs[i].clone()).collect();
        match batch.and_then(|()| self.recheck_each(&asked)) {
            Ok(found) => {
                for (i, now) in ended.into_iter().zip(found) {
                    // One that can't be looked at fails for the first reason.
                    let Ok(now) = now else { continue };
                    if self.changed_since_scan(&jobs[i], now.as_ref()) {
                        results[i] = Some(Ok(SmallPutResult::SourceChanged(Box::new(now))));
                    }
                }
                Ok(())
            }
            Err(error) => {
                ended.into_iter().for_each(|i| results[i] = None);
                Err(error)
            }
        }
    }

    /// Update the next attempt while the caller still owns the file.
    /// No bytes from this attempt were credited or published.
    fn refresh_unpublished(&self, idx: usize, j: &WorkerJob, e: Entry) {
        if !self.opts.quiet {
            self.progress.eprintln(&format!(
                "syq: {}: changed during transfer, retrying",
                j.rel()
            ));
        }
        let mut all = self.sched.jobs.lock().unwrap();
        let job = &mut all[idx];
        self.progress.bytes_total.fetch_sub(j.entry.size, Relaxed);
        self.progress.bytes_total.fetch_add(e.size, Relaxed);
        job.entry = e.into();
        job.attempt += 1;
    }

    /// A small file whose source changed after it was planned: retry it with
    /// the source's new metadata, or report it when it vanished, is no
    /// longer a regular file, or has no attempts left.
    pub(super) fn retry_changed_small(&self, idx: usize, j: &WorkerJob, now: Option<Entry>) {
        // Only a regular file is copied again: what else took the source's
        // place is not handed on as the file to copy.
        let now = now.filter(|now| now.kind == Kind::File);
        // Nothing was published, so the retry is held to the same condition.
        if let (Some(e), true) = (now, j.attempt + 1 < MAX_ATTEMPTS) {
            self.refresh_unpublished(idx, j, e);
            self.sched.requeue(idx);
        } else {
            self.report_file_failure(
                j,
                &CopyFailure {
                    class: "io",
                    retryable: "yes",
                    os_kind: None,
                    message: "source changed during transfer (or vanished)".into(),
                },
                crate::results::ReceiverListing::Unlisted,
            );
            self.sched.fail_file(idx);
        }
    }

    pub(super) fn file_error(&mut self, idx: usize, e: anyhow::Error) -> Result<()> {
        // Range validation can leave pipelined source replies and destination
        // acknowledgments unread. End this worker and abort the copy; neither
        // connection may serve another job or enter transport recovery.
        // A refused setup request fails every later reply on its connection,
        // whatever file they are for: it is the copy's failure, as when the
        // worker waited for that reply before taking work.
        if e.is::<RangeReplyMismatch>()
            || self.transport_dead()
            || crate::conn::is_deferred_request_error(&e)
        {
            return Err(e);
        }
        let job = self.job(idx);
        if self.kept_by_policy(&job, &e) {
            self.skip_kept(idx, &job);
            return Ok(());
        }
        self.record_file_failure(idx, &e);
        Ok(())
    }

    /// The receiver's reply can establish a file failure even if another
    /// request has since lost its connection. Record it before reconnecting.
    pub(super) fn record_file_failure(&self, idx: usize, error: &anyhow::Error) {
        if self.sched.fail_file(idx) {
            let job = self.job(idx);
            let failure = CopyFailure::of(error, self.opts.failure_hint_at(&job.dst()));
            let listing = self.receiver_listing(idx, error);
            self.report_file_failure(&job, &failure, listing);
            if capacity_os_kind(failure.os_kind) {
                self.sched.abort();
            }
        }
    }

    /// Whether `job`'s failure only shows a destination its existing-file
    /// policy keeps: the receiver found, before changing anything, that the
    /// destination did not meet the condition the policy set
    /// (`FileJobData::policy_condition`): under `--if-exists=keep` a name
    /// something else took, under `--only-existing` a file that went or
    /// changed since the scan. Such a file is skipped, as one the scan
    /// found would have been, not failed.
    pub(super) fn kept_by_policy(&self, job: &WorkerJob, error: &anyhow::Error) -> bool {
        job.policy_condition && crate::fsops::is_condition_not_met(error)
    }

    /// Skip `job`, whose destination its existing-file policy keeps
    /// (`kept_by_policy`).
    pub(super) fn skip_kept(&self, idx: usize, job: &WorkerJob) {
        // Retired as a failure is, so that no hard link gives it a new name,
        // but reported as skipped, once: a file split between workers can
        // reach here from each.
        if !self.sched.fail_file(idx) {
            return;
        }
        self.sched.take_receiver_hold(idx);
        self.progress.files_total.fetch_sub(1, Relaxed);
        self.progress.kept_existing.fetch_add(1, Relaxed);
        self.progress.files_excluded.fetch_add(1, Relaxed);
        if !self.opts.quiet {
            self.progress
                .eprintln(&format!("syq: {}: {}", job.rel(), self.opts.kept_note()));
        }
    }

    /// How a command-restricted receiver reports this file's failure: as
    /// its own reply to a change, as a file it was writing and never
    /// published, or not at all.
    fn receiver_listing(
        &self,
        idx: usize,
        error: &anyhow::Error,
    ) -> crate::results::ReceiverListing {
        if !self.progress.receiver_lists_failures() {
            return crate::results::ReceiverListing::Unlisted;
        }
        let held = self.sched.take_receiver_hold(idx);
        if ChangeFailed::is(error) {
            crate::results::ReceiverListing::Listed
        } else if held {
            crate::results::ReceiverListing::Explained
        } else {
            crate::results::ReceiverListing::Unlisted
        }
    }

    /// A command-restricted receiver now holds this file unfinished, until
    /// it is published.
    pub(super) fn receiver_holds(&self, idx: usize) {
        if self.progress.receiver_lists_failures() {
            self.sched.receiver_holds(idx);
        }
    }

    /// The receiver published this file.
    pub(super) fn receiver_published(&self, idx: usize) {
        if self.progress.receiver_lists_failures() {
            self.sched.receiver_published(idx);
        }
    }

    /// Count the error and describe the same failure in both results records.
    fn report_file_failure(
        &self,
        job: &WorkerJob,
        failure: &CopyFailure,
        listing: crate::results::ReceiverListing,
    ) {
        self.progress.entry_error_classified(
            &format!("syq: {}: {}", job.rel(), failure.message),
            Some(failure.class),
            failure.os_kind,
            Some((job.rel_bytes(), listing)),
        );
        // Verification reports differences and inspection failures as errors,
        // never as a transfer operation that could be mistaken for a write.
        if self.opts.dry_run {
            return;
        }
        if let Some(results) = self.progress.results_writer() {
            results.emit_operation_listed(
                &crate::results::OperationRecord {
                    action: "transfer_file",
                    dst: job.rel_bytes(),
                    src: job.src_rel(),
                    kind: "file",
                    disposition: "failed",
                    bytes: None,
                    attempts: Some(u64::from(job.attempt) + 1),
                    retryable: Some(failure.retryable),
                    class: Some(failure.class),
                    os_kind: failure.os_kind,
                    message: Some(&failure.message),
                },
                self.opts.expected_for(job.rel_bytes()),
                listing,
            );
        }
    }

    pub(super) fn job(&self, idx: usize) -> WorkerJob {
        self.sched.jobs.lock().unwrap().snapshot(idx)
    }

    /// Above the inline allowance, a whole-file checksum comparison on an
    /// approved source needs hashes before requesting any of the contents.
    /// The ordinary per-file path uses one source round trip for each file.
    pub(super) fn overlaps_source_hashes(&self) -> bool {
        self.opts.restricted_source
            && self.opts.src_remote
            && !self.opts.dst_remote
            && !self.opts.same_host
            && self.opts.checksum
            && !self.opts.reuses_blocks()
            && !self.opts.dry_run
            && !self.opts.snapshots.enabled()
            && !self.opts.inplace
            && !self.opts.block_explicit
            && !self.opts.protects_existing_contents()
            && self.opts.tuning == Default::default()
            && self.src.supports_request_pipelining()
    }

    fn look_ahead_hash(&self, idx: usize) -> bool {
        if !self.overlaps_source_hashes() {
            return false;
        }
        let jobs = self.sched.jobs.lock().unwrap();
        let job = &jobs[idx];
        // Preserve grouped inspection and its whole replacement fallback
        // when a destination cannot be read. Larger files already go
        // directly to the per-file comparison.
        let per_file = job.compare_per_file
            || (job.entry.size > self.compare_group_limits().0
                && !self.inspects_destination(job, jobs.destination(idx)));
        per_file
            && job.entry.size > self.whole_reply_limit()
            && self.whole_file_hashes(job.entry.size)
            && matches!(
                job.target_condition,
                TargetCondition::Any | TargetCondition::Matches { .. }
            )
            && !job.inplace
            && !job.replace
            && !job.compared
            && job.attempt == 0
            && !self.opts.has_expected_for(job)
            && jobs
                .destination(idx)
                .is_some_and(|existing| self.compares_first(job, existing))
    }

    /// Keep a bounded window of source hashes in flight, then use the
    /// normal per-file preparation, held destination and final source check.
    /// Every file here has a regular probe claim, including the first.
    fn compare_whole_files(&mut self, idx: usize) -> Result<()> {
        let window = crate::transfer_tuning::COMPARE_WINDOW;
        self.settle_setup_latency();
        let budget = self.batch_budget.hash_lookahead_bytes();
        // Include any checks still awaiting replies for earlier files.
        let count = self
            .src
            .reply_queue()
            .unwrap_or(window)
            .min(window)
            .saturating_sub(self.publications.len() + 1);
        let mut files = vec![idx];
        // The current file would be hashed even without look-ahead.
        for other in self
            .sched
            .take_probe_peers(idx, self.gate.active(), count, budget)
        {
            if self.look_ahead_hash(other) {
                files.push(other);
            } else {
                self.sched.return_unstarted(Item::File(other));
            }
        }
        if files.len() == 1 {
            return self.handle_file(idx).or_else(|e| self.file_error(idx, e));
        }
        let mut pending = std::collections::VecDeque::new();
        for &i in &files {
            let req = self.source_hash_request(&self.job(i));
            match self.src.send_pending(req) {
                Ok(reply) => pending.push_back((i, reply)),
                Err(error) => {
                    for &probe in &files {
                        self.sched.requeue_probed(probe);
                    }
                    return Err(error);
                }
            }
        }
        while let Some((i, reply)) = pending.pop_front() {
            let mut hash = Some(reply);
            let handled = if self.sched.is_aborted() || self.hands_back_ranges() {
                self.sched.return_unstarted(Item::File(i));
                Ok(())
            } else {
                // A worker can retire or another can join while earlier
                // files are being handled. Each file has its own data window.
                self.select_windows();
                self.handle_with_hash(i, &mut hash)
                    .or_else(|e| self.file_error(i, e))
            };
            // Preparation can choose another route before the source hashes
            // are needed. Consume an unused reply on a surviving connection.
            let drained = hash.map_or(Ok(()), |r| self.src.take_reply(r).map(drop));
            if let Err(error) = handled.and(drained) {
                for (probe, _) in pending {
                    self.sched.requeue_probed(probe);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn handle_file(&mut self, idx: usize) -> Result<()> {
        self.handle_with_hash(idx, &mut None)
    }

    fn handle_with_hash(
        &mut self,
        idx: usize,
        hash: &mut Option<crate::conn::PendingReply>,
    ) -> Result<()> {
        /// How the file is completed once planned.
        enum Plan {
            /// A peer can take this known difference before staging starts.
            RequeueDifference,
            RequeueForRanges,
            /// These ranges are sent, and then the staged or in-place file
            /// still needs `Finalize`.
            Send(Vec<(u64, u64)>),
            /// The receiver copied every byte itself, already counted as
            /// copied; the file still needs `Finalize`.
            Copied,
            Linked,
            /// A verified content match whose metadata is already applied:
            /// only the source check remains.
            Matched(MetadataOutcome),
        }

        let job = self.job(idx);
        if job.comparison != RangeComparison::Off {
            // A source-change retry chooses its policy again from current facts.
            self.sched.jobs.lock().unwrap()[idx].comparison = RangeComparison::Off;
        }
        let size = job.entry.size;
        let opts = self.opts.clone();
        let mut upload_piece = None;

        let planned: Result<Plan> = (|| {
            if self.opts.protects_existing_contents() && job.dst_entry.is_some() {
                anyhow::ensure!(
                    self.opts.if_exists != Some(crate::cli::IfExists::Error),
                    CopyProblem::Conflict(format!(
                        "destination already exists: {} (--if-exists=error)",
                        self.opts.display_target(&job.dst())
                    ))
                );
                let diff = self.diff_final_and_hold(&job)?;
                anyhow::ensure!(
                    diff.ranges.is_empty() && diff.held_len == Some(size),
                    CopyProblem::Conflict(self.opts.file_difference_message(&job.dst()))
                );
                // A content-identical file the receiver will not keep is
                // replaced below, as a changed file is.
                if !job.replace {
                    return self.finish_matched_basis(idx, &job).map(Plan::Matched);
                }
            }

            if let Some(outcome) = self.try_expected_match(idx, &job)? {
                return Ok(Plan::Matched(outcome));
            }

            // What this copy wrote in place before its source changed still
            // needs `Finalize`, which gives a new file its mode. `Prepare` sees
            // to it that this is the file that was compared, and that it keeps
            // the length that the source has now.
            let finish_match = |worker: &mut Self| {
                if job.wrote_in_place {
                    worker.prepare_file(idx, &job, true)?;
                    return Ok(Plan::Send(vec![]));
                }
                worker.finish_matched_basis(idx, &job).map(Plan::Matched)
            };
            // A file a grouped comparison already found different, or could not
            // patch, is copied whole without comparing it again.
            let reuse_blocks = !job.compared && self.opts.reuses_blocks();
            let checksum = self.opts.checksum && !job.compared;
            let final_file = job
                .dst_entry
                .as_deref()
                .filter(|entry| entry.kind() == Kind::File);
            // A local whole-file copy only needs to find the first difference.
            // Probe before looking for a snapshot so a match keeps its inode
            // and a snapshot miss doesn't start the comparison over.
            let mut known_different = false;
            if checksum && self.opts.same_host && !reuse_blocks && size > 0 && !job.replace {
                if let Some(existing) = final_file {
                    if existing.size() == size && self.matches_final_windows(&job)? {
                        return finish_match(self);
                    }
                    known_different = true;
                }
            }

            // A source that changed gets another look in the snapshots.
            let look_up = opts.snapshots.enabled()
                && (job.attempt > 0
                    || !self.sched.jobs.lock().unwrap().has_looked_up_snapshot(idx));
            if look_up
                && !job.compare_per_file
                && !self.sched.is_aborted()
                && opts.expected_hashes_for(&job).is_none()
                && !matches!(
                    job.target_condition,
                    TargetCondition::MatchesFingerprint { .. }
                )
            {
                if !known_different
                    && !job.replace
                    && self.opts.checksum
                    && final_file.is_some_and(|entry| entry.size() == size)
                {
                    let diff = self.diff_final_and_hold(&job)?;
                    if diff.ranges.is_empty() && diff.held_len == Some(size) {
                        return self.finish_matched_basis(idx, &job).map(Plan::Matched);
                    }
                }
                let reply = self.try_snapshot(idx, &job)?;
                if self.snapshot_linked(idx, &job, reply)? {
                    return Ok(Plan::Linked);
                }
            }

            // Only a new file is written in place (`--in-place=new`).
            let inplace = job.inplace;
            // Same-machine copy: let the receiver move the bytes directly (kernel
            // offload, or an eligible sequential userspace writer) instead of
            // framing, hashing and scheduling them through the transport.
            // copy_file_range cannot be paced, so a limited same-machine transfer
            // uses the regular userspace path (also useful for mounted NFS paths).
            // Reuse needs comparison only when there is a final file to compare.
            // Fresh files can still use the whole-file shortcut with reuse enabled.
            let from_snapshot = {
                let jobs = self.sched.jobs.lock().unwrap();
                self.starts_from_snapshot(&jobs, idx, &jobs[idx])
            };
            let compare_existing = (final_file.is_some() || from_snapshot) && reuse_blocks;
            if !(compare_existing || job.attempt > 0 && reuse_blocks)
                && self
                    .opts
                    .copy_policy(self.bwlimit.is_some())
                    .file_operation(job.entry.size)
                    == crate::copy_policy::FileOperation::ReceiverCopy
            {
                if self.try_copy_local(idx, &job)? {
                    return Ok(Plan::Copied);
                }
                // Some local filesystems can fit more direct copies than
                // range transfers. On the first decline, reduce the limit
                // before creating any range work or allocating its buffers.
                if let Some(&workers) = self.opts.local_range_workers.get() {
                    if self.gate.resource_limit() > workers {
                        self.gate.limit_resources(workers);
                    }
                    if self.id >= workers {
                        return Ok(Plan::RequeueForRanges);
                    }
                }
                // The one-worker automatic start was only a cheap direct
                // copy probe. Restore the normal local worker count before
                // exposing userspace ranges for an unsupported offload.
                self.sched.request_direct_fallback(idx);
            }
            let final_entry = job.dst_entry.as_deref();
            if let Some(f) = &final_entry {
                if f.kind() == Kind::Dir {
                    bail!("destination is a directory");
                }
            }
            let final_is_file = final_entry.as_ref().is_some_and(|f| f.kind() == Kind::File);
            let split = job.attempt == 0
                && (!reuse_blocks || !final_is_file)
                && size > self.sched.min_split
                && opts.ssh_channels.split_download.load(Relaxed);
            let full = || {
                if size == 0 {
                    vec![]
                } else if split {
                    // This is a whole download, with no partial or blocks
                    // to reuse. Split once, before either channel can read.
                    // Give any trailing partial block to the second half.
                    let middle = (size / opts.block).div_ceil(2) * opts.block;
                    vec![(0, middle), (middle, size)]
                } else {
                    vec![(0, size)]
                }
            };
            // Unless --inplace was explicit, changed files are published
            // through a sidecar + atomic rename. Small new files normally take
            // the batched small-file path instead of reaching this worker path.

            // Compare before requesting write access or resizing an in-place
            // destination. A matching read-only file needs only metadata work.
            // Prepare binds any writes to this held inode, and the comparison
            // below is reused rather than hashing the contents a second time.
            // A file the equality probe above found different is not compared
            // again.
            let inplace_diff =
                if inplace && final_is_file && (reuse_blocks || (checksum && !known_different)) {
                    let diff = self.diff_final_and_hold(&job)?;
                    if diff.ranges.is_empty() && diff.held_len == Some(size) {
                        return finish_match(self);
                    }
                    // `--in-place=update`: a differing file the receiver will
                    // not update in place is replaced, from the file it
                    // holds: a stage is seeded from its matching blocks, a
                    // clone where the filesystem can make one, and hashed as
                    // it is seeded, so neither file is compared again. The
                    // receiver does not vouch for the file, which may have
                    // changed since: the stage's hashes, not the
                    // comparison's, decide what is sent.
                    if let Some(reason) = diff.refused {
                        self.refuse_in_place(idx, reason);
                        let job = self.job(idx);
                        if !reuse_blocks {
                            return self.stage_whole_file(idx, &job, full()).map(Plan::Send);
                        }
                        let prepared = self.prepare_file(idx, &job, false)?;
                        if prepared.partial_size.is_some() {
                            return Ok(Plan::Send(self.resume_ranges(idx, &job, false)?));
                        }
                        if !self.whole_file_hashes(size) {
                            return Ok(Plan::Send(self.stage_large_file(idx, &job, true)?));
                        }
                        return Ok(Plan::Send(self.reuse_blocks_from(
                            &job,
                            diff.source_hashes,
                            &diff.ranges,
                            true,
                        )?));
                    }
                    Some(diff)
                } else {
                    None
                };

            // One receiver turn now both observes resumable state and prepares
            // it. When a final-file basis exists, leave an absent sidecar
            // absent until the content comparison shows a difference, or has an
            // older version in a snapshot to compare.
            let prepared = self.prepare_file(
                idx,
                &job,
                inplace
                    || !(final_is_file || from_snapshot)
                    || (!reuse_blocks && (!checksum || job.replace)),
            )?;
            let inplace_ranges = inplace_diff.map(|diff| diff.ranges);

            if prepared.partial_size.is_some() || prepared.has_candidates || final_is_file {
                self.sched.request_direct_fallback(idx);
            }
            if inplace {
                let ranges = if reuse_blocks {
                    inplace_ranges.unwrap_or_else(full)
                } else {
                    full()
                };
                return Ok(Plan::Send(ranges));
            }
            // Resume an owned output or a previous invocation's partial,
            // independently of the policy for reusing the final destination.
            if prepared.partial_size.is_some()
                || from_snapshot
                || (prepared.has_candidates
                    && !reuse_blocks
                    && (!checksum || !final_is_file || job.replace))
            {
                if size == 0 {
                    // Discovery can report a donor without creating our output.
                    // Even an empty replacement needs its own file to publish.
                    if prepared.partial_size.is_none() {
                        self.prepare_file(idx, &job, true)?;
                    }
                    return Ok(Plan::Send(vec![]));
                }
                return Ok(Plan::Send(self.resume_ranges(idx, &job, from_snapshot)?));
            }
            // A file the receiver will not keep is replaced as a changed file
            // is, whatever its contents: with block reuse, a stage is seeded
            // from it (a clone where the filesystem can make one) and then
            // compared, so it is read at most once; otherwise it is copied
            // whole into the sidecar Prepare created.
            if job.replace && final_is_file && !inplace {
                if !reuse_blocks {
                    return Ok(Plan::Send(full()));
                }
                if size == 0 {
                    // There is nothing to compare, but still a file to publish.
                    self.prepare_file(idx, &job, true)?;
                    return Ok(Plan::Send(vec![]));
                }
                if !self.bandwidth_limited_remote_source() {
                    self.stage_comparison(idx, &job, true)?;
                    return Ok(Plan::Send(full()));
                }
            }
            // Probe equality without creating a sidecar. A difference restarts
            // the staged pipeline; equal prefixes need not survive that restart.
            // Explicit checksums and protected/in-place checks stay separate.
            if !inplace
                && reuse_blocks
                && final_is_file
                && !checksum
                && !self.bandwidth_limited_remote_source()
                && size > 0
            {
                if final_entry.is_some_and(|entry| entry.size() == size)
                    && self.matches_final_windows(&job)?
                {
                    return self.finish_matched_basis(idx, &job).map(Plan::Matched);
                }
                self.stage_comparison(idx, &job, true)?;
                return Ok(Plan::Send(full()));
            }

            if !reuse_blocks {
                // An explicit checksum may still establish a complete match.
                // A differing final file contributes no blocks to the output.
                if checksum && final_is_file {
                    // Same-host files were probed before the copy decision;
                    // remote copies and empty files compare here.
                    if !known_different {
                        let prefetched = hash.is_some();
                        let diff = self.diff_final_with_hash(&job, hash)?;
                        if diff.ranges.is_empty() && diff.held_len == Some(size) {
                            return self.finish_matched_basis(idx, &job).map(Plan::Matched);
                        }
                        // A data read here would queue behind the remaining
                        // source hashes while the destination is idle. Let
                        // any worker take the replacement, including this
                        // one after the window drains. A whole-file copy
                        // needs no blocks from the held basis.
                        if prefetched {
                            return Ok(Plan::RequeueDifference);
                        }
                    }
                    return self.stage_whole_file(idx, &job, full()).map(Plan::Send);
                }
                return Ok(Plan::Send(full()));
            }
            if final_is_file {
                let diff = self.diff_final_and_hold(&job)?;
                if diff.ranges.is_empty() && diff.held_len == Some(size) && !job.replace {
                    return self.finish_matched_basis(idx, &job).map(Plan::Matched);
                }
                if !self.whole_file_hashes(size) {
                    return Ok(Plan::Send(self.stage_large_file(idx, &job, true)?));
                }
                // Seeding from the final file prepares this one.
                self.receiver_holds(idx);
                return Ok(Plan::Send(self.reuse_blocks(
                    &job,
                    diff.source_hashes,
                    &diff.ranges,
                )?));
            }
            if prepared.has_candidates {
                return Ok(Plan::Send(self.resume_ranges(idx, &job, false)?));
            }
            // Only a new, whole upload can use these short refill ranges.
            // Partials, comparisons and source-change retries keep their
            // existing range boundaries.
            if job.attempt == 0 && self.automatic_upload() {
                if self.sched.shares_upload(idx) {
                    // Limit the tuner before publishing the pieces, once
                    // Prepare has ruled out a resume. A partial can still
                    // restore the ordinary number of comparison workers.
                    self.gate.limit_resources(SHARED_UPLOAD_WORKERS);
                    opts.ssh_channels.whole_upload.store(true, Relaxed);
                    if self.gate.ready_through(1) {
                        self.sched.request_worker_count(SHARED_UPLOAD_WORKERS);
                    }
                    #[cfg(debug_assertions)]
                    crate::fsops::test_race_barrier(
                        "SYQ_TEST_SHARED_UPLOAD_READY_FILE",
                        "SYQ_TEST_SHARED_UPLOAD_CONTINUE_FILE",
                        "shared upload",
                    )?;
                    upload_piece = Some(2 << 20);
                } else if opts.ssh_channels.upload_shared.get().is_some() {
                    upload_piece = Some(self.sched.block);
                }
            }
            Ok(Plan::Send(full()))
        })();

        let plan = match planned {
            Ok(plan) => plan,
            Err(e) => {
                if self.end_failed_probe(idx, &e) {
                    return Ok(());
                }
                return Err(e);
            }
        };
        let (ranges, matched) = match plan {
            Plan::RequeueForRanges => {
                self.sched.requeue_probed(idx);
                return Ok(());
            }
            Plan::RequeueDifference => {
                self.sched.jobs.lock().unwrap()[idx].compared = true;
                self.sched.requeue_probed(idx);
                return Ok(());
            }
            Plan::Send(ranges) => (ranges, None),
            Plan::Matched(outcome) => (Vec::new(), Some(outcome)),
            Plan::Linked => {
                self.sched.ranges_ready(idx, vec![]);
                return self.complete_link(job);
            }
            Plan::Copied => {
                let guard = self.sched.begin_publication(idx);
                self.sched.ranges_ready(idx, vec![]);
                return self.publish_with(idx, None, guard);
            }
        };
        let to_send: u64 = ranges.iter().map(|(o, e)| e - o).sum();
        job.done().store(size - to_send, Relaxed);
        // The first attempt already accounted for each byte it wrote
        // or reused. A retry can find that same data at the final name.
        if !job.wrote_in_place {
            self.progress
                .bytes_unchanged
                .fetch_add(size - to_send, Relaxed);
        }
        self.progress.bytes_total.fetch_sub(size - to_send, Relaxed);
        let empty_guard = ranges.is_empty().then(|| self.sched.begin_publication(idx));
        match self.sched.start_ranges(idx, ranges, upload_piece) {
            Some(h) => {
                let start = h.lock().unwrap().pos;
                let mut credited = 0;
                let res = self.transfer_range(&h, &mut credited);
                if let Err(e) = res {
                    if self.transport_dead() {
                        self.sched.retry_range(&h, start + credited);
                        return Err(e);
                    }
                    self.file_error(idx, e)?;
                    self.sched.range_done(&h);
                    return Ok(());
                }
                if let Some(guard) = self.completes_file(&h) {
                    self.publish_with(idx, None, guard)?;
                }
            }
            None => self.publish_with(
                idx,
                matched,
                empty_guard.unwrap_or_else(|| self.sched.begin_publication(idx)),
            )?,
        }
        Ok(())
    }

    fn snapshot_plan(&self, idx: usize, job: &WorkerJob, source: FileFingerprint) -> SnapshotPlan {
        let mut meta = self.opts.metadata_for(job.rel_bytes(), &job.entry);
        meta.mode = self.create_mode(job);
        SnapshotPlan {
            source,
            same_machine: self.opts.same_machine,
            source_time: (job.entry.mtime, job.entry.mtime_nsec),
            meta,
            flags: self.publication_flags(job),
            scanned: job.scanned,
            condition: job.target_condition,
            lookup: snapshot_lookup(job),
            // A destination `--if-exists=error-if-different` found equal is
            // replaced only by a donor with the same contents.
            hash_required: self.opts.checksum
                || self.opts.hash_or_copy
                || (self.opts.protects_existing_contents() && job.dst_entry.is_some())
                || self.sched.jobs.lock().unwrap().has_changed_snapshot(idx),
            hash: None,
        }
    }

    fn snapshot_hash_request(&self, job: &WorkerJob) -> Request {
        Request::FileHash {
            path: job.src(),
            source: self.source_reference(job),
        }
    }

    /// The source's hash for comparing a snapshot file, or None when its
    /// size has changed.
    fn snapshot_source_hash(
        &self,
        job: &WorkerJob,
        response: Response,
    ) -> Result<Option<crate::hashing::Digest>> {
        let Response::FileHash { size, hash } = ok(response, "hash snapshot source")? else {
            bail!("unexpected source hash response");
        };
        let algorithm = self.opts.hash_policy.algorithm;
        Ok((size == job.entry.size).then(|| crate::hashing::Digest::from_hash(algorithm, &hash)))
    }

    /// Link a matching snapshot file, in the steps of a group of files
    /// (`link_snapshots`). Hash the source only when a candidate has passed
    /// the metadata checks and the copy requires equal contents.
    fn try_snapshot(&mut self, idx: usize, job: &WorkerJob) -> Result<SnapshotReply> {
        let mut file = SnapshotLookup {
            path: job.dst(),
            plan: self.snapshot_plan(idx, job, job.entry.fingerprint()),
            reserved: None,
            ruled_out: Vec::new(),
        };
        // A snapshot file with several names is held reserved from choosing
        // it through linking it.
        let mut turn = None;
        let mut changes = 0;
        loop {
            let request = Request::TrySnapshots {
                files: vec![file.clone()],
                first: true,
            };
            let mut replies = self.snapshot_requests(request, 1)?;
            let mut reply = replies.pop().expect("one reply")?;
            let ready = matches!(reply, SnapshotReply::Ready { .. });
            if let SnapshotReply::Ready { partials } = reply {
                #[cfg(debug_assertions)]
                snapshots::hold_with_snapshot_files_for_test()?;
                let request = super::publication::source_recheck_request(std::slice::from_ref(job));
                let now = super::publication::single_recheck_reply(self.src.call(request)?)?;
                if self.sched.is_aborted() {
                    return Ok(UNUSED);
                }
                match self.snapshot_source(job, now, &mut file.plan.source) {
                    SnapshotSource::Unchanged => {
                        let request = Request::PublishSnapshots(vec![self.snapshot_link(job)]);
                        reply = self
                            .snapshot_requests(request, 1)?
                            .pop()
                            .expect("one reply")?;
                    }
                    SnapshotSource::LookAgain if changes < snapshots::SNAPSHOT_RETRIES => {
                        changes += 1;
                        file.plan.hash = None;
                        file.ruled_out.clear();
                        file.reserved = None;
                        turn = None;
                        continue;
                    }
                    _ => {
                        return Ok(SnapshotReply::Unused {
                            partials,
                            older: true,
                        })
                    }
                }
            }
            let key = match reply {
                SnapshotReply::NeedsHash if file.plan.hash.is_none() => {
                    let response = self.src.call(self.snapshot_hash_request(job))?;
                    let Some(hash) = self.snapshot_source_hash(job, response)? else {
                        return Ok(UNUSED);
                    };
                    file.plan.hash = Some(hash);
                    continue;
                }
                SnapshotReply::Shared(key)
                    if file.reserved != Some(key) && !file.ruled_out.contains(&key) =>
                {
                    file.ruled_out.extend(file.reserved);
                    key
                }
                SnapshotReply::Changed => {
                    changes += 1;
                    if changes > snapshots::SNAPSHOT_RETRIES {
                        return Ok(UNUSED);
                    }
                    self.sched.jobs.lock().unwrap().snapshot_changed(idx);
                    file.plan.hash_required = true;
                    // The name can lead to another file now.
                    turn = None;
                    file.reserved = None;
                    continue;
                }
                reply if ready => return Ok(reply),
                reply @ SnapshotReply::Unused { .. } => return Ok(reply),
                other => bail!("unexpected snapshot lookup reply {other:?}"),
            };
            // Wait for another worker only while holding nothing.
            drop(turn.take());
            turn = self.sched.reserve_donor(key, true);
            if turn.is_none() {
                return Ok(UNUSED);
            }
            file.reserved = Some(key);
        }
    }

    /// Giving the source another name, or a filesystem renumbering it, can
    /// invalidate the check for a link to the source itself. Look through
    /// all the directories again with the current identity. The file may
    /// also have been replaced, so discard any hash read before the change.
    fn snapshot_source(
        &self,
        job: &WorkerJob,
        now: Option<Entry>,
        source: &mut FileFingerprint,
    ) -> SnapshotSource {
        let Some(now) = now else {
            return SnapshotSource::Copy;
        };
        if self.opts.source_changed(&job.entry, Some(&now)) {
            return SnapshotSource::Copy;
        }
        let current = crate::sched::SourceFile::from(now).fingerprint();
        if *source != current {
            *source = current;
            return SnapshotSource::LookAgain;
        }
        SnapshotSource::Unchanged
    }

    fn snapshot_link(&self, job: &WorkerJob) -> SnapshotLink {
        SnapshotLink {
            path: job.dst(),
            remove_partials: !self.progress.partials_may_be_payload.load(Relaxed),
        }
    }

    /// Send a request about `count` files, each with its own result.
    fn snapshot_requests(
        &mut self,
        request: Request,
        count: usize,
    ) -> Result<Vec<Result<SnapshotReply>>> {
        match change_ok(self.dst.call(request)?, SNAPSHOT_REQUEST)? {
            Response::Snapshots(replies) if replies.len() == count => Ok(replies
                .into_iter()
                .map(|reply| reply.map_err(|error| ChangeFailed::replying(SNAPSHOT_REQUEST, error)))
                .collect()),
            other => bail!("unexpected snapshot response {other:?}"),
        }
    }

    /// Whether `error` asks for the file at `idx` to be replaced rather than
    /// written in place, which it then will be once queued again.
    pub(super) fn replacing(&self, idx: usize, error: &anyhow::Error) -> bool {
        let Some(reason) = crate::fsops::vouch::replace_reason(error) else {
            return false;
        };
        if self.sched.jobs.lock().unwrap()[idx].replace {
            return false;
        }
        self.refuse_in_place(idx, reason);
        true
    }

    /// End a probe by releasing its claim or requeueing atomically.
    /// A source retry or a switch to replacement absorbs the error.
    /// A lost transport still has to be reported to the worker.
    fn end_failed_probe(&self, idx: usize, error: &anyhow::Error) -> bool {
        if let Some(ComparedSourceChanged(now)) = error.downcast_ref() {
            let job = self.job(idx);
            if job.attempt + 1 < MAX_ATTEMPTS {
                self.sched.jobs.lock().unwrap().only_compared(idx);
                self.refresh_unpublished(idx, &job, now.clone());
                self.sched.requeue_probed(idx);
                return true;
            }
        }
        if let Some(CopiedSourceChanged(now)) = error.downcast_ref() {
            let job = self.job(idx);
            let destination = DestinationAtRecheck::written(&job);
            if self.may_retry(&job, &destination) {
                self.refresh_unpublished(idx, &job, now.clone());
                self.note_written(idx, &job, &destination);
                self.sched.requeue_probed(idx);
                return true;
            }
        }
        let replacing = self.replacing(idx, error) || self.starting_over(idx, error);
        if replacing || self.transport_dead() {
            self.sched.requeue_probed(idx);
        } else {
            self.sched.ranges_ready(idx, vec![]);
        }
        replacing
    }

    /// Whether `error` says that what an earlier attempt at `idx` wrote in place does not
    /// count any more. Then the next one begins as if there had been nothing.
    fn starting_over(&self, idx: usize, error: &anyhow::Error) -> bool {
        if !crate::fsops::vouch::starts_over(error) {
            return false;
        }
        let mut jobs = self.sched.jobs.lock().unwrap();
        jobs.only_in_place(idx);
        jobs.forget_destination(idx);
        let job = &mut jobs[idx];
        job.wrote_in_place = false;
        job.compared = false;
        true
    }

    /// Have the file at `idx` replaced, as the receiver asked for `reason`:
    /// under `--in-place=update`, written to a stage instead of in place,
    /// and counted (`note_replaced`).
    pub(super) fn refuse_in_place(&self, idx: usize, reason: crate::proto::ReplaceReason) {
        let mut jobs = self.sched.jobs.lock().unwrap();
        if self.opts.inplace_update && jobs[idx].inplace {
            jobs.only_in_place(idx);
        }
        let job = &mut jobs[idx];
        job.replace = true;
        if self.opts.inplace_update {
            job.inplace = false;
            job.in_place_refusal = Some(reason);
        }
    }

    /// Under `--in-place=update`, for a file the scan found, the metadata
    /// it is to be finalized with, which decides whether the receiver
    /// writes it in place (`Request::Prepare`). A file the scan did not
    /// find is created, without looking for one first.
    pub(super) fn in_place_update(&self, job: &WorkerJob) -> Option<Box<InPlaceUpdate>> {
        let is_created = matches!(job.scanned, ScannedDestination::Absent);
        if !(self.opts.inplace_update && job.inplace && job.dst_entry.is_some()) || is_created {
            return None;
        }
        let mut meta = self.opts.metadata_for(job.rel_bytes(), &job.entry);
        meta.mode = self.create_mode(job);
        let only = match job.target_condition {
            TargetCondition::Matches { dev, ino } => Some((dev, ino)),
            _ => None,
        };
        Some(Box::new(InPlaceUpdate {
            meta,
            flags: self.publication_flags(job),
            only,
        }))
    }

    /// Count `job`, just replaced, when `--in-place=update` could not update
    /// it in place (`Progress::in_place_refusals`).
    pub(super) fn note_replaced(&self, job: &FileJobData) {
        if let Some(reason) = job.in_place_refusal {
            self.progress.in_place_refusals.add(reason);
        }
    }

    /// Read-only equality probe. On a difference, discard the comparison and
    /// restart the normal staged pipeline; no prefix bytes are trusted or reused.
    pub(super) fn matches_final_windows(&mut self, job: &WorkerJob) -> Result<bool> {
        let block = self.opts.block;
        let size = job.entry.size;
        if size == 0 {
            return Ok(true);
        }
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_EQUALITY_READY_FILE",
            "SYQ_TEST_EQUALITY_CONTINUE_FILE",
            "equality check",
        )?;
        let window = (64 << 20) / block * block;
        let overlap = self.opts.adaptive_ranges()
            && self.dst.supports_request_pipelining()
            && size > 64 << 20
            && size > 2 * block;

        // A change near EOF otherwise costs a read of the entire file before
        // staged comparison starts again at zero. Probe both ends in one
        // round trip. Keep a final short block with its neighbour.
        let first = block.min(size);
        let end = if overlap {
            (size - block) / block * block
        } else {
            size
        };
        let ends = std::iter::once((0, first)).chain(overlap.then_some((end, size - end)));
        if !self.equal_windows(job, ends, overlap)? {
            return Ok(false);
        }
        // Start the pipeline with two halves of one window. An edit
        // just past the first block then costs at most the same interior
        // reads as a sequential probe. Once moving, use full windows to
        // keep the number of round trips down for a long match.
        let half = (window / 2 / block).max(1) * block;
        let middle = (first..end).step_by(window as usize).flat_map(|off| {
            let len = window.min(end - off);
            let n = if overlap && off == first {
                len.min(half)
            } else {
                len
            };
            std::iter::once((off, n)).chain((n < len).then_some((off + n, len - n)))
        });
        self.equal_windows(job, middle, overlap)
    }

    /// Keep at most one more bounded hash window in progress while checking a
    /// reply. After a difference or an error, drain any pair already issued.
    fn equal_windows(
        &mut self,
        job: &WorkerJob,
        windows: impl Iterator<Item = (u64, u64)>,
        overlap: bool,
    ) -> Result<bool> {
        let block = self.opts.block;
        let mut matched = Ok(true);
        let mut pending = None;
        for (off, len) in windows {
            // Send the destination request first: a local source hashes in
            // place during `send`, and the destination is always a separate
            // process, so this order lets both hashes run concurrently.
            if let Err(error) = self.dst.send(Request::HashAndHold {
                off,
                path: job.dst(),
                copy_id: self.copy_id(),
                block,
                len,
                condition: job.target_condition,
                update: if off == 0 {
                    self.in_place_update(job)
                } else {
                    None
                },
            }) {
                matched = Err(error);
                break;
            }
            let source = self.src.send_pending(Request::HashBlocks {
                off,
                path: job.src(),
                source: self.source_reference(job),
                which: Which::Final,
                copy_id: self.copy_id(),
                block,
                len,
                attempt: job.attempt,
            });
            // The destination still owes a reply if the source send failed.
            let failed = source.is_err();
            let pair = (len, source);
            let ready = if overlap {
                pending.replace(pair)
            } else {
                Some(pair)
            };
            if let Some((bytes, reply)) = ready {
                matched = self.equal_window_reply(job, bytes, reply);
            }
            if failed || !matches!(matched, Ok(true)) {
                break;
            }
        }
        if let Some((bytes, reply)) = pending {
            let last = self.equal_window_reply(job, bytes, reply);
            matched = matched.and_then(|prior| last.map(|same| prior && same));
        }
        matched
    }

    fn equal_window_reply(
        &mut self,
        job: &WorkerJob,
        len: u64,
        source: Result<crate::conn::PendingReply>,
    ) -> Result<bool> {
        // Drain both endpoints even when one reports an ordinary file error.
        let source = source.and_then(|pending| self.src.take_reply(pending));
        let destination = self.dst.recv();
        let source = source?;
        let (destination, held_len, _) =
            Self::destination_hashes(ok(destination?, "hash retained equality window")?)?;
        let source = self.source_hashes(job, len, source, "hash equality window")?;
        Ok(held_len == Some(job.entry.size)
            && source.len() as u64 == len.div_ceil(self.opts.block)
            && source == destination)
    }

    fn bandwidth_limited_remote_source(&self) -> bool {
        self.bwlimit.is_some() && self.opts.src_remote
    }

    /// The ranges of a file too large to seed from one response's hashes
    /// (`whole_file_hashes`): it is staged and compared in windows, or,
    /// from a bandwidth-limited remote source, which pays before it sends,
    /// copied whole.
    fn stage_large_file(
        &mut self,
        idx: usize,
        job: &WorkerJob,
        allow_final: bool,
    ) -> Result<Vec<(u64, u64)>> {
        if self.bandwidth_limited_remote_source() {
            self.prepare_file(idx, job, true)?;
        } else {
            self.stage_comparison(idx, job, allow_final)?;
        }
        Ok(if job.entry.size == 0 {
            vec![]
        } else {
            vec![(0, job.entry.size)]
        })
    }

    /// Prepare a stage for all of the file, `full`. Where an earlier copy left
    /// a partial, `Prepare` creates nothing, and seeding from that one does.
    fn stage_whole_file(
        &mut self,
        idx: usize,
        job: &WorkerJob,
        full: Vec<(u64, u64)>,
    ) -> Result<Vec<(u64, u64)>> {
        let prepared = self.prepare_file(idx, job, true)?;
        if prepared.partial_size.is_some() || prepared.has_candidates {
            return self.resume_ranges(idx, job, false);
        }
        Ok(full)
    }

    /// With `from_snapshot`, the older version in a snapshot is compared where
    /// there is no partial to resume from.
    fn resume_ranges(
        &mut self,
        idx: usize,
        job: &WorkerJob,
        from_snapshot: bool,
    ) -> Result<Vec<(u64, u64)>> {
        if !self.whole_file_hashes(job.entry.size) {
            return self.stage_large_file(idx, job, from_snapshot);
        }
        if self.bandwidth_limited_remote_source() {
            // Conditional source reads may return data immediately. Compare
            // first so only differing bytes consume bandwidth, and the normal
            // range/stream path pays their budget before requesting them.
            // Empty final ranges prohibit using the final file if the partial
            // disappears before seeding.
            self.receiver_holds(idx);
            return self
                .diff_with(
                    job,
                    self.seed_request(job, (!from_snapshot).then(Vec::new)),
                    "seed partial",
                    &mut None,
                )
                .map(|diff| diff.ranges);
        }
        self.stage_comparison(idx, job, from_snapshot)?;
        Ok(if job.entry.size == 0 {
            vec![]
        } else {
            vec![(0, job.entry.size)]
        })
    }

    fn stage_comparison(&mut self, idx: usize, job: &WorkerJob, allow_final: bool) -> Result<()> {
        self.receiver_holds(idx);
        let compare_final = match change_ok(
            self.dst.call(Request::StageBasis {
                path: job.dst(),
                copy_id: self.copy_id(),
                len: job.entry.size,
                block: self.opts.block,
                allow_final,
                attempt: job.attempt,
            })?,
            "stage comparison basis",
        )? {
            Response::BasisStaged { compare_final } => compare_final,
            other => bail!("unexpected staging response {other:?}"),
        };
        let mut jobs = self.sched.jobs.lock().unwrap();
        jobs[idx].comparison = RangeComparison::from_basis(compare_final);
        drop(jobs);
        self.sched.request_direct_fallback(idx);
        Ok(())
    }

    /// Attempt a receiver-side same-host copy. Ok(true) = every byte is
    /// written and counted, and the file waits to be published; Ok(false) =
    /// receiver cannot use its direct path, so the caller should stream;
    /// Err = real failure.
    /// The caller owns scheduler probing bookkeeping for every terminal result.
    pub(super) fn try_copy_local(&mut self, idx: usize, job: &WorkerJob) -> Result<bool> {
        // Write to a partial and let publication rename it, so that an
        // interrupted receiver-side copy never leaves a final-named file the
        // quick check could mistake for complete. Only --inplace writes the
        // final path directly.
        let inplace = job.inplace;
        // A file it creates in place waits owner-only for its group or ACL,
        // as a sidecar does.
        let mode = crate::fsops::inplace_creation_mode(
            self.create_mode(job),
            self.publication_flags(job),
            crate::fsops::has_acl(job.entry.inode_metadata.as_deref()),
        );
        // Workers can split one file into ranges or work on separate files.
        // Read the planned count before the RPC so no lock spans the copy.
        let (allow_sequential_local_fallback, replace_partial) = {
            let jobs = self.sched.jobs.lock().unwrap();
            let replaces = jobs.may_have_staged(idx, job.attempt);
            (jobs.multiple_files(), replaces)
        };
        let mut credited = 0;
        let resp = self.dst.copy_local(
            Request::CopyLocal {
                source: job.source(),
                replace_partial,
                dst: job.dst(),
                inplace,
                allow_sequential_nfs_fallback: self.opts.allow_sequential_nfs_fallback,
                allow_sequential_local_fallback,
                copy_id: self.copy_id(),
                size: job.entry.size,
                mode,
                group: self.publication_group(job),
                update: self.in_place_update(job),
            },
            &mut |total| {
                if total < credited || total > job.entry.size {
                    return Err(anyhow::Error::new(RangeReplyMismatch)
                        .context("invalid local-copy progress"));
                }
                self.progress.add_bytes(total - credited);
                credited = total;
                Ok(())
            },
        );
        if !matches!(resp, Ok(Response::CopiedLocal { .. })) {
            self.progress.bytes_done.fetch_sub(credited, Relaxed);
        }
        match resp? {
            Response::CopiedLocal { earlier_partials } => {
                self.note_preparation(idx, job, earlier_partials);
                self.benchmark.local_whole_files += 1;
                if allow_sequential_local_fallback
                    && (cfg!(target_os = "macos") || self.opts.dst_remote)
                {
                    self.cached_clone_staging = true;
                }
                self.progress.add_bytes(job.entry.size - credited);
                job.done().store(job.entry.size, Relaxed);
                Ok(true)
            }
            Response::CopyLocalUnsupported => Ok(false),
            Response::EndpointError(error) => {
                let error = endpoint_error(error);
                let now = match crate::conn::source_ended(&error) {
                    true => self.changed_source(job),
                    false => None,
                };
                Err(now.map_or(error, |now| anyhow::Error::msg(CopiedSourceChanged(now))))
            }
            Response::Err(e) => bail!("{e}"),
            other => bail!("unexpected response {other:?}"),
        }
    }

    /// Record that a file was prepared at the destination, and whether partials
    /// were `found` for it. Only its first preparation tells an earlier copy's
    /// from this copy's own: one repeated after a dropped connection or a source
    /// change can find the partial this copy made. That is so for the first one as
    /// well if the file was sent before without looking for others (`no_partials`).
    fn note_preparation(&self, idx: usize, job: &WorkerJob, found: bool) {
        if job.no_partials {
            return;
        }
        {
            let mut jobs = self.sched.jobs.lock().unwrap();
            let repeated = jobs.may_have_staged(idx, job.attempt);
            if !jobs.first_preparation(idx) || repeated || !found {
                return;
            }
            jobs.found_earlier_partials(idx);
        }
        self.progress
            .earlier_partials
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(idx);
    }

    /// The group publication gives the file, when it sets one: a new
    /// in-place file that would start with another group waits for it
    /// owner-only.
    pub(super) fn publication_group(&self, job: &WorkerJob) -> Option<u32> {
        (self.publication_flags(job) & flags::GROUP != 0)
            .then(|| self.opts.metadata_for(job.rel_bytes(), &job.entry).gid)
    }

    /// The mode a file is published with: a mapping's explicit mode, or the
    /// source's, which without -p only proposes the mode the receiver
    /// chooses.
    pub(super) fn create_mode(&self, job: &WorkerJob) -> u32 {
        file_mode(&self.opts, job.rel_bytes(), &job.entry)
    }

    pub(super) fn copy_id(&self) -> CopyId {
        self.opts.copy_id
    }

    /// Metadata for the whole file just completed at the destination, which
    /// a retry uses as its block-diff basis. Without -p its mode is the
    /// source's proposal rather than the one the receiver chose; the retry's
    /// publication chooses again from the plan's scan (`scanned`), as the
    /// first attempt did. It is the file that was there before, if there was one.
    pub(super) fn published_entry(&self, job: &WorkerJob) -> Entry {
        let mut entry = job.entry.to_entry();
        let there = job.dst_entry.as_deref();
        (entry.dev, entry.ino, entry.ctime, entry.ctime_nsec) =
            there.map(ScannedFile::identity).unwrap_or_default();
        entry.nlink = there.map_or(1, Destination::nlink);
        let meta = self.opts.metadata_for(job.rel_bytes(), &job.entry);
        entry.mode = (entry.mode & !0o7777) | self.create_mode(job);
        entry.uid = meta.uid;
        entry.gid = meta.gid;
        entry.mtime = meta.mtime;
        entry.mtime_nsec = meta.mtime_nsec;
        entry
    }

    pub(super) fn reuse_blocks(
        &mut self,
        job: &WorkerJob,
        hashes: Vec<ContentDigest>,
        different: &[(u64, u64)],
    ) -> Result<Vec<(u64, u64)>> {
        self.reuse_blocks_from(job, hashes, different, false)
    }

    /// `reuse_blocks`, the matching blocks cloned from the final file
    /// where the receiver can, when `clone_final`, rather than copied.
    pub(super) fn reuse_blocks_from(
        &mut self,
        job: &WorkerJob,
        hashes: Vec<ContentDigest>,
        different: &[(u64, u64)],
        clone_final: bool,
    ) -> Result<Vec<(u64, u64)>> {
        let mut matching = Vec::new();
        let mut pos = 0;
        for &(start, end) in different {
            if pos < start {
                matching.push((pos, start));
            }
            pos = end;
        }
        if pos < job.entry.size {
            matching.push((pos, job.entry.size));
        }
        let mut request = self.seed_request(job, Some(matching.clone()));
        if let Request::SeedBasis {
            clone_final: clone, ..
        } = &mut request
        {
            *clone = clone_final;
        }
        let response = self.dst.call(request)?;
        let Response::SeededBasis(reused) = change_ok(response, "reuse destination blocks")? else {
            bail!("destination did not return seeded block hashes");
        };
        Self::different_seeded_ranges(&hashes, &reused, &matching, self.opts.block, job.entry.size)
    }

    pub(super) fn different_seeded_ranges(
        source: &[ContentDigest],
        reused: &SeededBasis,
        matching: &[(u64, u64)],
        block: u64,
        size: u64,
    ) -> Result<Vec<(u64, u64)>> {
        if !reused.selected_final {
            // Interrupted and retry copies remain independent donors, even
            // where the final file's blocks differed from the source.
            return Ok(Self::different_ranges(source, &reused.hashes, block, size));
        }
        let indices = || {
            matching.iter().flat_map(|&(start, end)| {
                (start / block..end.div_ceil(block)).map(|index| index as usize)
            })
        };
        ensure!(
            reused.hashes.len() as u64
                <= matching
                    .iter()
                    .map(|(start, end)| (end - start).div_ceil(block))
                    .sum::<u64>(),
            "too many seeded block hashes"
        );
        Ok(Self::different_ranges_at(
            source,
            indices().zip(&reused.hashes),
            block,
            size,
        ))
    }

    fn split_new_upload(&self, idx: usize) -> bool {
        self.opts.ssh_channels.split_new_upload.load(Relaxed)
            && !self.sched.is_upload_companion(idx)
    }

    fn prepare_file(
        &mut self,
        idx: usize,
        job: &WorkerJob,
        create_if_missing: bool,
    ) -> Result<crate::proto::Preparation> {
        // The receiver creates an in-place file in its final mode and a
        // sidecar in its staged mode, the final bits, unless a group change
        // or an ACL keeps either private until finalize.
        let mut flags = self.publication_flags(job);
        let split_upload = self.split_new_upload(idx)
            && job.dst_entry.is_none()
            && !self.opts.snapshots.enabled()
            && !self.opts.has_expected_for(job)
            && self.streams_new_file(job);
        if split_upload || self.opts.ssh_channels.split_download.load(Relaxed) {
            // Keep the streamed patch's owner-only stage. With no mode
            // requested, Prepare creates it privately. Finalize still
            // receives the full publication flags and source mode.
            flags &= !(flags::MODE | flags::RECEIVER_MODE);
        }
        let sent = self.dst.call(Request::Prepare {
            path: job.dst(),
            size: job.entry.size,
            inplace: job.inplace,
            copy_id: self.copy_id(),
            mode: self.create_mode(job),
            flags,
            acl: crate::fsops::has_acl(job.entry.inode_metadata.as_deref()),
            scanned: job.scanned,
            attempt: job.attempt,
            create_if_missing,
            group: self.publication_group(job),
            update: self.in_place_update(job),
        });
        // A first preparation whose reply was lost counts as finding none.
        let found = matches!(&sent, Ok(Response::Prepared(prepared)) if prepared.has_candidates);
        self.note_preparation(idx, job, found);
        let reply = change_ok(sent?, "prepare");
        // A restricted receiver now holds the file unfinished, unless the
        // preparation only looked and found nothing of it, as the receiver
        // judges.
        let holds = match &reply {
            Ok(Response::Prepared(prepared)) => {
                !(prepared.has_candidates
                    || (!create_if_missing && prepared.partial_size.is_none()))
            }
            _ => true,
        };
        if holds {
            self.receiver_holds(idx);
        }
        let prepared = match reply? {
            Response::Prepared(prepared) => prepared,
            other => bail!("unexpected response {other:?}"),
        };
        // Reading this reply also read the replies to an earlier file's
        // publication sent before it: settle that file now rather than
        // after this one.
        self.settle_publications(false)?;
        Ok(prepared)
    }

    pub(super) fn seed_request(
        &self,
        job: &WorkerJob,
        final_ranges: Option<Vec<(u64, u64)>>,
    ) -> Request {
        Request::SeedBasis {
            path: job.dst(),
            copy_id: self.copy_id(),
            len: job.entry.size,
            block: self.opts.block,
            final_ranges,
            attempt: job.attempt,
            clone_final: false,
        }
    }

    /// Whether one response carries all of a file's block hashes, as
    /// seeding a basis from them needs (`reuse_blocks`). A larger file is
    /// compared in windows and staged for reuse (`stage_comparison`).
    pub(super) fn whole_file_hashes(&self, size: u64) -> bool {
        size <= self.hash_window()
    }

    /// Most bytes whose block hashes one response carries
    /// (`proto::hash_response_window`); debug builds can lower it to test
    /// windowed comparison on small files.
    fn hash_window(&self) -> u64 {
        #[cfg(debug_assertions)]
        if let Some(blocks) = std::env::var("SYQ_TEST_HASH_WINDOW_BLOCKS")
            .ok()
            .and_then(|blocks| blocks.parse::<u64>().ok())
        {
            return blocks.max(1) * self.opts.block;
        }
        crate::proto::hash_response_window(self.opts.block)
    }

    /// Compare the source with one opened final-file inode retained by the
    /// receiver for either metadata-only completion or sidecar seeding.
    /// A file whose hashes do not fit one response is compared in windows,
    /// and its diff keeps no source hashes.
    pub(super) fn diff_final_and_hold(&mut self, job: &WorkerJob) -> Result<BlockDiff> {
        self.diff_final_with_hash(job, &mut None)
    }

    fn diff_final_with_hash(
        &mut self,
        job: &WorkerJob,
        hash: &mut Option<crate::conn::PendingReply>,
    ) -> Result<BlockDiff> {
        if !self.whole_file_hashes(job.entry.size) {
            return self.diff_final_windows(job);
        }
        let diff = self.diff_with(
            job,
            Request::HashAndHold {
                off: 0,
                path: job.dst(),
                copy_id: self.copy_id(),
                block: self.opts.block,
                len: job.entry.size,
                condition: job.target_condition,
                // The receiver refuses a file it will not update in place
                // before reading it.
                update: self.in_place_update(job),
            },
            "hash and retain destination basis",
            hash,
        )?;
        diff.held_len
            .context("destination did not report its retained basis length")?;
        Ok(diff)
    }

    /// `diff_final_and_hold` in windows of as many blocks as one response
    /// carries; the receiver holds the file from the first window on.
    pub(super) fn diff_final_windows(&mut self, job: &WorkerJob) -> Result<BlockDiff> {
        let block = self.opts.block;
        let size = job.entry.size;
        let window = self.hash_window();
        let mut diff = BlockDiff {
            ranges: Vec::new(),
            held_len: None,
            source_hashes: Vec::new(),
            refused: None,
        };
        let mut off = 0;
        while off < size {
            let len = window.min(size - off);
            // As in `diff_with`, the destination first, and both replies
            // consumed before either is interpreted.
            self.dst.send(Request::HashAndHold {
                off,
                path: job.dst(),
                copy_id: self.copy_id(),
                block,
                len,
                condition: job.target_condition,
                update: if off == 0 {
                    self.in_place_update(job)
                } else {
                    None
                },
            })?;
            self.src.send(Request::HashBlocks {
                off,
                path: job.src(),
                source: self.source_reference(job),
                which: Which::Final,
                copy_id: self.copy_id(),
                block,
                len,
                attempt: job.attempt,
            })?;
            let source = self.src.recv();
            let destination = self.dst.recv();
            let source = source?;
            // What failed there matters more than a source that has changed.
            let (destination, held_len, refused) =
                Self::destination_hashes(ok(destination?, "hash and retain destination basis")?)?;
            let source = self.source_hashes(job, len, source, "hash source")?;
            if off == 0 {
                diff.refused = refused;
            }
            diff.held_len = held_len;
            for (start, end) in Self::different_ranges(&source, &destination, block, len) {
                let (start, end) = (off + start, off + end);
                match diff.ranges.last_mut() {
                    Some(last) if last.1 == start => last.1 = end,
                    _ => diff.ranges.push((start, end)),
                }
            }
            off += len;
        }
        diff.held_len
            .context("destination did not report its retained basis length")?;
        Ok(diff)
    }

    fn diff_with(
        &mut self,
        job: &WorkerJob,
        destination_request: Request,
        destination_label: &str,
        hash: &mut Option<crate::conn::PendingReply>,
    ) -> Result<BlockDiff> {
        let block = self.opts.block;
        let size = job.entry.size;
        let seeds = matches!(destination_request, Request::SeedBasis { .. });
        // A remote source hash can already be in flight. Otherwise send
        // the destination request first, so even a synchronous local
        // source can hash concurrently with the destination.
        self.dst.send(destination_request)?;
        if hash.is_none() {
            self.src.send(self.source_hash_request(job))?;
        }
        // Both requests are in flight. Always consume both responses before
        // interpreting either one so an ordinary endpoint error cannot leave
        // this reusable worker connection one response behind.
        let source_response = match hash.take() {
            Some(reply) => self.src.take_reply(reply),
            None => self.src.recv(),
        };
        let destination_response = self.dst.recv();
        let source_response = source_response?;
        // What failed there matters more than a source that has changed.
        let destination_response = destination_response?;
        // Seeding a basis prepares the file; the other requests only read.
        let destination_response = if seeds {
            change_ok(destination_response, destination_label)
        } else {
            ok(destination_response, destination_label)
        };
        let (destination, held_len, refused) = Self::destination_hashes(destination_response?)?;
        let source = self.source_hashes(job, size, source_response, "hash source")?;
        Ok(BlockDiff {
            ranges: Self::different_ranges(&source, &destination, block, size),
            source_hashes: source,
            held_len,
            refused,
        })
    }

    /// The hashes of `len` bytes of the source, which can end at the end of the file.
    fn source_hashes(
        &mut self,
        job: &WorkerJob,
        len: u64,
        response: Response,
        label: &str,
    ) -> Result<Vec<ContentDigest>> {
        // A short hash is valid only at the source's current EOF. Another
        // size than the scan found invalidates the request, even for a file
        // whose first block already differs. Retry immediately if a change is
        // confirmed, also if the file has its old size again. The original
        // source might be back by the publication check, hiding the use of a
        // stale length.
        if !len.is_multiple_of(self.opts.block)
            && matches!(response, Response::Err(_) | Response::EndpointError(_))
        {
            if let Some(now) = self.changed_source(job) {
                return Err(anyhow::Error::msg(ComparedSourceChanged(now)));
            }
        }
        Self::hashes(ok(response, label)?)
    }

    fn source_hash_request(&self, job: &WorkerJob) -> Request {
        Request::HashBlocks {
            off: 0,
            path: job.src(),
            source: self.source_reference(job),
            which: Which::Final,
            copy_id: self.copy_id(),
            block: self.opts.block,
            len: job.entry.size,
            attempt: job.attempt,
        }
    }

    pub(super) fn hashes(response: Response) -> Result<Vec<ContentDigest>> {
        match response {
            Response::Hashes(hashes) => Ok(hashes),
            other => bail!("unexpected response {other:?}"),
        }
    }

    pub(super) fn destination_hashes(
        response: Response,
    ) -> Result<(
        Vec<ContentDigest>,
        Option<u64>,
        Option<crate::proto::ReplaceReason>,
    )> {
        match response {
            Response::Hashes(hashes) => Ok((hashes, None, None)),
            Response::HeldHashes {
                hashes,
                len,
                refused,
            } => Ok((hashes, Some(len), refused)),
            Response::SeededBasis(SeededBasis {
                hashes,
                selected_final: false,
            }) => Ok((hashes, None, None)),
            other => bail!("unexpected response {other:?}"),
        }
    }

    pub(super) fn different_ranges(
        source: &[ContentDigest],
        destination: &[ContentDigest],
        block: u64,
        size: u64,
    ) -> Vec<(u64, u64)> {
        Self::different_ranges_at(source, destination.iter().enumerate(), block, size)
    }

    pub(super) fn different_ranges_at<'a>(
        source: &[ContentDigest],
        destination: impl Iterator<Item = (usize, &'a ContentDigest)>,
        block: u64,
        size: u64,
    ) -> Vec<(u64, u64)> {
        let mut destination = destination.peekable();
        let n = size.div_ceil(block) as usize;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for i in 0..n {
            let same = destination
                .next_if(|(index, _)| *index == i)
                .is_some_and(|(_, hash)| source.get(i) == Some(hash));
            if same {
                continue;
            }
            let off = i as u64 * block;
            let end = (off + block).min(size);
            match ranges.last_mut() {
                Some(last) if last.1 == off => last.1 = end,
                _ => ranges.push((off, end)),
            }
        }
        ranges
    }

    /// Without its connection, it is to go on after what was `credited`.
    pub(super) fn transfer_range(&mut self, h: &RangeHandle, credited: &mut u64) -> Result<()> {
        self.can_end(true);
        let mut written = 0;
        let result = self.transfer_range_somehow(h, credited, &mut written);
        self.can_end(false);
        self.progress.bytes_kept.fetch_add(written, Relaxed);
        if result.is_err() && self.transport_dead() {
            // The rest of what it has counted may not have reached the receiver.
            let idx = h.lock().unwrap().idx;
            self.undo_progress(idx, credited.saturating_sub(written));
            *credited = written;
        }
        result
    }

    /// This says how much of the range the receiver has `written`, from its start on
    /// without a gap.
    fn transfer_range_somehow(
        &mut self,
        h: &RangeHandle,
        credited: &mut u64,
        written: &mut u64,
    ) -> Result<()> {
        let bytes = {
            let range = h.lock().unwrap();
            range.end - range.pos
        };
        let idx = h.lock().unwrap().idx;
        let job = self.job(idx);
        if job.comparison != RangeComparison::Off {
            return self.transfer_comparing_range(&job, h, credited, written);
        }
        // An open stream can fill the kernel's socket queues even with
        // just one worker. Ordinary uploads need write acknowledgments
        // even when the receiver had plenty of memory at startup.
        let compact = self.compact_windows || self.automatic_upload();
        if !compact
            && self
                .opts
                .tuning
                .stream_range(self.opts.same_host, bytes, self.transfer_block())
        {
            return self.transfer_streaming_range(h, credited, written);
        }
        let idx = {
            let g = h.lock().unwrap();
            g.idx
        };
        let job = self.job(idx);
        if self.sched.is_given_up(idx) {
            return Ok(());
        }

        let block = self.transfer_block();
        // Keep enough acknowledged requests in flight to cover the
        // round trip when a file outgrows the streamed patch pipeline.
        let (block, depth) = if compact
            && !self.opts.same_host
            && !self.opts.restricted_source
            && !self.opts.restricted_receiver
        {
            (
                block.min(COMPACT_PATCH_BYTES),
                if self.minimum_download_buffers() {
                    crate::transfer_tuning::COMPARE_WINDOW / 2
                } else {
                    crate::transfer_tuning::COMPARE_WINDOW
                },
            )
        } else {
            (
                if compact { block.min(2 << 20) } else { block },
                self.opts.tuning.pipeline_depth(),
            )
        };
        let read_window = if self.src.supports_request_pipelining() {
            depth
        } else {
            1
        };
        let write_window = if self.dst.supports_request_pipelining() {
            depth
        } else {
            1
        };
        let result =
            self.transfer_range_pipeline(&job, h, credited, block, read_window, write_window);
        // It counts nothing else.
        *written = *credited;
        #[cfg(debug_assertions)]
        if result.is_ok() {
            crate::fsops::record_test_event(
                "SYQ_TEST_WORKER_EVENTS",
                format_args!("range {} {idx} {credited}", self.id),
            )?;
        }
        result
    }

    pub(super) fn claim_comparison_window(
        &self,
        handle: &RangeHandle,
        window: u64,
    ) -> Option<(u64, u64)> {
        if self.hands_back_ranges() {
            self.sched.release_rest(handle);
        }
        let mut range = handle.lock().unwrap();
        let start = range.pos;
        let end = range.end.min(start.saturating_add(window));
        range.pos = end;
        (start < end).then_some((start, end))
    }

    pub(super) fn hash_window_request(
        &self,
        job: &WorkerJob,
        start: u64,
        end: u64,
        block: u64,
    ) -> Request {
        Request::HashWindow {
            final_basis: job.comparison == RangeComparison::Final,
            path: job.dst(),
            copy_id: self.copy_id(),
            off: start,
            len: (end - start) as u32,
            block,
            attempt: job.attempt,
        }
    }

    pub(super) fn window_hashes(
        response: Response,
        start: u64,
        end: u64,
        block: u64,
    ) -> Result<Vec<ContentDigest>> {
        match ok(response, "hash comparison window")? {
            Response::Hashes(hashes) if hashes.len() as u64 == (end - start).div_ceil(block) => {
                Ok(hashes)
            }
            _ => {
                Err(anyhow::Error::new(RangeReplyMismatch)
                    .context("invalid comparison hash window"))
            }
        }
    }

    pub(super) fn acknowledge_range_write(
        sched: &Sched,
        progress: &Progress,
        job: &WorkerJob,
        flights: &mut [Option<RangeFlight>],
        slot: usize,
        (off, n): (u64, u64),
    ) {
        let flight = flights[slot].as_mut().expect("pending range write");
        flight.pending -= 1;
        if off == flight.start + flight.credited {
            flight.credited += n;
            progress.add_bytes(n);
            job.done().fetch_add(n, Relaxed);
        }
        // Otherwise one before it has failed. Whoever sends that again does so with
        // all that follows it.
        if slot != 0 && flight.pending == 0 && {
            let range = flight.handle.lock().unwrap();
            range.pos == range.end
        } {
            // The primary share remains owned by our caller until the whole
            // pipeline drains. Acknowledged extras can retire immediately.
            let done = sched.range_done(&flight.handle);
            assert!(!done, "nobody would put the file in place");
            flights[slot] = None;
        }
    }

    fn receive_range_write(
        &mut self,
        job: &WorkerJob,
        flights: &mut [Option<RangeFlight>],
        (slot, (off, n), started): (usize, (u64, u64), std::time::Instant),
        budget: &mut WorkBudget,
        adaptive: bool,
        received: Option<Result<(Response, std::time::Instant)>>,
    ) -> Result<bool> {
        let slow = if adaptive {
            let (response, arrived) = received.unwrap_or_else(|| self.dst.recv_with_arrival())?;
            change_ok(response, "write")?;
            // A range that started before both setup replies were read.
            if self.settle_setup_latency().is_some() {
                budget.set_latency_target(self.range_latency_target());
            }
            let elapsed = arrived.saturating_duration_since(started);
            let slow = elapsed > budget.latency_target();
            budget.observe(WorkSize { bytes: n, files: 0 }, elapsed);
            slow
        } else {
            change_ok(self.dst.recv()?, "write")?;
            false
        };
        let written = (off, n);
        Self::acknowledge_range_write(&self.sched, &self.progress, job, flights, slot, written);
        Ok(slow)
    }

    fn update_range_split(&self, handle: &RangeHandle, request: u64, ceiling: u64) {
        // A stolen suffix starts on a transfer block boundary and is large
        // enough to amortize its own request and scheduling overhead.
        self.sched.update_range_split(
            handle,
            crate::sched::RangeSplit {
                block: request,
                minimum: if request == ceiling {
                    self.sched.min_split
                } else {
                    request.saturating_mul(2).min(self.sched.min_split)
                },
            },
        );
    }

    /// Check the reply against its request before reserving bandwidth or
    /// sending bytes. Both block types must cover exactly the requested range.
    fn range_write_request(
        &self,
        job: &WorkerJob,
        expected_off: u64,
        expected_len: u64,
        response: Response,
    ) -> Result<Request> {
        Ok(match response {
            Response::Block { off, hash, data } => {
                validate_range_reply(expected_off, expected_len, off, data.len())?;
                Request::WriteRange {
                    path: job.dst(),
                    inplace: job.inplace,
                    copy_id: self.copy_id(),
                    attempt: job.attempt,
                    off,
                    hash,
                    data,
                }
            }
            Response::SparseBlock {
                off,
                len,
                hash,
                extents,
            } => {
                validate_sparse_reply(expected_off, expected_len, off, len, &extents)?;
                Request::WriteSparseRange {
                    path: job.dst(),
                    inplace: job.inplace,
                    copy_id: self.copy_id(),
                    attempt: job.attempt,
                    off,
                    len,
                    hash,
                    extents,
                }
            }
            other => bail!("unexpected response {other:?}"),
        })
    }

    /// The caller collects the write reply.
    fn send_range_write(&mut self, write: Request) -> Result<()> {
        if let Some(buffer) = self.dst.send_recycling(write)? {
            self.src.reuse_read_buffer(buffer);
        }
        Ok(())
    }

    pub(super) fn transfer_range_pipeline(
        &mut self,
        job: &WorkerJob,
        primary: &RangeHandle,
        credited: &mut u64,
        block: u64,
        read_window: usize,
        write_window: usize,
    ) -> Result<()> {
        let (idx, mut current, inherited_split) = {
            let range = primary.lock().unwrap();
            (range.idx, (range.pos < range.end).then_some(0), range.split)
        };
        let upload = self.upload_window();
        // Keep the 16-deep window to 4 MiB per sender on the shared
        // upload. The adaptive budget can still choose smaller requests.
        let request_limit = if self.opts.ssh_channels.whole_upload.load(Relaxed)
            && self.sched.shares_upload(idx)
            && job.attempt == 0
        {
            block.min(256 << 10)
        } else {
            block
        };
        let mut flights = vec![Some(RangeFlight::new(primary.clone()))];
        let mut pending_reads = std::collections::VecDeque::new();
        let mut pending_writes = std::collections::VecDeque::new();
        let max_range = self
            .opts
            .tuning
            .ordinary_range_limit(self.opts.same_host, block);
        let adaptive = self.opts.adaptive_ranges();
        self.settle_setup_latency();
        let mut budget = self.range_budget.take().unwrap_or_else(|| {
            // Only a new worker needs its donor's hint. An existing worker
            // keeps its own measurements, which may describe a faster link.
            let starting_bytes = inherited_split
                .filter(|_| adaptive)
                .map(|split| split.block);
            // The temporary cap for a busy copy can go away when peers
            // retire. Learn up to the configured size and limit each read.
            WorkBudget::ranges(
                self.transfer_block(),
                self.range_latency_target(),
                starting_bytes,
            )
        });
        let mut slow = budget.below_range_start();
        let mut released = false;
        let mut read_failed = false;
        let result = (|| -> Result<()> {
            loop {
                if adaptive {
                    // A fast destination may have acknowledged the previous
                    // write while we waited for the source. Apply that feedback
                    // before refilling, without waiting for a full write window.
                    while !pending_writes.is_empty() {
                        let Some(reply) = self.dst.try_recv_with_arrival() else {
                            break;
                        };
                        let write = pending_writes.pop_front().expect("arrived write");
                        slow |= self.receive_range_write(
                            job,
                            &mut flights,
                            write,
                            &mut budget,
                            true,
                            Some(reply),
                        )?;
                    }
                }
                released |= self.hands_back_ranges();
                // Check cancellation and optionally claim work with one scheduler
                // lock, including while the last read replies are draining.
                let claim = (!released && current.is_none() && pending_reads.len() < read_window)
                    .then_some(max_range);
                let mut next = match self.sched.range_work(idx, claim) {
                    RangeWork::Cancelled => break,
                    RangeWork::Ready(next) => next,
                };
                if released {
                    // Only the current range can have an unread suffix. Never
                    // reserve a batch of unread ranges from a synchronous source.
                    if let Some(slot) = current.take() {
                        let flight = flights[slot].as_ref().expect("readable range");
                        self.sched.release_rest(&flight.handle);
                    }
                }
                while !released && pending_reads.len() < read_window {
                    if current.is_none() {
                        // Claim only when there is room to issue a read now.
                        // Larger ranges retain their streaming selection, and
                        // a small backlog stays available to peer workers.
                        let Some(handle) = next.take() else {
                            break;
                        };
                        let slot = flights
                            .iter()
                            .position(Option::is_none)
                            .unwrap_or(flights.len());
                        let flight = Some(RangeFlight::new(handle));
                        if slot == flights.len() {
                            flights.push(flight);
                        } else {
                            flights[slot] = flight;
                        }
                        current = Some(slot);
                    }
                    let slot = current.expect("readable range");
                    let flight = flights[slot].as_mut().expect("readable range");
                    let request = if adaptive {
                        // This worker may have learned its budget with fewer
                        // active peers, before compact windows were needed.
                        budget.request_bytes().min(request_limit)
                    } else {
                        block
                    };
                    let request = request.min(self.trial_limits().0);
                    if adaptive
                        && ((slow && request < block) || flight.split_block.is_some())
                        && flight.split_block != Some(request)
                    {
                        self.update_range_split(&flight.handle, request, block);
                        flight.split_block = Some(request);
                    }
                    let (off, n) = {
                        let mut range = flight.handle.lock().unwrap();
                        let n = (range.end - range.pos).min(request);
                        let off = range.pos;
                        range.pos += n;
                        if range.pos == range.end {
                            current = None;
                        }
                        (off, n)
                    };
                    flight.pending += 1;
                    let started = std::time::Instant::now();
                    self.limit_read(n);
                    self.src.send(Request::ReadRange {
                        path: job.src(),
                        source: self.source_reference(job),
                        attempt: job.attempt,
                        off,
                        len: n as u32,
                    })?;
                    self.benchmark.range_requests += 1;
                    self.benchmark.max_request_bytes = self.benchmark.max_request_bytes.max(n);
                    pending_reads.push_back((slot, off, n, started));
                    if current.is_none() && pending_reads.len() < read_window {
                        next = self.sched.take_short_range(idx, max_range);
                    }
                }
                let Some((slot, expected_off, expected_len, started)) = pending_reads.pop_front()
                else {
                    if let Some(write) = pending_writes.pop_front() {
                        slow |= self.receive_range_write(
                            job,
                            &mut flights,
                            write,
                            &mut budget,
                            adaptive,
                            None,
                        )?;
                        continue;
                    }
                    break;
                };

                let response = self.src.recv();
                let response = ok(response?, "read").inspect_err(|_| read_failed = true)?;
                let write = self.range_write_request(job, expected_off, expected_len, response)?;
                self.limit_local_write(expected_len);
                if self.local_write_cancelled() {
                    break;
                }
                self.send_range_write(write)?;
                pending_writes.push_back((slot, (expected_off, expected_len), started));
                while pending_writes.len() >= write_window || {
                    let most = upload.as_ref().map_or(u64::MAX, |upload| upload.window());
                    let pending = pending_writes.iter().map(|(_, (_, n), _)| *n).sum::<u64>();
                    pending >= most.min(self.trial_limits().1)
                } {
                    let write = pending_writes.pop_front().expect("pending write");
                    slow |= self.receive_range_write(
                        job,
                        &mut flights,
                        write,
                        &mut budget,
                        adaptive,
                        None,
                    )?;
                }
            }
            Ok(())
        })();
        let malformed = result
            .as_ref()
            .is_err_and(|error| error.is::<RangeReplyMismatch>());
        let result = if malformed {
            // Fail closed: never drain or reuse a malformed source's connection.
            result
        } else {
            let source_end =
                crate::conn::drain_range_replies(&mut *self.src, pending_reads.len(), "read");

            let destination_end = crate::conn::drain_range_replies_with(
                &mut *self.dst,
                pending_writes,
                "write",
                |(slot, written, _)| {
                    Self::acknowledge_range_write(
                        &self.sched,
                        &self.progress,
                        job,
                        &mut flights,
                        slot,
                        written,
                    );
                },
            );
            self.finish_source_read(
                (idx, job),
                (read_failed, result, source_end),
                destination_end.is_ok(),
            )
            .and(destination_end)
        };
        self.range_budget = Some(budget);
        *credited += flights[0].as_ref().expect("primary share").credited;
        for flight in flights.into_iter().skip(1).flatten() {
            if result.is_err() && self.transport_dead() {
                let written = flight.start + flight.credited;
                self.sched.retry_range(&flight.handle, written);
            } else {
                let done = self.sched.range_done(&flight.handle);
                assert!(!done, "nobody would put the file in place");
            }
        }
        result
    }

    /// A source can get shorter while it is read. If it has changed since, other workers
    /// may still copy ranges of it, so the next attempt waits for the last one
    /// (`Sched::source_ended`). Only an ordinary read refusal can wait, which can also be
    /// the answer to one of the last reads, `drained` after all else went well. A failed
    /// write, connection or validation cannot.
    pub(super) fn finish_source_read(
        &mut self,
        (idx, job): (usize, &WorkerJob),
        (read_failed, result, drained): (bool, Result<()>, Result<()>),
        writes_ok: bool,
    ) -> Result<()> {
        let has_ended = (read_failed || result.is_ok()) && writes_ok;
        let Err(error) = result.and(drained) else {
            return Ok(());
        };
        let may_retry = has_ended
            && crate::conn::source_ended(&error)
            && job.attempt + 1 < MAX_ATTEMPTS
            && !self.transport_dead();
        // Another worker may have asked already.
        if may_retry && (self.sched.has_ended(idx) || self.changed_source(job).is_some()) {
            self.sched.source_ended(idx, error);
            return Ok(());
        }
        Err(error)
    }

    /// The source of `job` if it has changed since and still is a regular file.
    fn changed_source(&mut self, job: &WorkerJob) -> Option<Entry> {
        let now = self.source_now(job).ok()??;
        let has_changed =
            now.kind == Kind::File && self.opts.source_changed(&job.entry, Some(&now));
        has_changed.then_some(now)
    }

    /// Like `transfer_range_somehow`.
    pub(super) fn transfer_streaming_range(
        &mut self,
        h: &RangeHandle,
        credited: &mut u64,
        written: &mut u64,
    ) -> Result<()> {
        let (idx, start, end) = {
            let range = h.lock().unwrap();
            (range.idx, range.pos, range.end)
        };
        if start == end || self.sched.is_given_up(idx) {
            return Ok(());
        }
        let job = self.job(idx);
        let block = self
            .opts
            .tuning
            .streaming_request_size(self.opts.block, self.bwlimit.as_deref());
        // The worker can only change to another connection between two blocks.
        // Over a slow one, a large block would take long.
        let smaller = self.src.replaceable().is_some() && !self.opts.tuning.sets_request_size();
        let block = block.min(if smaller { 512 << 10 } else { u64::MAX });
        let block = self.opts.write_size(block);
        // Do not advance the scheduler's claimed position when opening the
        // stream. Other workers may still steal the unread suffix. At a split
        // we notify the source at the next consumer block boundary, then
        // stop/drain after consuming our prefix. Queued frames can still arrive.
        let stream = ReadStreamRequest {
            path: job.src(),
            source: self.source_reference(&job),
            attempt: job.attempt,
            off: start,
            end,
            block: block as u32,
        };
        stream.validate()?;
        match ok(
            self.src.call(Request::ReadStream(stream))?,
            "start read stream",
        )? {
            Response::Ok => {}
            _ => bail!("unexpected response starting read stream"),
        }
        self.benchmark.streaming_ranges += 1;
        let begin = self.dst.begin_streaming_writes();
        if let Err(error) = begin {
            let _ = self.src.stop_read_stream();
            return Err(error);
        }
        let mut sent = 0;
        let mut read_failed = false;
        let mut expected = start;
        // A slow SSH login can outlast all the others with too little
        // left for an ordinary steal.
        let mut download = (self.opts.src_remote
            && !self.opts.dst_remote
            && self.automatic_remote_batches()
            && self.src.uses_ssh()
            && !self.src.transport_paced())
        .then(|| {
            // Opening the stream can read the deferred configuration
            // reply. Use its round trip for the first handoff as well.
            self.settle_setup_latency();
            crate::streaming::DownloadPace::new(
                job.done().load(Relaxed),
                self.gate.active(),
                self.range_latency_target(),
            )
        });
        let result = (|| -> Result<()> {
            let mut announced_end = end;
            loop {
                if self.sched.is_given_up(idx) {
                    break;
                }
                if self.hands_back_ranges() || self.sched.is_aborted() {
                    self.sched.release_rest(h);
                }
                {
                    let range = h.lock().unwrap();
                    if range.pos == range.end {
                        break;
                    }
                }
                if crate::streaming::notify_shrunk_range(h, &mut announced_end, &mut *self.src)? {
                    self.benchmark.stream_shrink_requests += 1;
                }
                self.dst.check_streaming_writes()?;
                let requested = (end - expected).min(block);
                let policy = self.opts.hash_policy;
                let claimed = match ok(self.src.recv()?, "read stream")
                    .inspect_err(|_| read_failed = true)?
                {
                    Response::Block {
                        off,
                        mut hash,
                        mut data,
                    } => {
                        validate_range_reply(expected, requested, off, data.len())?;
                        expected += requested;
                        if !policy.transfer_integrity {
                            hash = [0; 32];
                        }
                        let claimed = crate::streaming::claim_block_with_digest(
                            h,
                            off,
                            &mut hash,
                            &mut data,
                            |data| {
                                if policy.transfer_integrity {
                                    policy.payload_algorithm().hash(data)
                                } else {
                                    [0; 32]
                                }
                            },
                        )?;
                        self.benchmark.stream_discarded_bytes += requested - claimed;
                        if claimed == 0 {
                            break;
                        }
                        self.limit(claimed);
                        if self.local_write_cancelled() {
                            break;
                        }
                        if let Some(buffer) = self.dst.send_recycling(Request::WriteRange {
                            path: job.dst(),
                            inplace: job.inplace,
                            copy_id: self.copy_id(),
                            attempt: job.attempt,
                            off,
                            hash,
                            data,
                        })? {
                            self.src.reuse_read_buffer(buffer);
                        }
                        claimed
                    }
                    Response::SparseBlock {
                        off,
                        mut len,
                        mut hash,
                        mut extents,
                    } => {
                        validate_sparse_reply(expected, requested, off, len, &extents)?;
                        expected += requested;
                        if !policy.transfer_integrity {
                            hash = [0; 32];
                        }
                        let claimed = crate::streaming::claim_sparse_block_with_digest(
                            h,
                            off,
                            &mut len,
                            &mut hash,
                            &mut extents,
                            |prefix_len, extents| {
                                if policy.transfer_integrity {
                                    policy
                                        .payload_algorithm()
                                        .hash_sparse_prefix(prefix_len, extents)
                                } else {
                                    [0; 32]
                                }
                            },
                        )?;
                        self.benchmark.stream_discarded_bytes += requested - claimed;
                        if claimed == 0 {
                            break;
                        }
                        self.limit(claimed);
                        if self.local_write_cancelled() {
                            break;
                        }
                        self.dst.send(Request::WriteSparseRange {
                            path: job.dst(),
                            inplace: job.inplace,
                            copy_id: self.copy_id(),
                            attempt: job.attempt,
                            off,
                            len,
                            hash,
                            extents,
                        })?;
                        claimed
                    }
                    _ => bail!("unexpected response in read stream"),
                };
                sent += 1;
                self.benchmark.streamed_blocks += 1;
                self.benchmark.max_request_bytes = self.benchmark.max_request_bytes.max(claimed);
                self.progress.add_bytes(claimed);
                let before = job.done().fetch_add(claimed, Relaxed);
                *credited += claimed;
                // Count the latest frame against this reader before
                // including it in the file total, to err on the safe side.
                if download
                    .as_mut()
                    .is_some_and(|pace| pace.lagging(before, expected - start, self.gate.active()))
                {
                    let window = self
                        .opts
                        .tuning
                        .ordinary_range_limit(false, self.opts.block);
                    self.sched.share_slow_download(h, window);
                }
            }
            Ok(())
        })();
        if result
            .as_ref()
            .is_err_and(|error| error.is::<RangeReplyMismatch>())
        {
            // As with ordinary ranges, do not wait for more messages from a
            // source that violated the protocol. Dropping the connections
            // cancels the collector; the caller aborts rather than reconnects.
            return result;
        }
        // Even if the source knows by now that it should send less.
        let more_may_come = result.is_ok() && expected < end;
        let leaves_source = more_may_come && self.should_reconnect() && {
            let source = self.src.replaceable();
            source.is_some_and(|source| source.is_outdated())
        };
        if leaves_source {
            let fence = self.dst.fence_streaming_writes();
            let finished = self.dst.finish_streaming_writes(sent, fence);
            *written = self.written_blocks(&finished, block, *credited);
            if finished.is_ok() {
                // The source has sent more, which another worker reads over a
                // faster connection. Do not wait for it over this one.
                self.src.end_early();
                return Ok(());
            }
            let discarded = self.src.stop_read_stream()?;
            self.benchmark.stream_discarded_bytes += discarded;
            return finished;
        }
        // Always restore both protocol boundaries, even after a local write
        // error. No following file can consume this one's data or late errors.
        let (source_end, destination_end, _destination_wait) =
            crate::streaming::finish_range(&mut *self.src, &mut *self.dst, sent);
        *written = self.written_blocks(&destination_end, block, *credited);
        let source_end = source_end.map(|discarded| {
            self.benchmark.stream_discarded_bytes += discarded;
        });
        self.finish_source_read(
            (idx, &job),
            (read_failed, result, source_end),
            destination_end.is_ok(),
        )
        .and(destination_end)
    }

    /// How much of a stream of `sent` bytes the destination has written, without a gap.
    /// Its blocks follow each other, and only the last can be shorter.
    fn written_blocks(&self, finished: &Result<()>, block: u64, sent: u64) -> u64 {
        match finished {
            Ok(()) => sent,
            Err(_) => (self.dst.streamed_writes() * block).min(sent),
        }
    }

    pub(super) fn undo_progress(&self, idx: usize, credited: u64) {
        if credited == 0 {
            return;
        }
        self.progress.bytes_done.fetch_sub(credited, Relaxed);
        self.sched
            .jobs
            .lock()
            .unwrap()
            .done(idx)
            .fetch_sub(credited, Relaxed);
    }

    pub(super) fn transfer_block(&self) -> u64 {
        self.opts.write_size(
            self.opts
                .tuning
                .request_size(self.opts.block, self.bwlimit.as_deref()),
        )
    }

    /// Pace `bytes` under `--bwlimit`, as `BandwidthLimit::wait` does, but
    /// stop waiting once the copy has failed.
    pub(super) fn limit(&self, bytes: u64) {
        self.limit_read(bytes);
        self.limit_local_write(bytes);
    }

    // Ranges and small batches reserve before reading. Other paths already
    // pace at submission, so they check both clocks together in limit().
    fn limit_read(&self, bytes: u64) {
        self.pace(bytes, BandwidthLimit::reserve);
    }

    fn local_write_cancelled(&self) -> bool {
        self.opts.same_host && self.bwlimit.is_some() && self.sched.is_aborted()
    }

    fn limit_local_write(&self, bytes: u64) {
        if self.opts.same_host {
            self.pace(bytes, BandwidthLimit::reserve_local_write);
        }
    }

    fn pace(
        &self,
        bytes: u64,
        reserve: impl FnOnce(&BandwidthLimit, std::time::Instant, u64) -> std::time::Instant,
    ) {
        if let Some(limit) = &self.bwlimit {
            if bytes == 0 {
                return;
            }
            let _pacing = self
                .observation
                .as_ref()
                .map(|a| a.span(crate::transfer_observations::Stage::Pacing));
            let now = std::time::Instant::now();
            let at = reserve(limit, now, bytes);
            if at > now {
                self.sched.sleep_unless_aborted(at);
            }
        }
    }

    pub(super) fn finalize_request(&self, job: &WorkerJob, earlier_partials: bool) -> Request {
        let mut meta = self.opts.metadata_for(job.rel_bytes(), &job.entry);
        meta.mode = self.create_mode(job);
        Request::Finalize {
            expected_hash: self.opts.expected_hashes_for(job),
            path: job.dst(),
            inplace: job.inplace,
            copy_id: self.copy_id(),
            meta,
            flags: self.publication_flags(job),
            // A replacement patch with no seed looks up the current
            // destination mode when publishing. Preserve that lookup if
            // we delivered the same data in two ranges instead.
            scanned: if matches!(job.scanned, crate::proto::ScannedDestination::File(_))
                && self.opts.ssh_channels.split_download.load(Relaxed)
            {
                crate::proto::ScannedDestination::Unknown
            } else {
                job.scanned
            },
            condition: job.target_condition,
            earlier_partials,
        }
    }

    /// Finish publishing the file at `idx` from the destination's reply to
    /// its `Finalize`.
    pub(super) fn finalized(
        &mut self,
        idx: usize,
        job: WorkerJob,
        earlier_partials: bool,
        response: Response,
    ) -> Result<()> {
        // If the reply to an earlier Finalize was lost, the receiver answers
        // this one as it did that (`fsops::stages`). So a failure is one, even
        // if the destination has the right contents: it can have had them
        // before, and lack the metadata.
        let response = change_ok(response, "finalize destination")?;
        // The receiver removed the partials earlier copies left for this file
        // unless it says it kept some.
        if earlier_partials && !matches!(response, Response::PublishedBesideEarlierPartials(_)) {
            self.progress
                .earlier_partials
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&idx);
        }
        self.accept_hardlink_reply(idx, &job, response)?;
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_FINALIZE_READY_FILE",
            "SYQ_TEST_FINALIZE_CONTINUE_FILE",
            "finalize-ready",
        )?;
        self.receiver_published(idx);
        self.complete_file(job, None)
    }

    pub(super) fn contents_match(&mut self, job: &WorkerJob) -> Result<bool> {
        // Send the destination request first: a local source hashes in place
        // during `send`, and the destination is always a separate process, so
        // this order lets both hashes run concurrently.
        self.dst.send(Request::FileHash {
            path: job.dst(),
            source: None,
        })?;
        self.src.send(Request::FileHash {
            path: job.src(),
            source: self.source_reference(job),
        })?;
        // Drain both replies even when one endpoint reports a per-file error.
        let source = self.src.recv();
        let destination = self.dst.recv();
        let source = ok(source?, "hash source")?;
        let destination = ok(destination?, "hash destination")?;
        match (source, destination) {
            (
                Response::FileHash {
                    size: source_size,
                    hash: source_hash,
                },
                Response::FileHash {
                    size: destination_size,
                    hash: destination_hash,
                },
            ) => Ok(source_size == destination_size && source_hash == destination_hash),
            (source, destination) => {
                bail!("unexpected responses {source:?} {destination:?}")
            }
        }
    }

    /// Whether another attempt at `job` can follow, as its source has changed.
    fn may_retry(&self, job: &WorkerJob, destination: &DestinationAtRecheck) -> bool {
        // It is held to the same condition, which a file that this attempt has written at the
        // destination would fail.
        job.attempt + 1 < MAX_ATTEMPTS
            && (job.target_condition == TargetCondition::Any
                || matches!(destination, DestinationAtRecheck::Unpublished))
    }

    /// The next attempt at the file at `idx` has to look at what `job`, this one, left at the
    /// destination itself: what the scan found there is no longer true.
    fn note_written(&self, idx: usize, job: &WorkerJob, destination: &DestinationAtRecheck) {
        if matches!(destination, DestinationAtRecheck::Unpublished) {
            return;
        }
        let published = self.published_entry(job);
        let mut jobs = self.sched.jobs.lock().unwrap();
        jobs[idx].wrote_in_place |= matches!(destination, DestinationAtRecheck::WrittenInPlace);
        jobs.set_destination(idx, published);
    }

    /// A receiver copy can have been refused because its source was
    /// replaced. Keep its identity check when retrying, even in a batch.
    /// A matching size and mtime don't justify publishing a replacement
    /// with the old file's permissions.
    fn changed_since_scan(&self, job: &WorkerJob, now: Option<&Entry>) -> bool {
        self.opts.source_changed(&job.entry, now)
            || (job.not_cloned && now.is_some_and(|e| e.identity() != job.entry.identity()))
    }

    /// Whether the source of the file at `idx` is unchanged, now `now`, so
    /// that its copy can be published. A changed file is queued to be
    /// copied again while it is still a regular file and has attempts left;
    /// otherwise this fails.
    pub(super) fn source_unchanged(
        &mut self,
        idx: usize,
        job: &WorkerJob,
        destination: DestinationAtRecheck,
        now: Option<Entry>,
    ) -> Result<bool> {
        if self.changed_since_scan(job, now.as_ref()) {
            if self.may_retry(job, &destination) {
                if let Some(e) = now.filter(|now| now.kind == Kind::File) {
                    if !self.opts.quiet {
                        self.progress.eprintln(&format!(
                            "syq: {}: changed during transfer, retrying",
                            job.rel()
                        ));
                    }
                    let mut jobs = self.sched.jobs.lock().unwrap();
                    let j = &mut jobs[idx];
                    self.progress.bytes_total.fetch_add(e.size, Relaxed);
                    j.entry = e.into();
                    j.attempt += 1;
                    jobs.done(idx).store(0, Relaxed);
                    drop(jobs);
                    self.note_written(idx, job, &destination);
                    self.sched.requeue(idx);
                    return Ok(false);
                }
            }
            bail!("source changed during transfer (or vanished)");
        }
        Ok(true)
    }

    pub(super) fn complete_file(
        &self,
        job: WorkerJob,
        matched: Option<MetadataOutcome>,
    ) -> Result<()> {
        self.opts
            .settled_source_job(&self.progress, &job, job.dst_entry.as_deref());
        // A retry can match the bytes this copy already wrote. Count the
        // transfer once, including its successful operation record.
        let matched = matched.filter(|_| !job.wrote_in_place);
        self.report_completion(&job, matched);
        if matched.is_some() {
            // Every byte of a matched file was counted as unchanged.
            self.progress.files_total.fetch_sub(1, Relaxed);
            self.progress.files_unchanged.fetch_add(1, Relaxed);
            self.progress.add_unchanged_file_bytes(job.entry.size);
        } else {
            self.progress.add_files(1);
            self.note_replaced(&job);
            if let Some(results) = self.progress.results_writer() {
                results.emit_operation_expected(
                    &crate::results::OperationRecord {
                        action: "transfer_file",
                        dst: job.rel_bytes(),
                        src: job.src_rel(),
                        kind: "file",
                        disposition: "succeeded",
                        bytes: Some(job.entry.size),
                        attempts: Some(u64::from(job.attempt) + 1),
                        retryable: None,
                        class: None,
                        os_kind: None,
                        message: None,
                    },
                    self.opts.expected_for(job.rel_bytes()),
                );
            }
        }
        Ok(())
    }

    /// The receiver may have repaired metadata even though every byte
    /// matched. Only count updates the reply can confirm.
    pub(super) fn report_completion(&self, job: &WorkerJob, matched: Option<MetadataOutcome>) {
        let opts = &self.opts;
        if let Some(outcome) = matched {
            // A hard-link representative can reach the worker for metadata
            // repair alone. try_expected_match then trusts the quick check.
            // A protected destination or a declared digest requires checking
            // the contents even when that same quick check would pass.
            let quick = opts.hardlinks
                && job.entry.nlink > 1
                && !job.replace
                && !job.compared
                && !opts.has_expected_for(job)
                && self.quick_match(job);
            if !quick {
                self.progress.hash_matches.fetch_add(1, Relaxed);
            }
            let Some(destination) = job.dst_entry.as_deref() else {
                return;
            };
            let inode_changed = outcome.changed == 0
                && opts.inode_metadata_differs(job.rel_bytes(), &job.entry, destination);
            if outcome == MetadataOutcome::default() && !inode_changed {
                if opts.verbose > 0 && !opts.rsync_creation {
                    self.progress.println(&format!(
                        "skip {} ({})",
                        self.opts.display_target(&job.dst()),
                        if quick {
                            opts.quick_match_reason()
                        } else {
                            "contents matched"
                        }
                    ));
                }
                return;
            };
            MetadataReport::confirmed(outcome, inode_changed)
                .settled(opts, &self.progress, || opts.display_target(&job.dst()));
        }
        if opts.itemize {
            self.progress
                .println(&opts.itemized_job(job, matched.is_some()));
        } else if matched.is_none() && opts.verbose > 0 {
            if opts.rsync_creation {
                self.progress.println(job.rel());
            } else {
                let target = opts.display_target(&job.dst());
                self.progress
                    .println(&format!("{} → {target}", opts.display_source(&job.src())));
            }
        }
    }

    // Keep digest reads in workers so one large file cannot stall directory
    // planning. A failed check takes the normal repair path; publication still
    // validates the expected digest. Explicit --compare hash continues to compare both
    // endpoints regardless of matching metadata or an expected digest. A
    // hardlink representative without an expected digest is otherwise kept
    // on matching size and time alone, which --hash-or-copy does not trust.
    pub(super) fn try_expected_match(
        &mut self,
        idx: usize,
        job: &WorkerJob,
    ) -> Result<Option<MetadataOutcome>> {
        // A file known to differ (`FileJobData::compared`) is not kept.
        // On an in-place retry the entry says what was to be written. Not
        // all of it need be there, so it cannot authorize a metadata repair.
        // Compare against the actual receiver file.
        if job.replace || job.compared || job.wrote_in_place {
            return Ok(None);
        }
        let expected = self.opts.expected_hashes_for(job);
        if expected.is_none()
            && !(self.opts.hardlinks && job.entry.nlink > 1 && !self.opts.hash_or_copy)
        {
            return Ok(None);
        }
        let Some(destination) = job.dst_entry.as_deref() else {
            return Ok(None);
        };
        if self.opts.checksum
            || !self
                .opts
                .metadata_matches(job.rel_bytes(), &job.entry, destination)
        {
            return Ok(None);
        }
        if let Some(expected) = expected {
            if self.compares_whole_here()
                && self.sched.jobs.lock().unwrap().needs_digest_repair(idx)
            {
                return Ok(None);
            }
            match self.dst.call(Request::ValidateDigest {
                path: job.dst(),
                expected,
            })? {
                Response::Ok => {}
                Response::Err(_) | Response::EndpointError(_) => return Ok(None),
                other => bail!("unexpected response validating destination digest: {other:?}"),
            }
        }
        // Preserve the ordinary quick check's metadata reconciliation and
        // require the same destination inode observed by the planner.
        let response = change_ok(
            self.dst.call(Request::Apply {
                ops: vec![self.keep_by_digest_op(job, destination)],
            })?,
            "update metadata after expected digest match",
        )?;
        let outcome = match response {
            Response::Applied(mut results) if results.len() == 1 => {
                match results.pop().unwrap() {
                    Ok(Applied::Metadata(outcome)) => outcome,
                    Ok(Applied::Done) => bail!("receiver omitted file metadata outcome"),
                    // A refusal stays readable for `replacing`.
                    Err(error) => {
                        return Err(ChangeFailed::replying(
                            "update metadata after expected digest match",
                            error,
                        ))
                    }
                }
            }
            other => bail!("unexpected metadata response: {other:?}"),
        };
        let (dev, ino, ..) = destination.identity();
        self.record_hardlink_identity(idx, job, Some((dev, ino)))?;
        Ok(Some(outcome))
    }

    /// The change that keeps `destination`, found to have its expected hash:
    /// its metadata is set only while its name leads to the file the scan
    /// found.
    pub(super) fn keep_by_digest_op(&self, job: &WorkerJob, destination: &Destination) -> Op {
        Op::SetFileMetaIfSame {
            path: job.dst(),
            condition: match job.target_condition {
                TargetCondition::Any => target_identity(destination),
                condition => condition,
            },
            meta: self.opts.metadata_for(job.rel_bytes(), &job.entry),
            // A hard-link representative is to get new names: the
            // receiver checks its owner (`fsops::vouch`).
            flags: self
                .opts
                .metadata_fix_flags(job.rel_bytes(), &job.entry, destination)
                | self.opts.ownership_flags(job.rel_bytes())
                | (self.publication_flags(job) & flags::REPORT_IDENTITY),
        }
    }

    // The planner handles ordinary quick matches. For files it sends to a
    // worker (including hard-link representatives), handle_file compares
    // protected contents before trying a quick match, even on replacement.
    fn quick_match(&self, job: &WorkerJob) -> bool {
        !self.opts.protects_existing_contents()
            && self.opts.trusts_size_and_time()
            && job.dst_entry.as_deref().is_some_and(|destination| {
                self.opts
                    .metadata_matches(job.rel_bytes(), &job.entry, destination)
            })
    }

    pub(super) fn preview_file(&mut self, idx: usize) -> Result<()> {
        let job = self.job(idx);
        let quick = self.quick_match(&job);
        let result = match job.dst_entry.as_deref() {
            _ if quick => Ok(true),
            Some(destination)
                if destination.kind() == Kind::File && destination.size() == job.entry.size =>
            {
                self.contents_match(&job)
            }
            _ => Ok(false),
        };
        if result.is_err() && self.transport_dead() {
            self.sched.requeue_probed(idx);
        } else {
            self.sched.ranges_ready(idx, vec![]);
        }
        self.report_preview(idx, &job, result?, quick)
    }

    /// Count and report what the copy would do with a file, now that it is
    /// known whether its destination holds its contents: `quick` when their
    /// size and time alone say so.
    pub(super) fn report_preview(
        &self,
        idx: usize,
        job: &WorkerJob,
        contents_match: bool,
        quick: bool,
    ) -> Result<()> {
        // A file the receiver would not keep is replaced even when its
        // contents match (`fsops::vouch`).
        let matched = contents_match && !job.replace;
        anyhow::ensure!(
            contents_match || !self.opts.protects_existing_contents() || job.dst_entry.is_none(),
            CopyProblem::Conflict(self.opts.file_difference_message(&job.dst()))
        );
        if self.opts.hardlinks && job.entry.nlink > 1 {
            self.opts.hardlink_completions.lock().unwrap().insert(
                idx,
                if matched {
                    job.dst_entry.as_deref().map(|destination| {
                        let (dev, ino, ..) = destination.identity();
                        (dev, ino)
                    })
                } else {
                    None
                },
            );
        }
        let (bytes, reason, metadata) = if matched {
            if !quick {
                self.progress.hash_matches.fetch_add(1, Relaxed);
            }
            self.progress.files_total.fetch_sub(1, Relaxed);
            self.progress.bytes_total.fetch_sub(job.entry.size, Relaxed);
            self.progress.files_unchanged.fetch_add(1, Relaxed);
            self.progress
                .bytes_unchanged
                .fetch_add(job.entry.size, Relaxed);
            self.progress.add_unchanged_file_bytes(job.entry.size);
            let destination = job
                .dst_entry
                .as_deref()
                .expect("preview comparison has a destination");
            let Some(changes) =
                self.opts
                    .file_metadata_changes(job.rel_bytes(), &job.entry, destination)
            else {
                return Ok(());
            };
            let report = changes.preview(&self.opts);
            report.count(&self.progress);
            (None, "metadata_differs", Some(report))
        } else {
            // A real copy would rewrite the file in its directory.
            self.opts
                .note_directory_change(&self.progress, &job.dst(), true);
            self.progress.add_files(1);
            self.note_replaced(job);
            self.progress.bytes_done.fetch_add(job.entry.size, Relaxed);
            (
                Some(job.entry.size),
                if contents_match {
                    "metadata_differs"
                } else {
                    "content_differs"
                },
                None,
            )
        };
        if let Some(results) = self
            .progress
            .results_writer()
            .filter(|_| metadata.is_none_or(MetadataReport::may_change))
        {
            results.emit_trace(&crate::results::TraceRecord {
                ownership_conditional: metadata.is_some_and(|report| report.unconfirmed),
                action: "transfer_file",
                dst: job.rel_bytes(),
                src: job.src_rel(),
                kind: "file",
                bytes,
                reason,
            });
        }
        if self.opts.itemize {
            let line = self.opts.itemized(
                if matched {
                    Update::Attributes
                } else {
                    Update::Transfer
                },
                &job.entry,
                job.dst_entry.as_deref(),
                job.rel_bytes(),
                self.opts.checksum && !contents_match,
            );
            self.progress.println(&line);
        } else if self.opts.verbose > 0 {
            self.progress.println(&if let Some(report) = metadata {
                report.line(&self.opts.display_target(&job.dst()), "file", &self.opts)
            } else if contents_match {
                format!(
                    "replace file {} (requested file metadata differs, and it cannot be changed in place)",
                    self.opts.display_target(&job.dst())
                )
            } else {
                format!("update file {} (contents differ)", self.opts.display_target(&job.dst()))
            });
        }
        Ok(())
    }
}

/// What a failed request about snapshot files is reported as.
const SNAPSHOT_REQUEST: &str = "snapshot basis";
const UNUSED: SnapshotReply = SnapshotReply::Unused {
    partials: false,
    older: false,
};

/// Where snapshot directories hold `job`'s file: its path in the copy's
/// destination, or, for a file copied to an exact name, that name.
fn snapshot_lookup(job: &WorkerJob) -> PathBytes {
    if job.rel_bytes().is_empty() {
        let dst = job.dst();
        let leaf = dst.rsplit(|byte| *byte == b'/').next().unwrap_or(&dst);
        leaf.to_vec()
    } else {
        job.rel_bytes().to_vec()
    }
}
