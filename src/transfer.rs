//! The coordinator: scan, diff, schedule, and the per-worker transfer loop.

use crate::bwlimit::BandwidthLimit;
use crate::cli::{
    parse_rsh, parse_size, rsync_operator_symlink_policy, Args, CoordinateAt, Existence, Interface,
    Location, Placement, SourceSelection, WidenDirs,
};
use crate::conn::{
    change_ok, data_address, endpoint_error, ok, parse_ports, ChangeFailed, Conn, ControlLost,
    DataAddressSource, DataTransport, Endpoint, RemoteSpec, SshMultiplexer, TcpCandidate,
    TcpPairStats,
};
use crate::copy_policy::FreshCapacityAssessment;
#[cfg(test)]
use crate::fsops::content_digest;
use crate::fsops::{destination_fraction_matches, is_partial_name, is_recovery_name, join};
use crate::mapping::{DeclaredKind, ManifestEntry};
use crate::output::debug;
use crate::progress::{commas, human, Progress};
use crate::proto::DestinationRoot as RegisteredDestinationRoot;
use crate::proto::*;
use crate::sched::{
    Destination, FileJob, FileJobData, Item, JobPathSpellings, JobPaths, JobRoots, RangeComparison,
    RangeHandle, RangeWork, ScannedFile, Sched, WorkerJob,
};
use crate::tune::{self, Gate};
use anyhow::{bail, ensure, Context, Result};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::sync::Mutex;

mod ahead;
mod comparing;
mod diagnostics;
mod digests;
mod directory_stream;
mod dry_run;
#[cfg(test)]
mod dst;
mod early_contents;
mod early_lookups;
mod foreseen;
mod hardlinks;
mod itemize;
mod last_listing;
pub(crate) mod lookalikes;
mod metadata_report;
mod planner;
mod previews;
mod publication;
mod small_compare;
mod source_removal;
pub(crate) mod spelling;
mod summary;
pub(crate) use summary::print_transfer_summary;
mod work_budget;
mod worker;

use diagnostics::*;
use dry_run::*;
use itemize::Update;
use metadata_report::{MetadataChanges, MetadataReport};
use planner::*;
use work_budget::{WorkBudget, WorkSize};
use worker::*;

const MAX_ATTEMPTS: u32 = 3;
// Amortize metadata requests across enough files to keep their shared pool
// busy. The scheduler still divides queued files fairly among active workers,
// and the byte limit bounds each batch independently of this ceiling.
const FAST_BATCH_FILES: usize = 2048;
// Keep the startup worker budget independent of the larger batch ceiling.
// Larger batches must not leave small trees with fewer transfer workers.
const STARTUP_BATCH_FILES: usize = 128;
/// Files per starting worker for batched files on a network filesystem. There
/// every file costs several round trips that batching does not save, so a
/// worker has about one file in flight: 128 new 4 KiB files in 16 directories
/// on a 50 ms SSHFS mount took 34 s from an automatic start at one worker and
/// 12 s from sixteen.
const NETWORK_STARTUP_BATCH_FILES: usize = 8;
/// Workers for new small files on this machine once their first reads prove
/// slow, where the file count alone started fewer. Fast storage finishes a
/// tree that small first. More than this helps a distant mount further, but
/// storage that slows down when crowded can then take several times as long,
/// and the tuner has little left of such a copy to find out in.
const SLOW_FIRST_COPY_WORKERS: usize = 16;
// Let small scans finish before choosing their bounded worker count.
const STREAMING_START_FILES: usize = 4 * STARTUP_BATCH_FILES;
// Source requests carry both display paths and registered references. Leave
// room for framing within the metadata protocol's 8 MiB limit, even when a
// large batch contains long paths rather than substantial file data.
const SOURCE_BATCH_PATH_BYTES: usize = 4 << 20;

fn source_request_bytes(path: &[u8], source: Option<&RegisteredPath>) -> usize {
    source_request_len(
        path.len(),
        source.map_or(0, |source| source.relative().len()),
    )
}

/// `source_request_bytes` for a queued job, without building its paths.
fn job_source_request_bytes(job: &FileJobData) -> usize {
    source_request_len(job.paths.src_len(), job.paths.source_relative().len())
}

fn source_request_len(path: usize, source: usize) -> usize {
    path.saturating_add(source).saturating_add(64)
}
const CONNECTION_RECOVERY_ATTEMPTS: u32 = 3;
/// The loss of a connection that worked for this long is the first again, so
/// that losses hours apart do not end a copy. That is only so if the copy has got
/// further for good since the last one, or it might go on forever.
const STEADY_CONNECTION: std::time::Duration = std::time::Duration::from_secs(60);
fn steady_connection() -> std::time::Duration {
    #[cfg(debug_assertions)]
    if let Ok(millis) = std::env::var("SYQ_TEST_STEADY_CONNECTION_MS") {
        return std::time::Duration::from_millis(millis.parse().expect("milliseconds"));
    }
    STEADY_CONNECTION
}

// Group whole files up to this payload. A larger file travels alone.
const FAST_GROUP_BYTES: u64 = 1 << 20;

// A group of whole files can be just over half full. The read and
// write requests share the same bounded batch. If only one worker fits,
// also cover one request per startup group so a batch of tiny files
// can overlap its round trips. Otherwise leave groups for other workers.
fn remote_batch_window(minimum: usize, files: usize, bytes: u64, single: bool) -> usize {
    let budget = bytes.min(crate::transfer_tuning::DEFAULT_BATCH_BYTES);
    let window = minimum.max(budget.div_ceil(FAST_GROUP_BYTES / 2) as usize);
    if single {
        window.max(files.div_ceil(STARTUP_BATCH_FILES))
    } else {
        window
    }
}

/// Files per group of a same-machine small-file batch. A worker that took a
/// large batch while others were still connecting hands its later groups to
/// them; with one group per batch it kept them all. Measured against 16, 256
/// and 1,024 on an NFS destination, 64 was fastest or tied in every shape,
/// and 256 cost 1.7 times the time on 128 files per directory; local
/// filesystems could not tell the sizes apart.
const LOCAL_GROUP_FILES: usize = 64;

/// Initial bound for ordinary ranges. A fresh upload that can borrow the
/// control channel can instead share smaller pieces among its three senders.
fn initial_range_workers(
    limit: usize,
    sizes: impl IntoIterator<Item = u64>,
    min_split: u64,
) -> usize {
    assert!(min_split > 0);
    let capacity = sizes.into_iter().fold(0u64, |total, size| {
        total.saturating_add((size / min_split).max(1))
    });
    limit.min((capacity.min(usize::MAX as u64) as usize).max(1))
}

/// How many workers a copy starts with, from what is known when they start.
#[derive(Clone, Copy, Debug)]
struct StartRule {
    /// The explicit, remembered or default count, within resource limits.
    workers: usize,
    /// The count is the tuner's starting point, not an explicit `workers=N`.
    automatic: bool,
    /// The destination lies on a network filesystem.
    network_destination: bool,
    /// An explicit `batch-files`, which also sets files per starting worker.
    batch_files: Option<usize>,
    batch_bytes: u64,
}

impl StartRule {
    /// Files per starting worker: fewer when every file is batched on a
    /// network filesystem, where each file costs its own round trips.
    fn files_per_worker(&self, all_small: bool) -> usize {
        self.batch_files
            .unwrap_or(if self.network_destination && all_small {
                NETWORK_STARTUP_BATCH_FILES
            } else {
                STARTUP_BATCH_FILES
            })
    }

    /// Workers for `files` new files totalling `bytes`, every one sent in
    /// small-file batches: a worker per startup batch of files or bytes. A
    /// batched file is never split, so even an explicit count starts at most
    /// one worker per file; a worker with nothing to do still costs a
    /// connection.
    fn batched(&self, files: usize, bytes: u64) -> usize {
        if !self.automatic {
            return self.workers.min(files.max(1));
        }
        self.streaming(files, bytes, true)
    }

    /// Workers while planning a large tree, from the files queued so far. An
    /// explicit count starts exactly that many workers.
    fn streaming(&self, files: usize, bytes: u64, all_small: bool) -> usize {
        if !self.automatic {
            return self.workers;
        }
        initial_fast_workers(
            self.workers,
            files,
            bytes,
            self.files_per_worker(all_small),
            self.batch_bytes,
        )
    }

    fn learned_local_start(&self, files: usize, bytes: u64) -> usize {
        initial_fast_workers(
            self.workers,
            files,
            bytes,
            LOCAL_GROUP_FILES,
            self.batch_bytes,
        )
    }

    /// The most workers for a same-machine copy that is planned completely
    /// before any start. An earlier copy can have taught far more than so few
    /// files can use, and even a worker without a file or a range has to
    /// connect.
    fn learned_for_small_plan(&self, files: usize, bytes: u64, min_split: u64) -> usize {
        let ranges = usize::try_from(bytes / min_split).unwrap_or(usize::MAX);
        let pieces = files.saturating_add(ranges);
        self.workers.min(pieces.max(tune::start_local()))
    }
}

/// The first fixed worker or first two automatic workers can use the
/// copy's SSH connection even before we know the size of the job.
fn reuse_startup_ssh(id: usize, autotune: bool) -> bool {
    id == 0 || (autotune && id == 1)
}

/// How many of the first SSH workers can share the control login?
/// On delayed links the login cost outweighed the benefit of separate
/// TCP streams up to about six steps of data. With large TCP buffers
/// a few logins can already fill a fast link, so space later logins
/// farther apart. Keep the first two channels for a quick start.
fn planned_ssh_channels(workers: usize, bytes: u64, step: u64) -> usize {
    // Steps range from 4 to 128 MiB. Keep the measured spacing for
    // small buffers and gradually widen it to 512 MiB at the upper end.
    let spacing = step.max(step * step / (32 << 20));
    let independent = bytes
        .checked_sub(6 * step)
        .map_or(0, |rest| 1 + rest / spacing);
    let limit = workers.min(tune::START_SSH);
    limit - independent.min(limit.saturating_sub(2) as u64) as usize
}

/// An automatic update on a local network shares one login below this size,
/// if its plan is complete before its workers start. This is where the first
/// separate login of any plan can come (`planned_ssh_channels`): with only
/// some of the workers on the shared login, updates took up to 43% longer
/// than with none.
const NEARBY_UPDATE_BYTES: u64 = 24 << 20;

/// An update this small shares one login on any link and with any options.
const SMALL_UPDATE_BYTES: u64 = 512 << 10;

/// What the data of a copy can go over, as far as that is known.
#[derive(Clone, Copy, Debug, PartialEq)]
enum DataRoute {
    /// Only SSH, or the server's data port did not answer the last copy.
    Ssh,
    /// Nobody knows yet whether that port answers.
    Unknown,
    /// Probably TCP, to a server that is nearer than `LONG_ROUND_TRIP`.
    Near,
    /// Any, but the login has served several commands, the last one until just now, as in
    /// a loop. If that has carried files, it carries more at once than a new connection.
    /// If not, it does so from the next copy on.
    Loop,
    /// Probably UDP. Or TCP, where the user or the network rules that out.
    Far,
}

/// How much one worker copies over the control connection, instead of opening a
/// session of its own. Over SSH that takes three round trips and starts processes on
/// both machines. And before that, a copy has to wait for an answer from the server's
/// data port, or longer if none comes.
#[derive(Clone, Copy)]
struct ControlLimits {
    files: usize,
    /// How many of them can replace files. New small files would have had one worker
    /// anyway, but these several, which matters once each file waits for storage.
    replaced: usize,
    /// How much file data, if all of it is new, and if some replaces files.
    new_bytes: u64,
    replacing_bytes: u64,
    /// How long to wait for the plan before other workers connect. Connecting takes
    /// longer than that, with the processes that a login starts. And even on a local
    /// network, planning takes some milliseconds.
    patience: std::time::Duration,
}

impl ControlLimits {
    /// Measured with real `ssh` over emulated lines of 0.3 to 250 ms:
    ///
    /// - Over SSH, 16 MiB took from a quarter to two thirds less time than with several
    ///   logins, in up to 1,500 files, and 32 MiB as long. One login holds 2 MiB on the
    ///   way. Several workers read slow storage faster. So let no more files be compared
    ///   than could wait a millisecond each for as long as the logins would take.
    /// - Where a faster way may turn up, do not go as far.
    /// - Over TCP to a near server, 2 MiB of new files and 512 KiB that replace others
    ///   came sooner.
    /// - Over UDP, 128 KiB sent took as many round trips this way, and 256 KiB one more.
    ///   One worker receives new files this small in one batch, whose new stream only
    ///   delays them: 256 KiB came sooner over the login, and 512 KiB sometimes later.
    fn new(opts: &Opts, route: DataRoute, round_trip: Option<std::time::Duration>) -> Self {
        let (new_bytes, replacing_bytes) = match (route, opts.src_remote) {
            (DataRoute::Ssh, _) => (16 << 20, 16 << 20),
            (DataRoute::Unknown | DataRoute::Loop, _) => (4 << 20, 4 << 20),
            (DataRoute::Near, _) => (2 << 20, 512 << 10),
            (DataRoute::Far, false) => (128 << 10, 32 << 10),
            // Copies with some options wait for the route unless they take less than
            // what three round trips bring over the login: UDP is faster then.
            (DataRoute::Far, true) if waits_for_route(opts) => (48 << 10, 48 << 10),
            (DataRoute::Far, true) => (256 << 10, 256 << 10),
        };
        let round_trip = round_trip.unwrap_or_default();
        let (files, replaced, patience) = match route {
            DataRoute::Ssh | DataRoute::Unknown | DataRoute::Loop => {
                let logins = 6 * round_trip.as_millis() as usize;
                (2048, (64 + logins).min(2048), 100)
            }
            DataRoute::Near => (512, 2 * tune::START_SSH, 10),
            DataRoute::Far => (STARTUP_BATCH_FILES, 2 * tune::START_SSH, 10),
        };
        Self {
            files,
            replaced,
            new_bytes,
            replacing_bytes,
            patience: 2 * round_trip + std::time::Duration::from_millis(patience),
        }
    }

    /// Under a bandwidth limit, no more than goes in about a second. A copy cannot do
    /// without this connection, but it can replace those of its workers.
    fn within(mut self, rate: u64) -> Self {
        self.new_bytes = self.new_bytes.min(rate);
        self.replacing_bytes = self.replacing_bytes.min(rate);
        self
    }

    fn bytes(&self, replaces: bool) -> u64 {
        match replaces {
            true => self.replacing_bytes,
            false => self.new_bytes,
        }
    }

    /// Whether that suits these jobs, each small enough for a batch (`batch_limit`).
    fn suit(&self, jobs: &crate::sched::Jobs, batch_limit: u64, opts: &Opts) -> bool {
        // Look at each only where there are few.
        if jobs.len() > self.files {
            return false;
        }
        let (mut replaced, mut bytes) = (0, jobs.planned_size().1);
        for idx in 0..jobs.len() {
            let size = jobs[idx].entry.size;
            if opts.done_ahead.has_job(&jobs[idx]) {
                // What the receiver has already takes no more time.
                bytes = bytes.saturating_sub(size);
            } else if size > batch_limit {
                return false;
            } else {
                replaced += usize::from(jobs.destination(idx).is_some());
            }
        }
        replaced <= self.replaced && bytes <= self.bytes(replaced > 0)
    }
}

fn waits_for_route(opts: &Opts) -> bool {
    opts.inplace || opts.sparse || opts.hardlinks || opts.source_removals.is_some()
}

/// How much file data goes along with the first request, or comes with its reply, if
/// it is probably needed. No more than one worker would copy over that connection,
/// whatever the route for data will be. `tcp` is whether there can be another one.
fn bytes_ahead(opts: &Opts, tcp: bool, replaces: bool) -> u64 {
    match (tcp, opts.src_remote) {
        (true, true) if waits_for_route(opts) => 48 << 10,
        (true, false) if replaces => 32 << 10,
        (true, false) => 128 << 10,
        (true, true) | (false, false) => SMALL_UPDATE_BYTES / 2,
        (false, true) => SMALL_UPDATE_BYTES,
    }
}

/// Whether a source's filesystem may be a network one, where each file takes a
/// while and several workers save time: with 5 ms for each operation, one
/// took 18 s to update 128 files and eight 7 s. FUSE and some NFS mounts
/// cannot be identified at all.
fn may_be_network(filesystem: Option<&FilesystemHint>) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_NETWORK_SOURCE").is_some() {
        return true;
    }
    filesystem.is_none_or(|filesystem| filesystem.network)
}

// One already-open control channel and the two ordinary startup channels.
// Keep the tuner from opening more logins for their short pipeline refills.
const SHARED_UPLOAD_WORKERS: usize = 3;
const CONTROL_WORKER: usize = 1; // Worker zero can already be connecting.

/// A control connection a worker uses for file data after planning. The
/// worker must put it back before finalization runs, unless it `may_be_lost`.
#[derive(Default)]
struct LentControl {
    worker: usize,
    /// Whether it reaches the source instead of the destination.
    source: bool,
    conn: Mutex<Option<Box<dyn Conn>>>,
    /// The request for the final metadata of the directories, which the worker
    /// may send right behind its last files.
    closing: Mutex<Option<Request>>,
    /// The reply to it, if the receiver applied it, and how many requests had
    /// been sent by then.
    closed: Mutex<Option<(u64, Response)>>,
    /// The copy needs it for nothing else. If it is lost, the worker opens a
    /// connection of its own.
    may_be_lost: bool,
    was_lost: AtomicBool,
    /// It carries all of the files, and an answer takes `LONG_ROUND_TRIP` or more.
    is_far: bool,
    /// The worker keeps to a bandwidth limit on it.
    pacing: Mutex<Option<crate::conn::OutgoingPacing>>,
}

/// An automatic SSH plan can anticipate data in directories that the
/// receiver is still creating. Workers can also take newly queued files
/// before the planner has finished a batch and updated that estimate.
#[derive(Default)]
struct SshChannels {
    // A new upload can use its reserved ranges instead of one
    // streamed patch. Remember the choice after the ranges are claimed,
    // so a repeated preparation still stages the file privately.
    split_new_upload: AtomicBool,
    /// Set only after planning: CONTROL_WORKER's for a single large upload,
    /// or worker zero's for a small copy without other workers.
    lent_control: std::sync::OnceLock<LentControl>,
    /// Prepare confirmed a whole upload. Only then is the third channel
    /// optional. A resumed copy keeps ordinary worker admission.
    whole_upload: AtomicBool,
    // A single download can use both startup channels. Keep comparing
    // existing files first: even one matching block keeps the patch.
    split_download: AtomicBool,
    // Only the first attempt at the one split download can leave a
    // read failure for the last range to check against the source.
    download_read_error: Mutex<Option<anyhow::Error>>,
    /// Number sharing the control login for a single upload with workers
    /// expected to start at different times. Set before the second starts.
    upload_shared: std::sync::OnceLock<usize>,
    // Retiring and restarting a worker must not repeat a refused login.
    upload_login_attempted: AtomicBool,
    setup: std::sync::OnceLock<std::time::Duration>,
    step: std::sync::OnceLock<u64>,
    initial: std::sync::atomic::AtomicUsize,
    next_slot: std::sync::atomic::AtomicUsize,
    // The tuner can retire a worker and start its ID again. Only the
    // initial SSH workers can be assigned a shared position.
    slots: [std::sync::OnceLock<usize>; tune::START_SSH],
    files: AtomicU64,
    bytes: AtomicU64,
}

impl SshChannels {
    /// Whether an update names little enough besides file contents to share
    /// one login.
    fn can_share_update(
        &self,
        files: usize,
        remote_roots: usize,
        metadata: crate::inode_metadata::Selection,
    ) -> bool {
        // Shared channels compete for one TCP receive window. Bound the
        // path counts, even for multiple sources whose plans never start
        // streaming. ACLs and xattrs can outweigh the file contents on a
        // delayed link.
        files < STREAMING_START_FILES
            // Each download worker receives every registered source root,
            // even for unchanged files. Keep that list to one startup batch.
            && remote_roots <= STARTUP_BATCH_FILES
            && (self.nearby() || !(metadata.acls || metadata.xattrs))
    }

    /// How many of `workers` a small update starts. None of its files is
    /// large enough to split, so no more than one for each. `share` says
    /// whether they can use the copy's login, as eight at most do.
    fn small_update_workers(
        &self,
        workers: usize,
        files: usize,
        share: bool,
        automatic: bool,
    ) -> usize {
        if share && automatic {
            workers.min(files).min(tune::START_SSH)
        } else if !share && automatic && self.nearby() {
            // Even the first worker logs in, as when a kept-open connection
            // carries only the control session. The update would end with
            // its other logins under way, and then wait for them.
            1
        } else {
            workers.min(files)
        }
    }

    /// On a link this short one connection moves an update about as soon as
    /// several could. Packet loss costs one connection more the longer the
    /// link is: with one in 200 lost, 28 MiB on one login took 15% longer at
    /// 1 ms, 70% longer at 4 ms and four times as long at 20 ms.
    fn nearby(&self) -> bool {
        self.setup
            .get()
            .is_some_and(|&time| time < std::time::Duration::from_millis(2))
    }

    fn delayed(&self) -> bool {
        self.setup
            .get()
            .is_some_and(|&time| time >= std::time::Duration::from_millis(100))
    }

    fn can_lend_control(&self, size: u64, capacity: crate::resources::Capacity) -> bool {
        // A setup round trip excludes login but includes receiver work. On
        // delayed paths a single channel can leave most of the link idle.
        // For larger uploads independent logins can repay their setup cost.
        (24 << 20..=96 << 20).contains(&size)
            && self
                .setup
                .get()
                .is_some_and(|&time| time >= std::time::Duration::from_millis(70))
            && !capacity.narrow_ssh_window
            && capacity.workers() >= SHARED_UPLOAD_WORKERS
            && !capacity.compact(SHARED_UPLOAD_WORKERS, SHARED_UPLOAD_WORKERS - 1)
    }

    fn worker_control(&self, id: usize) -> Option<&LentControl> {
        self.lent_control.get().filter(|lent| lent.worker == id)
    }

    /// Whether a single upload uses the control beside ordinary workers.
    fn shares_upload_control(&self) -> bool {
        self.worker_control(CONTROL_WORKER).is_some()
    }

    fn lend_control(&self, control: Box<dyn Conn>, lent: LentControl) {
        *lent.conn.lock().unwrap() = Some(control);
        assert!(self.lent_control.set(lent).is_ok(), "one plan lends it");
    }

    fn plan_upload(&self, workers: usize, capacity: crate::resources::Capacity) {
        if workers < 2 || !self.delayed() || capacity.compact(workers, workers - 1) {
            return;
        }
        // A small negotiated window can bottleneck even two channels.
        // A large one cannot rule out rate limits on a single connection.
        let shared = if capacity.narrow_ssh_window { 1 } else { 2 };
        if shared < workers {
            self.upload_shared.set(shared).expect("one upload plan");
        }
    }

    fn claim_upload_login(&self, id: usize) -> bool {
        id == 1
            && self.upload_shared.get() == Some(&1)
            && !self.upload_login_attempted.swap(true, Relaxed)
    }

    fn plan(&self, workers: usize, files: usize, bytes: u64, step: impl FnOnce() -> u64) {
        self.initial.store(workers, Relaxed);
        self.files.store(files as u64, Relaxed);
        self.bytes.store(bytes, Relaxed);
        self.step.get_or_init(step);
    }

    /// Workers that will need a separate login can start on the first
    /// one while it opens. Sharing too many large batches on a small
    /// window delays the move to independent connections. Allow one
    /// extra starter per 4 MiB of estimated window beyond the first two.
    fn share_at_start(&self, id: usize, progress: &Progress) -> bool {
        let Some(&step) = self.step.get() else {
            return false;
        };
        // One step represents two TCP windows.
        let slots = (step / (8 << 20)) as usize;
        // On a nearby link a new login is ready sooner. Four slots
        // suffice at very short delays. Allow one more per millisecond,
        // up to eight. Use the original buffer estimate for these slots.
        let slots = if let Some(time) = self.setup.get() {
            slots.min(time.as_millis().clamp(4, 8) as usize)
        } else {
            slots
        };
        let extra = slots.saturating_sub(2);
        let initial = self.initial.load(Relaxed).min(tune::START_SSH);
        id < initial.min(self.shared(progress) + extra)
    }

    /// Record a worker that requested a shared channel. Return whether
    /// it may later need a separate login. Workers finish connecting in
    /// any order, and a retry keeps its place.
    fn register_channel(&self, id: usize, startup: bool, elapsed: std::time::Duration) -> bool {
        let planned = self.step.get().is_some();
        // OpenSSH can start a separate login itself when the server is
        // out of sessions. A successful command looks the same either
        // way. In the SSH lab a channel took about three round trips,
        // a new login at least seventeen. If setup already cost much
        // more than a channel, avoid paying for another login. Allow
        // local setup time even on a very short link.
        if planned
            && self.setup.get().is_some_and(|round_trip| {
                elapsed
                    > round_trip
                        .saturating_mul(8)
                        .max(std::time::Duration::from_millis(80))
            })
        {
            return false;
        }
        let position = self.slots.get(id).map_or(id, |slot| {
            *slot.get_or_init(|| self.next_slot.fetch_add(1, Relaxed))
        });
        if planned {
            // The first two shared workers can stay for the entire copy.
            position >= 2
        } else {
            !startup
        }
    }

    fn position(&self, id: usize) -> usize {
        self.slots
            .get(id)
            .and_then(|slot| slot.get())
            .copied()
            .unwrap_or(id)
    }

    fn shared(&self, progress: &Progress) -> usize {
        let Some(&step) = self.step.get() else {
            return 0;
        };
        // The plan includes files still waiting for their directories.
        // Live counts can advance before the next plan. They overlap,
        // so take the larger value for both files and bytes.
        let bytes = self
            .bytes
            .load(Relaxed)
            .max(progress.bytes_total.load(Relaxed));
        let workers = self.initial.load(Relaxed).min(tune::START_SSH);
        // With many short jobs the first login can carry several windows
        // of data while another login opens. Count up to 16 jobs per
        // starter, including those waiting for directory creation.
        // A few large files still benefit from independent connections.
        let step = self.setup.get().map_or(step, |setup| {
            let micros = setup.as_micros().clamp(1_000, 16_000) as u64;
            let slots = workers.max(1) as u64;
            let files = self
                .files
                .load(Relaxed)
                .max(progress.files_total.load(Relaxed))
                .min(16 * slots);
            let nearby = step.min(8 << 20) * files * 1_000 / (slots * micros);
            step.max(nearby.min(32 << 20))
        });
        planned_ssh_channels(workers, bytes, step).max(1)
    }
}

fn initial_fast_workers(
    max_connections: usize,
    file_jobs: usize,
    file_bytes: u64,
    batch_files: usize,
    batch_bytes: u64,
) -> usize {
    // A batch is independently bounded by its entry count and its payload.
    // Provision enough fixed workers for whichever ceiling yields more work;
    // automatic runs may still tune from this bounded starting point.
    let file_batches = file_jobs.div_ceil(batch_files);
    let byte_batches = usize::try_from(file_bytes.div_ceil(batch_bytes)).unwrap_or(usize::MAX);
    max_connections.min(file_batches.max(byte_batches).max(1))
}

// Keep tiny files batched, but let eligible local medium files reach the
// receiver-side copy path without shrinking ordinary range requests.
const LOCAL_FAST_FILE_BYTES: u64 = 64 * 1024;

// Do not pause a scan waiting for batches on a network or unknown
// filesystem. The destination's network hint alone can be false for both
// a local filesystem and an unrecognized one.
fn local_planning_filesystems(
    source: Option<&FilesystemHint>,
    destination: Option<&FilesystemHint>,
) -> bool {
    let local = |fs: &FilesystemHint| {
        matches!(
            fs.kind.as_str(),
            "ext" | "xfs" | "btrfs" | "zfs" | "tmpfs" | "overlay"
        )
    };
    source.is_some_and(local) && destination.is_some_and(local)
}

// These local receivers can handle the ordinary data path with a
// smaller per-worker budget. A declined direct copy reinstates the
// lower range-worker limit before allocating buffers.
fn local_direct_workers(
    source: Option<&FilesystemHint>,
    destination: Option<&FilesystemHint>,
) -> bool {
    source.zip(destination).is_some_and(|(src, dst)| {
        src.device == dst.device
            && src.kind == dst.kind
            && matches!(dst.kind.as_str(), "zfs" | "overlay")
    })
}

// A mounted NFS tree can also keep several direct copies busy. This
// doesn't enable planning windows, which require local storage at both ends.
fn direct_nfs_reads(
    source: Option<&FilesystemHint>,
    destination: Option<&FilesystemHint>,
    inspect_source: impl FnOnce() -> bool,
) -> bool {
    destination.is_some_and(|fs| matches!(fs.kind.as_str(), "ext" | "xfs" | "tmpfs"))
        && source.map_or_else(inspect_source, |fs| fs.kind == "nfs")
}

// An NFS export with fsid=0 can have no filesystem hint. Read the
// type from the registered directory in that case, without reopening
// the path or manufacturing a storage identity for other decisions.
fn mounted_nfs_directory(source: &Endpoint, roots: &[RegisteredSourceRoot]) -> bool {
    #[cfg(target_os = "linux")]
    if let (Endpoint::Local { descriptor_session }, [root]) = (source, roots) {
        return root.directory_mode.is_some()
            && descriptor_session
                .acquire(&root.ticket)
                .ok()
                .and_then(|f| crate::fsops::file_system_of(&f).ok())
                .is_some_and(|f| f.facts().kind == "nfs");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (source, roots);
    false
}

fn fast_file_size_limit(opts: &Opts, bwlimit: Option<&BandwidthLimit>) -> u64 {
    // New files have no comparison basis. Their batching ceiling follows
    // transfer payload and batch limits, independently of hash granularity.
    let request = opts.tuning.request_size(opts.block, bwlimit);
    let limit = opts.tuning.batch_bytes().min(request);
    if opts.copy_policy(bwlimit.is_some()).prefer_whole_files() {
        limit.min(LOCAL_FAST_FILE_BYTES)
    } else {
        limit
    }
}

/// Per-file sharing works while every file seen so far fits in a
/// small-file batch. A completed plan can also qualify as a whole.
fn shares_ssh_login(opts: &Opts, jobs: &crate::sched::Jobs, idx: usize) -> bool {
    let job = &jobs[idx];
    job.entry.size <= fast_file_size_limit(opts, None)
        && jobs.destination(idx).is_none()
        && (!opts.inplace || job.inplace)
}

fn has_batch_replacement(jobs: &crate::sched::Jobs, from: usize) -> bool {
    (from..jobs.len()).any(|idx| {
        !jobs[idx].inplace
            && !jobs[idx].compare_per_file
            && jobs
                .destination(idx)
                .is_some_and(|entry| entry.kind() == Kind::File)
    })
}

pub struct Opts {
    /// Worker paths are relative to the selected source base. Keep that
    /// context for verbose output without changing the registered paths.
    source_base: Option<PathBytes>,
    source_host: Option<String>,
    hashed_ahead: foreseen::HashedAhead,
    done_ahead: ahead::Done,
    pub expressions: crate::expression::Policy,
    pub hash_policy: crate::hashing::HashPolicy,
    /// What came with the listing of a small source (`early_contents`).
    listed_contents: crate::conn::ListedContents,
    pub mapping_metadata: std::collections::HashMap<PathBytes, crate::mapping::Metadata>,
    pub mapping_expected_hashes: std::collections::HashMap<PathBytes, crate::hashing::Digest>,
    // Installed only for mapping assertions on hardlinked files, before those
    // representatives enter the queue. Ordinary files keep their original path.
    hardlink_expected_hashes:
        std::sync::OnceLock<std::collections::HashMap<PathBytes, crate::hashing::ExpectedHashes>>,
    pub block: u64,
    pub block_explicit: bool,
    pub tuning: crate::transfer_tuning::TransferTuning,
    /// Available once the controls have replied, before workers start.
    capacity: std::sync::OnceLock<crate::resources::Capacity>,
    /// Without an SSH channel plan, retain per-file login selection.
    ssh_channels: SshChannels,
    pub transfer_strategy: crate::cli::TransferStrategy,
    benchmark: Option<Mutex<crate::transfer_tuning::BenchmarkStats>>,
    /// Settled before sharing these options; clone claims must fit preflight.
    local_copy_fd_budget: bool,
    /// Direct copies on ZFS can fit more workers. Restore the lower
    /// ceiling before a fallback that allocates range buffers.
    local_range_workers: std::sync::OnceLock<usize>,
    pub flags: u8,
    pub matching_flags: u8,
    pub if_exists: Option<crate::cli::IfExists>,
    pub recursive: bool,
    pub links: bool,
    pub perms: bool,
    pub rsync_creation: bool,
    pub widen_dirs: WidenDirs,
    pub hardlinks: bool,
    snapshots: crate::fsops::snapshots::Options,
    pub sparse: bool,
    pub inode_preservation: crate::inode_metadata::Selection,
    hardlink_completions: Mutex<std::collections::HashMap<usize, Option<(u64, u64)>>>,
    /// Owned existing directories, with their modes and the mode that would
    /// widen them, that a copy without temporary access could not change:
    /// each is named once, before the first change planned inside it, by the
    /// planner or by a worker whose preview comparison finds a change.
    pub access_limited: Mutex<std::collections::HashMap<PathBytes, (u32, WidenDirs)>>,
    /// The directory the copy goes into without filling it, once known: the
    /// `--into` directory of named sources, or the parent of an `--as`
    /// target. Only `all` widens it.
    pub outer_directory: std::sync::OnceLock<PathBytes>,
    /// Directories already named as needing temporary access; failures
    /// beneath them do not repeat the hint.
    pub access_noted: Mutex<std::collections::HashSet<PathBytes>>,
    /// A directory was named with `KEEP_BARS_WIDENING` (`Opts::said_once`).
    pub keep_widening_explained: AtomicBool,
    pub devices: bool,
    pub checksum: bool,
    /// Don't trust matching size and time, but compare only the files block
    /// reuse would compare, and copy the rest.
    pub hash_or_copy: bool,
    pub size_only: bool,
    pub precise_mtime: bool,
    /// The destination keeps modification times in two-second steps (FAT),
    /// so they are compared at that granularity. Set once the destination
    /// filesystem is known.
    pub two_second_mtimes: AtomicBool,
    /// Symlink times are compared: the destination sets a symlink's own
    /// times. Cleared once a destination filesystem that leaves them alone
    /// is known, as where setting them would set the target's instead.
    pub symlink_times: AtomicBool,
    /// The destination filesystem's link counts and inode numbers can be
    /// trusted (`fsops::Profile::link_counts_trusted`), so the receiver may
    /// change an existing file's metadata in place. Cleared once a
    /// filesystem that lacks them is known; the receiver decides for itself.
    pub destination_link_counts_trusted: AtomicBool,
    pub inplace: bool,
    /// `--in-place=update`: existing files the receiver can vouch for are
    /// updated in place too.
    pub inplace_update: bool,
    /// The placement requires a new destination (`--as-new`, `--into-new`).
    pub new_target: bool,
    /// Both ends are local to the coordinator.
    pub same_host: bool,
    /// Source and destination file identities can be compared. Includes
    /// relays that reach the same SSH endpoint at both ends.
    same_machine: bool,
    /// Automatic copies and explicit -j1 may use one direct writer for
    /// asynchronous NFS and selected cross-filesystem copies.
    pub allow_sequential_nfs_fallback: bool,
    pub src_remote: bool,
    pub dst_remote: bool,
    /// Host shown with destination paths, including on a remote coordinator.
    destination_host: Option<String>,
    pub restricted_source: bool,
    pub restricted_receiver: bool,
    /// The copy keeps existing files and copies hard links: a new name goes
    /// only to a file the copy created (`Request::ConfigurePreservation`).
    pub own_links: bool,
    /// The copy skips files whose conditions the receiver finds unmet
    /// (`Request::ConfigurePreservation`).
    pub skips_unmet_conditions: bool,
    /// An ordinary receiver may rename this copy's kept files into place
    /// unchecked where no-replace takes more than a rename
    /// (`Request::ConfigurePreservation`).
    pub unchecked_keep: bool,
    pub dry_run: bool,
    pub quiet: bool,
    pub verbose: u8,
    pub copy_id: CopyId,
    /// gitignore-style patterns applied to every source (see scan.rs).
    pub ignore: Vec<String>,
    /// --delete: remove destination paths the source doesn't have (see Planner::plan_deletes).
    pub delete: bool,
    /// --delete-excluded: ignored destination paths are extras too.
    pub delete_excluded: bool,
    /// --max-delete: delete nothing if more than this many deletions are planned.
    pub max_delete: Option<u64>,
    /// The approving machine's --max-delete is the one in effect.
    pub max_delete_from_approver: bool,
    /// -u: skip files that are newer on the destination.
    pub update: bool,
    /// --ignore-existing: never touch a destination path that already exists.
    pub ignore_existing: bool,
    /// `Args::publishes_conditionally`
    pub publishes_conditionally: bool,
    /// Native missing-only copies leave existing directory metadata alone.
    pub preserve_existing_directory_metadata: bool,
    /// --existing: never create a destination path that doesn't exist.
    pub existing: bool,
    /// Symlink policy for the operator-selected destination path.
    pub operator_symlink_policy: OperatorSymlinkPolicy,
    /// --max-size / --min-size: regular files outside the range are not transferred.
    pub max_size: Option<u64>,
    pub min_size: Option<u64>,
    /// `syq rsync` filter rules, which decide whether a source given without
    /// a trailing slash is itself excluded; `ignore` holds the rest.
    pub rsync_filter: Option<Arc<crate::rsync_filter::Rules>>,
    /// `syq rsync -i`: list each change as an itemized line.
    pub itemize: bool,
    /// With -i, the name shown for a single non-directory source copied to
    /// a name of its own: its source name, as rsync shows it.
    pub itemize_root_name: PathBytes,
    /// `syq rsync --remove-source-files`: the source files this copy
    /// settled, removed once it finishes.
    pub source_removals: Option<source_removal::SourceRemovals>,
    /// Small files are cloned as well (`Worker::clones_small`).
    pub clones_small_files: AtomicBool,
    /// The devices of sources that cannot be cloned (`NotCloned::ItsDevice`).
    pub unclonable_devices: Mutex<std::collections::HashSet<u64>>,
    /// This copy belongs to a `syq mv`, which then removes what it copied.
    pub moving: bool,
    /// The devices of a move's sources on which another inode number is another
    /// file (`fsops::kind_numbers_files`).
    pub numbered_devices: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// Those on which it can be the same file: memory cards (`fs_caps::kind_is_card`).
    pub cards: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// The device of a move's destination, if that keeps its inode numbers. It
    /// cannot be such a card then, even if a server gives it the same number.
    pub numbered_destination: std::sync::OnceLock<u64>,
    /// For a move between local paths, the devices of its ends that show what
    /// they hold with no other device number, wherever they are mounted.
    pub local_devices: std::sync::OnceLock<std::collections::HashSet<u64>>,
    /// Files of a move that can be their own destinations (`Opts::moved_file`).
    pub doubtful: Mutex<Vec<source_removal::Doubtful>>,
}

impl Opts {
    /// The bytes one request writes, given the configured size: a restricted
    /// receiver takes only whole units (`FsOps::require_whole_unit_writes`).
    fn write_size(&self, configured: u64) -> u64 {
        if self.restricted_receiver {
            crate::proto::whole_units(configured)
        } else {
            configured
        }
    }

    /// Only ordinary pulls use the source control connection exclusively for
    /// scans between their roots.
    fn can_queue_scans(&self) -> bool {
        self.src_remote && !self.dst_remote && !self.restricted_source
    }

    /// Whether the sources that are files are removed at the end, here or by `syq mv`.
    fn removes_sources(&self) -> bool {
        self.moving || self.source_removals.is_some()
    }

    /// Whether the receiver may write files ahead only if nothing is in the place of
    /// any (`SentAhead::only_where_free`).
    fn only_where_free(&self) -> bool {
        self.removes_sources() || self.protects_existing_contents()
    }

    /// Whether a condition may leave out files that a scan of the sources finds.
    fn leaves_out_scanned(&self) -> bool {
        self.expressions.selection.is_some()
            || self.expressions.update.is_some()
            || self.min_size.is_some()
    }

    /// Whether the filter rules leave out the source `root` itself, if it is a
    /// directory or if it is not. Rsync applies them to one given without a
    /// trailing slash too; the translated patterns cover only what is below.
    fn filter_excludes(&self, root: &[u8], contents: bool, directory: bool) -> bool {
        let rules = self.rsync_filter.as_ref().filter(|_| !contents);
        let name = crate::cli::native_basename(root);
        let excludes = rules.zip(name);
        excludes.is_some_and(|(rules, name)| rules.excludes_top_level(name, directory))
    }

    /// Whether the patterns or rules may leave out one of these sources itself.
    fn may_leave_out_any(&self, sources: &[Location]) -> bool {
        if self.rsync_filter.is_some() {
            return sources.iter().any(|source| {
                let contents = source.copies_contents();
                let excludes = |directory| self.filter_excludes(&source.path, contents, directory);
                excludes(true) || excludes(false)
            });
        }
        crate::scan::build_ignore(&self.ignore).map_or(true, |matcher| {
            let ignores = |path| crate::scan::selected_file_is_ignored(matcher.as_ref(), path);
            sources.iter().any(|source| ignores(&source.path))
        })
    }

    /// Whether `--where` selects this entry of the source `root`, as with
    /// `Planner::selects_scanned_entry`.
    fn selects(&self, entry: &Entry, root: &[u8]) -> Result<bool> {
        if self.expressions.selection.is_none() {
            return Ok(true);
        }
        let path = crate::expression::source_path(root, &entry.path);
        let entry = crate::expression::file_from_entry(entry);
        self.expressions.selects(&entry, path)
    }

    /// Whether the copy takes files of this size.
    fn takes_size(&self, size: u64) -> bool {
        self.max_size.is_none_or(|most| size <= most)
            && self.min_size.is_none_or(|least| size >= least)
    }

    /// Whether no lookup of a whole batch, or before that, may look at the
    /// destination. Looking at a symlink can change its access time, so a preview
    /// that compares those must not look twice, as it has to if such a lookup fails.
    /// With `--copy-if` and preserved metadata, `stat_many` compares the strict
    /// observation's identity and ctime against a second, rich snapshot.
    fn looks_up_in_steps(&self) -> bool {
        self.dry_run && self.inode_preservation.atimes
            || self.inode_preservation.any() && self.expressions.update.is_some()
    }

    /// Whether a preview reports what it cannot look up. Previews never change
    /// permissions, so a denied lookup is no missing file.
    fn strict_preview(&self) -> bool {
        self.dry_run && (self.restricted_receiver || self.rsync_creation)
    }

    /// One file left after scanning an existing tree. Below two minimum
    /// shares, another login cannot steal work. The first two workers
    /// can normally share the control login, so give both a share of a
    /// whole download once it exceeds one minimum. Return the initial
    /// count and whether it reflects two reserved shares of this file.
    fn ssh_update_workers(
        &self,
        sched: &Sched,
        limit: usize,
        size: u64,
        may_resume_upload: bool,
    ) -> (usize, bool) {
        if size <= sched.min_split || (!self.src_remote && size / sched.min_split < 2) {
            sched.defer_spare_until_ranges();
            return (limit.min(1), false);
        }
        if limit < 2 || size / sched.min_split >= 3 {
            return (limit, false);
        }
        if !self.src_remote {
            // Prepare can find a partial beside a missing target. Reserve
            // two ordinary ranges only if the first worker's look-ahead
            // could leave too little for the other to steal. With more
            // room, stealing can better balance the bytes left to send.
            if may_resume_upload
                && size - 2 * sched.min_split < comparing::START_AHEAD
                && self
                    .capacity
                    .get()
                    .is_some_and(|&capacity| self.ssh_channels.can_lend_control(size, capacity))
            {
                // Use the cost limits of a fresh upload. Both workers
                // have ordinary, reconnectable channels.
                sched.reserve_initial_ranges(2);
                return (2, true);
            }
            return (limit, false);
        }
        if size <= MAX_PATCH_FILE_BYTES {
            self.ssh_channels.split_download.store(true, Relaxed);
        } else {
            // A comparison can claim a whole window before the second
            // worker wakes, leaving too little for an ordinary steal.
            sched.reserve_initial_ranges(2);
        }
        (2, true)
    }

    /// Called for the main file in a fresh automatic SSH plan.
    /// A patch cannot share the file. On a long control round trip,
    /// use the workers already starting for it. The timing includes
    /// receiver processing but excludes the login.
    fn reserve_ssh_ranges(&self, sched: &Sched, workers: usize, size: u64) {
        sched.reserve_initial_ranges(workers);
        if workers > 1
            && !self.src_remote
            && size <= MAX_PATCH_FILE_BYTES
            && (self.ssh_channels.shares_upload_control() || self.ssh_channels.delayed())
        {
            self.ssh_channels.split_new_upload.store(true, Relaxed);
        }
    }

    /// Whether to compare files with the existing entries they replace and
    /// reuse their matching blocks. The default strategy does so whenever a
    /// syq endpoint is remote, whatever a file's size, as rsync does: a file
    /// that grew or shrank keeps the blocks before its change.
    pub(crate) fn reuses_blocks(&self) -> bool {
        self.transfer_strategy
            .reuse_destination_blocks(self.same_host)
    }

    fn display_source(&self, path: &[u8]) -> String {
        display_source_at(
            self.source_host.as_deref(),
            self.source_base.as_deref(),
            path,
        )
    }

    fn quick_match_reason(&self) -> &'static str {
        if self.size_only {
            "size matched"
        } else {
            "size and mtime matched"
        }
    }

    /// Whether a destination whose size and modification time match its
    /// source counts as unchanged. --compare hash and --hash-or-copy both stop
    /// trusting them.
    fn trusts_size_and_time(&self) -> bool {
        !self.checksum && !self.hash_or_copy
    }

    /// Whether a file at `path` whose size and time match the source's is
    /// kept without being read. A copy still reads one the mapping gives an
    /// expected hash for.
    fn keeps_matching_file(&self, path: &[u8]) -> bool {
        self.trusts_size_and_time() && (self.dry_run || self.expected_for(path).is_none())
    }

    /// Whether a dry run compares an existing file of the same size to
    /// learn whether the copy would change it, because the copy would
    /// compare it too.
    fn previews_by_comparing(&self) -> bool {
        self.checksum
            || self.protects_existing_contents()
            || (self.hash_or_copy && self.reuses_blocks())
    }

    /// Whether copying `source` over `existing` certainly changes the
    /// directory holding it: a new entry, another type or size, or one the
    /// copy rewrites without first comparing contents. A file the copy
    /// compares may turn out unchanged; a preview that finds it changed names
    /// the directory then, and a failed write carries the hint itself.
    pub(super) fn changes_directory_certainly(
        &self,
        source: &Entry,
        existing: Option<&Entry>,
    ) -> bool {
        existing.is_none_or(|existing| {
            existing.kind != Kind::File
                || existing.size != source.size
                || !(self.previews_by_comparing() || self.reuses_blocks())
        })
    }

    fn adaptive_ranges(&self) -> bool {
        !self.same_host
            && !self.block_explicit
            && self.tuning.request_size.is_none()
            && self.tuning.comparison_block_size.is_none()
            && self.tuning.pipeline_depth.is_none()
            && self.tuning.split_min_size.is_none()
    }

    fn metadata_for(&self, path: &[u8], source: &impl ScannedFile) -> Meta {
        let mut meta = source.meta();
        if let Some(metadata) = self.mapping_metadata.get(path) {
            metadata.apply(&mut meta);
            if let Some(inode) = &mut meta.inode_metadata {
                inode.resolve_mode(meta.mode);
            }
        }
        meta
    }

    fn flags_for(&self, path: &[u8]) -> u8 {
        self.flags
            | self
                .mapping_metadata
                .get(path)
                .map_or(0, |m| m.apply_flags())
    }

    /// The ownership `path`'s copy selects (`flags::OWNERSHIP`).
    fn ownership_flags(&self, path: &[u8]) -> u8 {
        self.flags_for(path) & flags::OWNERSHIP
    }

    fn matching_flags_for(&self, path: &[u8]) -> u8 {
        self.matching_flags
            | self
                .mapping_metadata
                .get(path)
                .map_or(0, |m| m.apply_flags())
    }

    /// What a copy says of a destination its existing-file policy kept
    /// while it ran (`Worker::kept_by_policy`).
    fn kept_note(&self) -> &'static str {
        if self.existing {
            "replaced or removed during the copy; skipping it"
        } else {
            "appeared during the copy; keeping it"
        }
    }

    fn protects_existing_contents(&self) -> bool {
        matches!(
            self.if_exists,
            Some(crate::cli::IfExists::ErrorIfDifferent | crate::cli::IfExists::Error)
        )
    }

    fn display_target(&self, path: &[u8]) -> String {
        display_at(self.destination_host.as_deref(), path)
    }

    fn display_directory(&self, path: &[u8]) -> String {
        let mut shown = self.display_target(path);
        if !path.ends_with(b"/") {
            shown.push('/');
        }
        shown
    }

    fn file_difference_message(&self, path: &[u8]) -> String {
        format!(
            "destination contents differ: {} (--if-exists=error-if-different)",
            self.display_target(path)
        )
    }

    fn inode_metadata_differs(
        &self,
        path: &[u8],
        source: &impl ScannedFile,
        destination: &impl ScannedFile,
    ) -> bool {
        source.inode_metadata().is_some()
            && self.metadata_for(path, source).inode_metadata.as_deref()
                != destination.inode_metadata()
    }

    /// The same, leaving out the access time, which the receiver restores
    /// in place on any file (`fsops::vouch`).
    fn inode_metadata_differs_besides_atime(
        &self,
        path: &[u8],
        source: &Entry,
        destination: &Entry,
    ) -> bool {
        self.metadata_for(path, source)
            .inode_metadata
            .is_some_and(|metadata| {
                metadata.differs_besides_atime(destination.inode_metadata.as_deref())
            })
    }

    fn metadata_fix_flags(
        &self,
        path: &[u8],
        source: &impl ScannedFile,
        destination: &impl ScannedFile,
    ) -> u8 {
        let source = self.metadata_for(path, source);
        let flags = self.matching_flags_for(path);
        let mut changes = 0;
        if flags & flags::TIMES != 0
            && !self.mtime_matches((source.mtime, source.mtime_nsec), destination.mtime())
        {
            changes |= flags::TIMES;
        }
        if flags & flags::MODE != 0 && source.mode & 0o7777 != destination.mode() & 0o7777 {
            changes |= flags::MODE;
        }
        changes |= source.ownership_changes(flags, destination.uid(), destination.gid());
        if self
            .mapping_metadata
            .get(path)
            .is_some_and(|m| m.mtime.is_some())
            && (source.mtime, source.mtime_nsec) != destination.mtime()
        {
            changes |= flags::TIMES;
        }
        changes
    }

    fn metadata_matches(
        &self,
        path: &[u8],
        source: &impl ScannedFile,
        destination: &impl ScannedFile,
    ) -> bool {
        // An earlier copy may have assigned this destination timestamp. Even
        // if the source now happens to match it, it is not content evidence.
        destination.kind() == Kind::File
            && destination.size() == source.size()
            && (self.size_only
                || (self
                    .mapping_metadata
                    .get(path)
                    .is_none_or(|m| m.mtime.is_none())
                    && self.flags & flags::TIMES != 0
                    && self.mtime_matches(source.mtime(), destination.mtime())))
    }

    /// Whether the source file found as `before` has changed, now `now`.
    ///
    /// A move goes on to remove the file, so what was read has to be the file's
    /// own contents. Another one can stand in for it for a while, and be just as
    /// large and old. That one has another inode number. If the file is back by
    /// now, its change time tells, because renaming it gives it a new one. So
    /// does making or removing another link of it. Then the same file has
    /// another number of them, which is no reason to read it again.
    ///
    /// This misses what stands in for a file just while that is read and also
    /// gets another link or loses one. It misses a directory that stands in for
    /// the file's own, since renaming that changes nothing about the files in
    /// it. And it misses more on filesystems that have no such numbers and times
    /// of their own, such as SSHFS. exFAT has neither: a file there that Linux
    /// numbers anew gets its modification time for its change time as well.
    fn source_changed(&self, before: &impl ScannedFile, now: Option<&Entry>) -> bool {
        let (dev, ino, changed, changed_nsec) = before.identity();
        let another = |now: &Entry| {
            let same_number = (now.dev, now.ino) == (dev, ino);
            let relinked = same_number && now.nlink != before.nlink();
            let changed_now = (now.ctime, now.ctime_nsec);
            let renumbered = !same_number && now.dev == dev && self.is_card(dev);
            let made_up = renumbered && changed_now == (now.mtime, now.mtime_nsec);
            let renamed = changed_now != (changed, changed_nsec) && !relinked && !made_up;
            renamed || (!same_number && self.numbers_files(dev))
        };
        source_changed(before, now) || (self.moving && now.is_some_and(another))
    }

    /// Whether another inode number is another file on `device`. Elsewhere, as on
    /// a FAT memory card, a file that is not in use can get a new one.
    fn numbers_files(&self, device: u64) -> bool {
        self.numbered_devices
            .get()
            .is_some_and(|devices| devices.contains(&device))
    }

    /// Whether `device` is a FAT or exFAT card, where a file can get another inode
    /// number.
    fn is_card(&self, device: u64) -> bool {
        self.cards
            .get()
            .is_some_and(|devices| devices.contains(&device))
    }

    pub(crate) fn two_second_mtimes(&self) -> bool {
        self.two_second_mtimes.load(Relaxed)
    }

    pub(crate) fn symlink_times(&self) -> bool {
        self.symlink_times.load(Relaxed)
    }

    /// Whether a destination modification time records the source's, at the
    /// precision the destination keeps: whole seconds and the significant
    /// fraction digits the destination shows, or on FAT, which keeps
    /// two-second steps, within a second either way (as rsync's
    /// `--modify-window=1`).
    pub(crate) fn mtime_matches(&self, source: (i64, u32), destination: (i64, u32)) -> bool {
        if self.two_second_mtimes() {
            return two_second_mtime_matches(source.0, destination.0);
        }
        source.0 == destination.0
            && (!self.precise_mtime || destination_fraction_matches(source.1, destination.1))
    }

    fn expected_for(&self, path: &[u8]) -> Option<&crate::hashing::Digest> {
        self.mapping_expected_hashes.get(path)
    }
    fn group_expected(
        &self,
        job: &crate::sched::FileJobData,
    ) -> Option<&crate::hashing::ExpectedHashes> {
        if !self.hardlinks {
            return None;
        }
        self.hardlink_expected_hashes.get()?.get(job.rel_bytes())
    }

    fn expected_hashes_for(
        &self,
        job: &crate::sched::FileJobData,
    ) -> Option<crate::hashing::ExpectedHashes> {
        self.group_expected(job)
            .cloned()
            .or_else(|| self.expected_for(job.rel_bytes()).cloned().map(Into::into))
    }

    fn has_expected_for(&self, job: &crate::sched::FileJobData) -> bool {
        self.group_expected(job).is_some() || self.expected_for(job.rel_bytes()).is_some()
    }

    fn copy_policy(&self, bandwidth_limited: bool) -> crate::copy_policy::CopyPolicy {
        crate::copy_policy::CopyPolicy {
            same_host: self.same_host,
            force_ranges: self.tuning.force_ranges(),
            bandwidth_limited,
            receiver_copy_disabled: !cfg!(any(target_os = "linux", target_os = "macos"))
                || !self.local_copy_fd_budget
                || self.dry_run
                || self.restricted_receiver
                || (cfg!(target_os = "macos") && self.inplace),
        }
    }
}

fn print_benchmark_observations(opts: &Opts) {
    if let Some(benchmark) = &opts.benchmark {
        crate::output::diagnostic!(
            "syq: tuning observed: {}",
            serde_json::to_string(&*benchmark.lock().unwrap())
                .expect("benchmark counters serialize")
        );
    }
}

/// How far a command shares its SSH connection. The default is within the
/// command.
#[derive(Default)]
struct Sharing {
    /// An `--rsh` command's own ssh options.
    ssh: Option<crate::persistence::SshOptions>,
    /// With persistence on, the connection stays open.
    persist: bool,
    /// Otherwise, the login may go on to the next command.
    keep: bool,
}

pub fn endpoint(loc: &Location, args: &Args) -> Result<Endpoint> {
    if let Some(host) = loc
        .host
        .as_ref()
        .filter(|_| !args.route.file_paths.is_empty())
    {
        let (_, client) = args
            .route
            .file_paths
            .iter()
            .find(|(peer, _)| &peer.host == host && peer.port == loc.port && peer.user == loc.user)
            .context("no data path for this filesystem endpoint")?;
        return Ok(Endpoint::Remote(RemoteSpec {
            file_path: Some(client.clone()),
            restricted_grant: args.receiver.restricted_grant.clone(),
            quiet: args.quiet,
            read_ahead: args
                .transfer
                .tuning_options
                .unwrap_or_default()
                .pipeline_depth(),
            ..RemoteSpec::new(loc.user.clone(), host.clone(), loc.port, vec!["ssh".into()])
        }));
    }
    if let Some(spec) = crate::destination::account_copy::operation(loc, args)? {
        return Ok(Endpoint::Remote(spec));
    }
    Ok(match &loc.host {
        None => Endpoint::local(),
        Some(h) => {
            // A receiving machine's files come over the route it approved.
            let named_source = args
                .receiver
                .named_source
                .clone()
                .filter(|_| h.starts_with('@'));
            // So do the sources of a copy a receiving machine approved for
            // their server's enrolled receiver: this copy's destination is
            // local, so every remote endpoint is the source.
            let restricted_grant = named_source
                .clone()
                .or_else(|| args.receiver.restricted_grant.clone())
                .or_else(|| args.receiver.source_directive.clone());
            let mut rsh = parse_rsh(&args.rsh)?;
            ensure_port_reaches_ssh(loc.port, &rsh)?;
            // An --rsh ssh command shares and persists connections like the
            // default ssh, keyed by its options with relative file paths made
            // absolute. A remote-to-remote coordinator's shell was chosen for
            // it by the invoking machine and never persists a login on the
            // server. An enrolled receiver's connections log in with the
            // copy's entry key, and share a connection as a copy without
            // persistence does: one of the copy's own, which ends with it. The
            // same goes for whether the login may go on to the next command,
            // except that a coordinator on a server never leaves one there.
            let named = crate::destination::is_named(&restricted_grant);
            let sharing = match &args.rsh {
                _ if restricted_grant.is_some() && !named => {
                    crate::conn::shareable_ssh_options(&rsh).map(|_| Sharing::default())
                }
                None => Some(Sharing {
                    ssh: None,
                    persist: true,
                    keep: !args.route.delegated,
                }),
                Some(_) if args.route.delegated || restricted_grant.is_some() => None,
                Some(_) => crate::conn::shareable_ssh_options(&rsh).map(|sharing| {
                    let ssh = if sharing.options.is_empty() {
                        None
                    } else {
                        let directory = std::env::current_dir().ok();
                        let options = crate::conn::persistent_ssh_options(
                            sharing.options,
                            directory.as_deref(),
                        );
                        if options.is_none() {
                            // A relative path or command directory that cannot
                            // be recorded cannot be keyed safely; share only
                            // within this run.
                            return Sharing::default();
                        }
                        options
                    };
                    Sharing {
                        ssh,
                        persist: sharing.persist,
                        keep: sharing.keep,
                    }
                }),
            };
            let ssh_multiplexer = match sharing.filter(|_| named_source.is_none()) {
                None => None,
                // A receiving machine's route keeps a private connection for
                // this run.
                Some(_) if named => Some(Arc::new(SshMultiplexer::new()?)),
                Some(Sharing { ssh, persist, keep }) => {
                    // Connection sharing and persistence only save logins. When
                    // their local state cannot be used, connect without them. An
                    // explicit --pscope is a command-line argument, so a bad one
                    // stays an error.
                    let persistent = if persist {
                        crate::persistence::scope_for_implicit_ssh(args.pscope.as_deref()).and_then(
                            |scope| {
                                scope
                                    .map(|scope| {
                                        SshMultiplexer::persistent(
                                            &scope,
                                            loc.user.as_deref(),
                                            h,
                                            loc.port,
                                            ssh.as_ref(),
                                        )
                                    })
                                    .transpose()
                            },
                        )
                    } else {
                        Ok(None)
                    };
                    let persistent = match persistent {
                        Ok(persistent) => persistent,
                        Err(error) if args.pscope.is_some() => return Err(error),
                        Err(error) => {
                            crate::output::diagnostic!(
                                "syq: warning: cannot use persistent SSH connections ({error:#}); continuing without persistence"
                            );
                            None
                        }
                    };
                    let handing_on = || {
                        // Debug output would go on after the command.
                        let ends = crate::output::debug()
                            || crate::process::signals::operation_may_leave_its_login();
                        let multiplexer = (keep && !ends)
                            .then(|| SshMultiplexer::handing_on().ok())
                            .flatten()?;
                        // Such a login does not run in this directory. A script around
                        // ssh gets none, and may change the directory itself.
                        if let Ok(directory) = std::env::current_dir() {
                            let options = crate::conn::absolute_ssh_files(&rsh[1..], &directory);
                            if options != rsh[1..]
                                && crate::ssh_connect::is_openssh(rsh[0].as_ref())
                            {
                                rsh.splice(1.., options);
                            }
                        }
                        Some(multiplexer)
                    };
                    match persistent.or_else(handing_on) {
                        Some(multiplexer) => Some(multiplexer),
                        None => SshMultiplexer::new()
                            .inspect_err(|error| {
                                crate::output::diagnostic!(
                                    "syq: warning: cannot share SSH connections ({error:#}); each SSH session logs in separately"
                                );
                            })
                            .ok(),
                    }
                    .map(Arc::new)
                }
            };
            Endpoint::Remote(RemoteSpec {
                syq_path: args.syq_path.clone(),
                bootstrap_helper: restricted_grant.is_none()
                    && args.syq_path.is_none()
                    && !args.no_bootstrap,
                restricted_grant,
                ssh_multiplexer,
                connections: Default::default(),
                no_udp_option: (!args.no_udp)
                    .then(|| interface_option(args, "--no-udp", "--syq-no-udp")),
                quiet: args.quiet,
                receiver_host: args
                    .receiver
                    .host
                    .as_ref()
                    .filter(|(dialed, _)| dialed == h)
                    .map(|(_, receiver)| std::sync::Arc::new(receiver.clone())),
                read_ahead: args
                    .transfer
                    .tuning_options
                    .unwrap_or_default()
                    .pipeline_depth(),
                ..RemoteSpec::new(loc.user.clone(), h.clone(), loc.port, rsh)
            })
        }
    })
}

/// Other remote shells have no option for it.
pub(crate) fn ensure_port_reaches_ssh(port: Option<u16>, rsh: &[String]) -> Result<()> {
    anyhow::ensure!(
        port.is_none() || rsh[0].ends_with("ssh"),
        "an explicit endpoint SSH port requires the default ssh or an --rsh command whose executable is ssh"
    );
    Ok(())
}

/// Rsync's `--insecure-links` is local only: it is never sent to the remote
/// side of a transfer, so a remote endpoint keeps the default trusted-owner
/// policy and the confined source paths even when the operator passed the
/// flag here. Rsync mode never places the coordinator remotely, so "this
/// machine" is the one the operator invoked syq on.
fn rsync_insecure_links(args: &Args, endpoint_is_local: bool) -> bool {
    args.native.interface == Interface::Rsync && args.insecure_links && endpoint_is_local
}

fn source_operator_symlink_policy(args: &Args, source_is_local: bool) -> OperatorSymlinkPolicy {
    if args.native.interface == Interface::Rsync {
        rsync_operator_symlink_policy(rsync_insecure_links(args, source_is_local))
    } else if args.follows_native_source_paths() {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    }
}

fn destination_operator_symlink_policy(
    args: &Args,
    destination_is_local: bool,
) -> OperatorSymlinkPolicy {
    if args.native.interface == Interface::Rsync {
        rsync_operator_symlink_policy(rsync_insecure_links(args, destination_is_local))
    } else if args.follows_native_destination_paths() {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    }
}

/// Whether a copy passes over the files that have the size of their source, and its
/// time if that counts, as they have after a copy.
fn passes_over_unchanged(opts: &Opts) -> bool {
    opts.trusts_size_and_time()
        && (opts.size_only || opts.flags & flags::TIMES != 0)
        && opts.expressions.update.is_none()
}

/// Which files that are there already a copy replaces, if that takes no plan.
fn replace_rule(args: &Args, opts: &Opts) -> Option<ReplaceRule> {
    rule_but_for_conditions(args, opts).filter(|_| opts.expressions.update.is_none())
}

/// The same, but `--copy-if` can keep some of them.
fn rule_but_for_conditions(args: &Args, opts: &Opts) -> Option<ReplaceRule> {
    use crate::cli::IfExists;
    let refuses = matches!(
        args.copy_policy.if_exists,
        Some(IfExists::Error | IfExists::ErrorIfDifferent)
    );
    let takes_a_plan = refuses
        || opts.dry_run
        || opts.size_only
        || opts.hash_or_copy
        || opts.tuning.force_ranges();
    (!takes_a_plan).then(|| ReplaceRule {
        trusts_time: opts.trusts_size_and_time() && opts.flags & flags::TIMES != 0,
        precise_mtime: opts.precise_mtime,
        keeps_newer: opts.update,
        keeps_all: opts.ignore_existing,
        in_place: opts.inplace_update,
        new_in_place: opts.inplace,
    })
}

/// Open a control connection. It bypasses the data-connection connect
/// limiter: the scan, and therefore every worker, waits on it.
fn open_control_connection(ep: &Endpoint, args: &Args) -> Result<Box<dyn Conn>> {
    match ep {
        Endpoint::Local { .. } => ep.connect_control(args.compress),
        Endpoint::Remote(spec) => spec
            .connect(args.compress)
            .map(|c| Box::new(c) as Box<dyn Conn>),
    }
}

pub fn connect_ctl(ep: &Endpoint, args: &Args) -> Result<Box<dyn Conn>> {
    configured_control(ep, args, Request::ConfigureHashing(args.hashing))
}

fn transfer_hashing(ep: &Endpoint, args: &Args) -> Request {
    if args.transfer.connections_default && ep.is_remote() {
        Request::ConfigureTransferHashing(args.hashing)
    } else {
        Request::ConfigureHashing(args.hashing)
    }
}

fn copy_control(ep: &Endpoint, args: &Args) -> Result<Box<dyn Conn>> {
    configured_control(ep, args, transfer_hashing(ep, args))
}

fn configured_control(ep: &Endpoint, args: &Args, hashing: Request) -> Result<Box<dyn Conn>> {
    let mut connection = open_control_connection(ep, args)?;
    // Consume this acknowledgment (and any resource estimate) with the
    // next reply to save a round trip.
    connection.send_expecting_ok(hashing, "configure hashing")?;
    configure_preservation(
        &mut *connection,
        crate::inode_metadata::Selection {
            acls: args.acls,
            xattrs: args.xattrs,
            atimes: args.atimes > 0,
            crtimes: args.crtimes,
            open_noatime: args.open_noatime || args.atimes > 1,
        },
        args.sparse,
        false,
        args.native.interface == Interface::Rsync,
        (false, false, false),
    )?;
    Ok(connection)
}

fn configure_preservation(
    connection: &mut dyn Conn,
    selection: crate::inode_metadata::Selection,
    sparse: bool,
    destination: bool,
    follows_rsync: bool,
    (own_links, skips_unmet_conditions, unchecked_keep): (bool, bool, bool),
) -> Result<()> {
    if selection.any()
        || selection.open_noatime
        || sparse
        || follows_rsync
        || own_links
        || skips_unmet_conditions
        || unchecked_keep
    {
        connection.send_expecting_ok(
            Request::ConfigurePreservation {
                selection,
                sparse,
                destination,
                follows_rsync,
                own_links,
                skips_unmet_conditions,
                unchecked_keep,
            },
            "configure inode metadata preservation",
        )?;
    }
    Ok(())
}

/// Who lists a small-copy file the receiver kept, when keeping it failed:
/// a restricted receiver lists the metadata change it attempted
/// (`SmallCopyFileResult::repair`), and the coordinator lists any other
/// failure.
fn kept_small_file_listing(
    result: &crate::proto::SmallCopyFileResult,
) -> crate::results::ReceiverListing {
    if result.repair.is_some() {
        crate::results::ReceiverListing::Listed
    } else {
        crate::results::ReceiverListing::Unlisted
    }
}

fn configure_hashing(connection: &mut dyn Conn, policy: crate::hashing::HashPolicy) -> Result<()> {
    ok(
        connection.call(Request::ConfigureHashing(policy))?,
        "configure hashing",
    )?;
    Ok(())
}

struct DestinationRoot<'a> {
    path: &'a [u8],
    existed: bool,
    is_container: bool,
    entry_is_dir: bool,
    exact: bool,
}

struct SourceMapping<'a> {
    /// What it was registered as.
    kind: Kind,
    follow_root: bool,
    contents: bool,
    selection: SourceSelection,
    sub: &'a [u8],
}

/// Whether a selected root is a symlink named as a plain source. Such a
/// source is refused rather than copied as a link: people who name a link
/// usually mean what it points to. `--src-non-dir` selects the link itself.
pub(crate) fn refuses_named_symlink(selection: SourceSelection, kind: Kind) -> bool {
    selection == SourceSelection::NamedNoFollow && kind == Kind::Symlink
}

/// The error for named sources that are symlinks, listing them all. `sources`
/// counts every named source: several suggest a shell glob, for which
/// `--srcs-in` is the usual alternative.
pub(crate) fn named_symlink_sources_error(links: &[&[u8]], sources: usize) -> anyhow::Error {
    const SHOWN: usize = 10;
    let mut message = match links {
        [link] => {
            let (name, hint) = match shell_word(link) {
                Some(name) => {
                    let separator = if link.starts_with(b"-") { "=" } else { " " };
                    let hint = format!("--src-non-dir{separator}{name}");
                    (name, hint)
                }
                None => (
                    crate::approval_command::quote_arg(link),
                    "name it with --src-non-dir".into(),
                ),
            };
            format!("source {name} is a symlink; pass --follow-src to copy what it points to, or {hint} to copy the link itself")
        }
        [] => unreachable!("a named symlink error names at least one source"),
        _ => {
            let mut names: Vec<_> = links
                .iter()
                .take(SHOWN)
                .map(|link| {
                    shell_word(link).unwrap_or_else(|| crate::approval_command::quote_arg(link))
                })
                .collect();
            if links.len() > SHOWN {
                names.push(format!("{} more", links.len() - SHOWN));
            }
            let last = names.pop().unwrap();
            format!(
                "sources {} and {last} are symlinks; pass --follow-src to copy what they point to, or name each with --src-non-dir to copy the links themselves",
                names.join(", ")
            )
        }
    };
    if sources > 1 {
        message.push_str(
            "; for a glob, --srcs-in DIR copies the directory's contents and keeps links as links",
        );
    }
    CopyProblem::Usage(message).into()
}

/// A literal shell word only when it can pass through a terminal unchanged.
/// Quote punctuation such as braces and '!' even in interactive shells.
pub(crate) fn shell_word(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.chars().any(crate::output::terminal_control) {
        return None;
    }
    if !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-:@+,".contains(&b))
    {
        Some(text.to_owned())
    } else {
        Some(format!("'{}'", text.replace('\'', "'\\''")))
    }
}

/// Check a selected root against its selector.
pub(crate) fn validate_native_source_type(
    path: &[u8],
    selection: SourceSelection,
    kind: Kind,
) -> Result<()> {
    let message = match selection {
        _ if refuses_named_symlink(selection, kind) => {
            return Err(named_symlink_sources_error(&[path], 1))
        }
        SourceSelection::Contents | SourceSelection::Directory if kind == Kind::Symlink => format!(
            "selector {} is a symlink; pass --follow-src (or --follow) to resolve source symlinks",
            display(path)
        ),
        SourceSelection::Contents if kind != Kind::Dir => {
            format!("contents selector {} is not a directory", display(path))
        }
        SourceSelection::Directory if kind != Kind::Dir => {
            format!("--src-dir selector {} is not a directory", display(path))
        }
        SourceSelection::File if kind == Kind::Dir => {
            format!("--src-non-dir selector {} is a directory", display(path))
        }
        SourceSelection::Rsync
        | SourceSelection::Named
        | SourceSelection::NamedNoFollow
        | SourceSelection::File
        | SourceSelection::Directory
        | SourceSelection::Contents => return Ok(()),
    };
    Err(CopyProblem::Usage(message).into())
}

/// The mode a file at `rel` is published with: a mapping's explicit mode, or
/// the source's. Without -p the source's only proposes the mode the
/// receiver chooses (see `flags::RECEIVER_MODE`).
fn file_mode(opts: &Opts, rel: &[u8], entry: &impl ScannedFile) -> u32 {
    opts.mapping_metadata
        .get(rel)
        .and_then(|metadata| metadata.mode)
        .unwrap_or(entry.mode())
        & 0o7777
}

/// Outcome of the bounded small push attempted before the ordinary engine
/// starts its destination preflight.
enum SmallCopy {
    /// The copy completed on the control connection and the run is settled.
    Done(i32),
    /// Not applicable, not fresh, or refused by the receiver. No file was
    /// written and the control session is untouched, so the ordinary engine
    /// continues on the same connections and reports any error itself.
    Declined,
    /// Preparation ran but nothing was published: reading the sources failed,
    /// the requested files would take too long at the bandwidth cap, or the
    /// payload or its staging failed. An ordinary destination's session now
    /// holds the destination root, so the engine continues on a fresh control
    /// session; a restricted destination's preparation installed nothing, so
    /// its copy continues on the same one. The engine reports any failure.
    /// It must write into the same directory, whose device and inode this is.
    Reconnect(Option<(u64, u64)>),
}

struct SmallCopySources {
    roots: Vec<RegisteredSourceRoot>,
    entries: Option<Vec<Entry>>,
    claim_workers: usize,
}

type SourceControl = (Box<dyn Conn>, Option<SmallCopySources>);

pub(crate) struct PreparedSource {
    endpoint: Endpoint,
    control: Mutex<Option<Result<SourceControl>>>,
}

impl std::fmt::Debug for PreparedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSource").finish_non_exhaustive()
    }
}

fn connect_source(
    endpoint: &Endpoint,
    args: &Args,
    progress: Option<&Progress>,
    sources: Option<&[Location]>,
    source_shared_workers: usize,
    copy_local_claim_workers: usize,
    remote_source_handoff_workers: usize,
) -> Result<SourceControl> {
    let setup = progress.map(|p| p.clock.setup.begin());
    let connection = copy_control(endpoint, args);
    if let Some(setup) = setup {
        setup.exclude(real_remote_spec(endpoint).and_then(|s| s.diagnostics().helper_installation));
    }
    let mut connection = connection?;
    let sources = if let Some(sources) = sources {
        let _planning = progress.map(|p| p.clock.planning.begin());
        let claim_workers = admitted_clone_claim_workers(
            sources.len(),
            source_shared_workers,
            copy_local_claim_workers,
        );
        let roots = register_source_roots(
            &mut *connection,
            sources,
            args,
            source_shared_workers,
            claim_workers
                .checked_add(remote_source_handoff_workers)
                .context("source worker count overflow")?,
        )?;
        let mut entries = Vec::with_capacity(sources.len());
        let entries =
            stat_registered_sources(&mut *connection, sources, &roots, args, |_, entry| {
                entries.push(entry?.context("source is missing")?);
                Ok(())
            })
            .ok()
            .map(|()| entries);
        Some(SmallCopySources {
            roots,
            entries,
            claim_workers,
        })
    } else {
        None
    };
    Ok((connection, sources))
}

/// Reuse the normal small-copy source work while authorization opens SSH.
/// Nothing consumes stdin or creates results before a possible exec handoff.
pub(crate) fn connect_for_authorization(
    args: &mut Args,
    spec: &RemoteSpec,
    progress: Option<&Progress>,
) -> Result<crate::conn::RemoteConn> {
    let connect = || {
        let setup = progress.map(|p| p.clock.setup.begin());
        let connection = spec.connect_for_authorization(args.compress);
        let installation = spec.diagnostics().helper_installation;
        if let Some(setup) = setup {
            setup.exclude(installation);
        }
        if let (Some(progress), Some(installation)) = (progress, installation) {
            progress.clock.helper_install.record(installation);
        }
        connection
    };
    let (dst, sources) = args
        .native
        .locations
        .split_last()
        .context("copy endpoints missing")?;
    let sources = distinct_native_sources(sources);
    let source_endpoint = endpoint(&sources[0], args)?;
    if args.has_pending_ignore_inputs()
        || !small_copy_eligible(
            args,
            &sources,
            dst,
            &source_endpoint,
            &Endpoint::Remote(spec.clone()),
        )
    {
        return connect();
    }
    let shared_workers = if args.transfer.connections_default {
        0
    } else {
        args.transfer.connections
    };
    let (connection, source) = std::thread::scope(|scope| {
        let source = scope.spawn(|| {
            // A local-to-remote copy needs neither foreign clone claims nor
            // source descriptors handed to remote worker processes.
            connect_source(
                &source_endpoint,
                args,
                progress,
                Some(&sources),
                shared_workers,
                0,
                0,
            )
        });
        let connection = connect();
        let source = source
            .join()
            .map_err(|_| anyhow::anyhow!("connect thread panicked"))
            .and_then(|source| source);
        (connection, source)
    });
    let connection = connection?;
    // Keep source errors for normal transfer preflight. A failed SSH attempt
    // discards this work before selecting or execing a receiving helper.
    args.route.prepared_source = Some(Arc::new(PreparedSource {
        endpoint: source_endpoint,
        control: Mutex::new(Some(source)),
    }));
    Ok(connection)
}

pub(crate) fn distinct_native_sources(sources: &[Location]) -> Vec<Location> {
    let mut seen = std::collections::HashSet::new();
    sources
        .iter()
        .filter(|source| seen.insert((source.path.clone(), source.selection)))
        .cloned()
        .collect()
}

/// Foreign source claims that macOS cloning may reserve. Cloning is optional:
/// when its claims do not fit, return 0 so the copy keeps its normal worker
/// budget and byte-copies on every filesystem, including APFS. Registration
/// still rejects a budget that cannot accommodate the ordinary copy itself.
///
/// The source is in this process, so this uses registration's admission
/// check. Call it after the source control connection is open, as
/// registration is: an earlier count misses that connection's descriptors
/// and can admit claims that registration then rejects.
fn admitted_clone_claim_workers(
    root_count: usize,
    shared_workers: usize,
    claim_workers: usize,
) -> usize {
    if !cfg!(target_os = "macos")
        || claim_workers == 0
        || crate::fsops::require_source_descriptor_capacity(
            root_count,
            shared_workers,
            claim_workers,
            0,
        )
        .is_ok()
    {
        return claim_workers;
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: macOS cloning disabled: source descriptor budget leaves no room for clone claims"
        );
    }
    0
}

/// Whether a native push of local files to a remote directory may try the
/// small copy over the control connection. Options absent from its bounded
/// protocol stay with the ordinary engine.
fn small_copy_eligible(
    args: &Args,
    srcs: &[Location],
    dst: &Location,
    src_ep: &Endpoint,
    dst_ep: &Endpoint,
) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_DISABLE_SMALL_COPY").is_some() {
        return false;
    }
    args.native.interface == Interface::NativeCp
        && !args.transfer.tuning_options.unwrap_or_default().force_ranges()
        && !args.transfer.tuning_options.unwrap_or_default().batch_override()
        && matches!(args.native.placement, Placement::Into | Placement::As)
        && args.native.target_existence == Existence::Any
        && dst.is_remote()
        && dst_ep.is_remote()
        && !src_ep.is_remote()
        && !srcs.iter().any(Location::is_remote)
        && !args.dry_run
        // The directory it writes into may need widening.
        && args.widen_dirs != WidenDirs::All
        && !args.inplace
        && !args.acls
        && !args.xattrs
        && args.atimes == 0
        && !args.crtimes
        && !args.open_noatime
        && !args.sparse
        && !args.hardlinks
        && !args.copy_policy.snapshots.enabled()
        && !args.delete
        && !args.update
        && !args.checksum
        && !args.hash_or_copy
        && args.copy_policy.compare != crate::cli::CopyCompare::Size
        && !args.ignore_existing
        && !args.existing
        && args.files_from.is_none()
        && args.mapping.input.is_none()
        && args.selection.ignore_lines.is_empty()
        && args.max_size.is_none()
        && args.min_size.is_none()
        && !args.follows_native_destination_paths()
        && !srcs.is_empty()
        && srcs.len() <= SMALL_COPY_MAX_FILES
        && srcs.iter().all(|source| !source.copies_contents())
        && (args.native.placement == Placement::Into || srcs.len() == 1)
        && clean_root(&dst.path) != b"~"
}

/// Under a bandwidth cap, a small copy whose requested files would take longer
/// than this at the cap goes to the ordinary engine instead. The shortcut
/// sends every file that fails the receiver's quick check, even an existing
/// file whose contents already match, and shows no progress until it
/// publishes. The ordinary engine compares such files before sending them and
/// reports progress as it goes. What the shortcut saves is the engine's worker
/// setup, a few round trips, which matters less as the payload's time at the
/// cap grows. A second bounds what matching files with newer modification
/// times can cost, and is how often `--results` records progress.
const CAPPED_SMALL_COPY_SECONDS: u64 = 1;

fn small_blocks(
    response: Response,
    counts: std::ops::RangeInclusive<usize>,
) -> Result<Vec<std::result::Result<SmallBlock, WireError>>> {
    match ok(response, "read small batch")? {
        Response::SmallBlocks(blocks) if counts.contains(&blocks.len()) => Ok(blocks),
        other => bail!("unexpected response {other:?}"),
    }
}

/// The most that an offered small copy sends with its files' contents. It
/// fits in the ten packets that TCP sends before it waits for a first reply,
/// so an offer whose files turn out not to be needed takes no more round trips.
const OFFER_WITH_CONTENTS_BYTES: u64 = 13 << 10;

/// About what the offer says of each file besides its path. The rest of the
/// offer, besides its two paths, takes about twice that.
const OFFERED_FILE_BYTES: u64 = 128;

/// Offer source metadata during receiver configuration, then read and send
/// only requested payloads, or offer very small files with their contents.
/// The same control session retains the destination and publishes through the
/// ordinary staged path, without data workers.
#[allow(clippy::too_many_arguments)]
fn attempt_small_copy(
    args: &Args,
    opts: &Opts,
    srcs: &[Location],
    dst: &Location,
    src_ep: &Endpoint,
    dst_ep: &Endpoint,
    dst_ctl: &mut dyn Conn,
    roots: &[RegisteredSourceRoot],
    source_entries: Option<Vec<Entry>>,
    pacing: Option<(
        Arc<crate::bwlimit::transport::Budget>,
        std::sync::Weak<Sched>,
    )>,
    progress: &Progress,
    t0: std::time::Instant,
) -> Result<SmallCopy> {
    let mut planning = Some(progress.clock.planning.begin());
    // A source named like a syq sidecar gets the engine's warning.
    if srcs
        .iter()
        .any(|source| is_partial_name(OsStr::from_bytes(&source.basename())))
    {
        return Ok(SmallCopy::Declined);
    }
    let Some(source_entries) = source_entries else {
        return Ok(SmallCopy::Declined);
    };
    let mut entries = Vec::with_capacity(srcs.len());
    let mut selected_sources = Vec::new();
    let mut skipped = Vec::new();
    let mut selected_roots = Vec::new();
    let mut total = 0u64;
    for ((source, root), entry) in srcs.iter().zip(roots).zip(source_entries) {
        if entry.kind != Kind::File
            || validate_native_source_type(&source.path, source.selection, entry.kind).is_err()
        {
            return Ok(SmallCopy::Declined);
        }
        let source_file = crate::expression::file_from_entry(&entry);
        let source_path = crate::expression::source_path(&source.path, b"");
        let destination_path = if args.native.placement == Placement::As {
            dst.basename()
        } else {
            source.basename()
        };
        let selected = opts.expressions.selects(&source_file, source_path)?;
        if !selected
            || opts.expressions.permits_known(
                crate::expression::Facts::Complete(&source_file),
                source_path,
                crate::expression::Facts::Unread,
                &destination_path,
            )? == Some(false)
        {
            if opts.verbose > 0 {
                let reason = if selected { "--copy-if" } else { "--where" };
                skipped.push(format!(
                    "skip {} ({reason})",
                    display_plan_source(source, args)
                ));
            }
            continue;
        }
        // The receiver decides whether an existing destination needs block
        // reuse. New files can use this shortcut at any comparison block size.
        if entry.size > SMALL_COPY_MAX_FILE_BYTES {
            return Ok(SmallCopy::Declined);
        }
        selected_sources.push(source.clone());
        selected_roots.push(root.clone());
        total += entry.size;
        if total > SMALL_COPY_MAX_TOTAL_BYTES {
            return Ok(SmallCopy::Declined);
        }
        entries.push(entry);
    }

    // An empty selection still uses the planner's destination-placement rules.
    if entries.is_empty() {
        return Ok(SmallCopy::Declined);
    }
    let excluded = srcs.len() - selected_sources.len();
    let srcs = selected_sources.as_slice();
    let roots = selected_roots.as_slice();

    // Destination spellings exactly as the planner produces them.
    let operator_dst_root = clean_root(&dst.path);
    let (directory, dst_leaf) = match args.native.placement {
        Placement::Into => (operator_dst_root.clone(), None),
        Placement::As => {
            let Some(leaf) = operator_dst_root
                .rsplit(|byte| *byte == b'/')
                .next()
                .filter(|component| !component.is_empty())
            else {
                return Ok(SmallCopy::Declined);
            };
            (parent_path(&operator_dst_root), Some(leaf.to_vec()))
        }
        Placement::Rsync => return Ok(SmallCopy::Declined),
    };
    let request_prefix = directory.clone();
    let mut targets: Vec<(PathBytes, PathBytes, String)> = Vec::with_capacity(srcs.len());
    for source in srcs {
        let (dst_path, rel_bytes) = if args.native.placement == Placement::Into {
            let name = source.basename();
            (join(&operator_dst_root, &name), name)
        } else {
            (
                join(
                    &directory,
                    dst_leaf.as_ref().expect("exact destination leaf"),
                ),
                Vec::new(),
            )
        };
        if targets.iter().any(|(existing, _, _)| *existing == dst_path) {
            return Ok(SmallCopy::Declined);
        }
        let rel = display(&source.basename());
        targets.push((dst_path, rel_bytes, rel));
    }

    let exceeds_cap = |bytes: u64| {
        pacing.as_ref().is_some_and(|(budget, _)| {
            if args.route.file_paths.is_empty() && args.transfer.nice().is_some() {
                // However long the answers took, it is not faster than it may begin.
                budget.start_gently();
            }
            bytes > budget.rate().saturating_mul(CAPPED_SMALL_COPY_SECONDS)
        })
    };
    // The engine creates a missing directory where it is sure to be needed:
    // for a restricted receiver, for a setting that only it tries, and where
    // the files, none of which can be there, would take too long at the cap.
    let may_create_directory = args.receiver.restricted_grant.is_none()
        && args.tcp_congestion.is_none()
        && !exceeds_cap(total);

    let flags = publication_metadata_flags(opts.flags);
    let files = entries
        .iter()
        .zip(srcs)
        .zip(&targets)
        .map(|((entry, source), (dst_path, _, _))| {
            let mut meta = entry.meta();
            meta.mode = entry.mode & 0o7777;
            SmallCopyFile {
                path: dst_path.clone(),
                size: entry.size,
                expression_source: args.selection.copy_if.as_ref().map(|_| {
                    (
                        crate::expression::file_owned_entry(entry),
                        crate::expression::source_path(&source.path, b"").to_vec(),
                    )
                }),
                meta,
            }
        })
        .collect();
    let mut request = SmallCopyRequest {
        reuse_block_size: opts
            .transfer_strategy
            .reuse_destination_blocks(opts.same_host)
            .then_some(opts.block),
        if_exists: args
            .copy_policy
            .if_exists
            .unwrap_or(crate::cli::IfExists::Update),
        matching_flags: opts.matching_flags,
        hash_policy: opts.hash_policy,
        copy_if: args
            .selection
            .copy_if
            .clone()
            .map(|text| (text, opts.expressions.now)),
        directory,
        create_directory: may_create_directory.then_some(NEW_DIRECTORY_MODE),
        symlink_policy: opts.operator_symlink_policy,
        request_prefix,
        identity: SmallCopyIdentity {
            copy_id: opts.copy_id,
            dst_leaf,
        },
        flags,
        files,
        payloads: Vec::new(),
    };
    if debug() {
        crate::output::diagnostic!(
            "syq: small copy: offering {} files ({} bytes) at {:.2}s",
            srcs.len(),
            total,
            t0.elapsed().as_secs_f64()
        );
    }
    let native_actor = progress
        .observations
        .enabled
        .load(Relaxed)
        .then(|| progress.observations.workers.actor("worker"));
    let _native_work = native_actor
        .as_ref()
        .map(|actor| actor.span(crate::transfer_observations::Stage::Work));
    let mut copying = None;
    let mut source_reader = None;
    // When contents that went out with the offer began to be read.
    let mut sent_since = None;
    // The contents of the `wanted` files, read through the engine's
    // source-worker path, or None if one is no longer as it was listed.
    let read_payloads =
        |reader: &mut dyn Conn, wanted: &[bool]| -> Result<Option<Vec<SmallCopyPayload>>> {
            let reads: Vec<SmallRead> = srcs
                .iter()
                .zip(roots)
                .zip(&entries)
                .zip(wanted)
                .filter(|(_, wanted)| **wanted)
                .map(|(((source, root), entry), _)| SmallRead {
                    path: source.path.clone(),
                    source: Some(root.selection.clone()),
                    attempt: 0,
                    len: entry.size as u32,
                })
                .collect();
            let mut blocks = if reads.is_empty() {
                Vec::new()
            } else {
                let count = reads.len();
                reader.send(Request::ReadSmallBatch(reads))?;
                small_blocks(reader.recv()?, count..=count)?
            }
            .into_iter();
            let mut payloads = Vec::new();
            for (i, entry) in entries.iter().enumerate().filter(|(i, _)| wanted[*i]) {
                let (data, hash) = match blocks.next() {
                    Some(Ok(block))
                        if block.data.len() as u64 == entry.size
                            && !source_changed(entry, block.source.as_ref()) =>
                    {
                        (block.data, block.hash)
                    }
                    _ => return Ok(None),
                };
                payloads.push(SmallCopyPayload {
                    index: i as u32,
                    data,
                    hash,
                });
            }
            Ok(Some(payloads))
        };
    // Contents this small go out with the offer. A source that cannot be read
    // now is offered alone, since the receiver may not need it, and so is one
    // on what may be a network filesystem, where reading files that turn out
    // to be unchanged can take longer than the round trip it saves. `--copy-if`
    // and `--if-exists` can still refuse a file at the receiver, whose contents
    // are then not to be sent. A restricted receiver and a bandwidth cap both
    // settle first what is to be sent, and `--stats` observes the two ends in
    // between.
    let described: u64 = [&request.directory, &request.request_prefix]
        .into_iter()
        .chain(&request.identity.dst_leaf)
        .chain(request.files.iter().map(|file| &file.path))
        .map(|path| path.len() as u64 + OFFERED_FILE_BYTES)
        .sum();
    if total + described <= OFFER_WITH_CONTENTS_BYTES
        && args.selection.copy_if.is_none()
        && matches!(
            args.copy_policy.if_exists,
            None | Some(crate::cli::IfExists::Update)
        )
        && !roots
            .iter()
            .any(|root| may_be_network(root.filesystem.as_ref()))
        && pacing.is_none()
        && native_actor.is_none()
        && args.receiver.restricted_grant.is_none()
    {
        let began = std::time::Instant::now();
        let read = src_ep
            .connect_with_sources(args.compress, roots.to_vec(), true, None)
            .and_then(|mut reader| {
                configure_hashing(&mut *reader, opts.hash_policy)?;
                let payloads = read_payloads(&mut *reader, &vec![true; entries.len()])?;
                Ok(payloads.map(|payloads| (reader, payloads)))
            });
        if let Ok(Some((reader, payloads))) = read {
            #[cfg(debug_assertions)]
            crate::fsops::record_test_event(
                "SYQ_TEST_OFFERED_CONTENTS",
                format_args!("{}", payloads.len()),
            )?;
            request.payloads = payloads;
            source_reader = Some(reader);
            sent_since = Some(began);
        } else {
            // One may have gone away. The engine looks again before it creates
            // the directory.
            request.create_directory = None;
        }
    }
    // Preparation selects the destination directory on the receiver. After
    // that, a rejected copy leaves the session changed, so it cannot decline.
    let mut prepared = false;
    // The engine may go on in the directory of the offer, which may also have
    // created it.
    let mut offered = None;
    let mut note_directory = |anchor: &DirectoryAnchor, created: bool| {
        offered = Some((anchor.dev, anchor.ino));
        if created && args.native.placement == Placement::Into {
            progress.container_created.store(true, Relaxed);
        }
    };
    let sent = std::time::Instant::now();
    let answer = dst_ctl.call(Request::PrepareSmallFiles(request))?;
    // It includes looking at a few files, so a slow disk can make the server
    // seem far. That only compresses this little more than necessary.
    dst_ctl.set_round_trip(sent.elapsed());
    let response = match answer {
        Response::SmallFilesPrepared {
            needed,
            anchor,
            created,
        } => {
            prepared = true;
            note_directory(&anchor, created);
            if needed.len() != entries.len() {
                bail!("small copy returned a mismatched selection count");
            }
            // Count only the files the receiver asked for after its quick
            // check; when every file passes, the copy has already finished in
            // the first turn. This counts file bytes; the cap counts
            // compressed ones.
            let requested: u64 = entries
                .iter()
                .zip(&needed)
                .filter(|(_, needed)| **needed)
                .map(|(entry, _)| entry.size)
                .sum();
            if exceeds_cap(requested) {
                if debug() {
                    crate::output::diagnostic!(
                        "syq: small copy: {requested} bytes would take over {CAPPED_SMALL_COPY_SECONDS} s at the bandwidth cap; using the ordinary engine on {}",
                        fallback_connection(args)
                    );
                }
                // No payload was sent; fall back as when reading the
                // sources fails.
                return Ok(SmallCopy::Reconnect(offered));
            }
            drop(planning.take());
            let setup = progress.clock.setup.begin();
            // Read through the engine's source-worker path.
            let Ok(mut reader) =
                src_ep.connect_with_sources(args.compress, roots.to_vec(), true, None)
            else {
                return Ok(SmallCopy::Reconnect(offered));
            };
            configure_hashing(&mut *reader, opts.hash_policy)?;
            if let Some(actor) = &native_actor {
                if reader
                    .observe(&progress.observations, actor, true, 0)
                    .is_err()
                {
                    return Ok(SmallCopy::Reconnect(offered));
                }
                if let Err(error) = dst_ctl.observe(&progress.observations, actor, false, 0) {
                    // A restricted receiver's copy has one control connection.
                    if args.receiver.restricted_grant.is_some() {
                        return Err(error).context("observe the destination's control connection");
                    }
                    // Nothing has been copied yet. Reopen the control connection before
                    // entering the ordinary transfer path; never use lost framing.
                    return Ok(SmallCopy::Reconnect(offered));
                }
            }
            drop(setup);
            copying = needed.contains(&true).then(|| progress.copying_interval());
            // Reconnect before falling back to the engine: preparation
            // retained the receiver directory, but no payload was sent.
            let Some(payloads) = read_payloads(&mut *reader, &needed)? else {
                return Ok(SmallCopy::Reconnect(offered));
            };
            if debug() {
                crate::output::diagnostic!(
                    "syq: small copy: sending {} selected files ({} bytes)",
                    payloads.len(),
                    payloads
                        .iter()
                        .map(|payload| payload.data.len())
                        .sum::<usize>()
                );
            }
            source_reader = Some(reader);
            // Only the payload is paced. Whatever this control connection
            // carries after it goes unpaced, as before: a restricted
            // destination's copy goes on over it if the payload fails, and
            // still finishes its results once a failure cancels the copy.
            let paced = pacing
                .map(|(budget, scheduler)| {
                    if args.route.file_paths.is_empty() && args.transfer.nice().is_some() {
                        // Reading the files may have taken longer than that waits.
                        budget.start_gently();
                    }
                    dst_ctl.pace_outgoing(budget, scheduler)
                })
                .transpose()?;
            let response = dst_ctl.call(Request::CopySmallFiles(payloads));
            if let Some(paced) = paced {
                dst_ctl.end_outgoing_pacing(paced);
            }
            response?
        }
        other => other,
    };
    if let Response::SmallFilesCopied(response) = &response {
        note_directory(&response.anchor, response.created);
    }
    let results = match response {
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::Published(results),
            ..
        }) if results.len() == srcs.len() => results,
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::UnsupportedTarget,
            ..
        }) if !prepared => {
            if debug() {
                crate::output::diagnostic!(
                    "syq: small copy: a destination is not a regular file; using the ordinary engine"
                );
            }
            return Ok(SmallCopy::Declined);
        }
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::NeedsBlockReuse,
            ..
        }) if !prepared => {
            if debug() {
                crate::output::diagnostic!(
                    "syq: small copy: an existing file needs block reuse; using the ordinary engine"
                );
            }
            return Ok(SmallCopy::Declined);
        }
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::CapacityShort,
            ..
        }) if !prepared => {
            if debug() {
                crate::output::diagnostic!(
                    "syq: small copy: capacity preflight would refuse; using the ordinary engine"
                );
            }
            return Ok(SmallCopy::Declined);
        }
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::StagingFailed(error),
            ..
        }) => {
            // The engine's attempt is a retry of the one that ended here.
            if let Some(began) = sent_since {
                drop(progress.copying_interval_since(began));
            }
            if debug() {
                crate::output::diagnostic!(
                    "syq: small copy: staging failed ({}); using the ordinary engine on {}",
                    error.message,
                    fallback_connection(args)
                );
            }
            return Ok(SmallCopy::Reconnect(offered));
        }
        Response::SmallFilesCopied(_) => bail!("small copy returned a mismatched result count"),
        // The receiver rejected the payloads, for example after a payload
        // check failed. Nothing was written, but the directory stays selected;
        // the ordinary engine copies these files again on a new session.
        Response::Err(_) | Response::EndpointError(_) if prepared => {
            if debug() {
                let message = match &response {
                    Response::Err(error) => error.clone(),
                    Response::EndpointError(error) => error.message.clone(),
                    _ => unreachable!(),
                };
                crate::output::diagnostic!(
                    "syq: small copy failed ({message}); using the ordinary engine on {}",
                    fallback_connection(args)
                );
            }
            return Ok(SmallCopy::Reconnect(offered));
        }
        // The receiver could not select the directory; the engine's own
        // preflight reproduces and reports that condition.
        Response::Err(error) => {
            if debug() {
                crate::output::diagnostic!("syq: small copy declined: {error}");
            }
            return Ok(SmallCopy::Declined);
        }
        Response::SmallCopyRefused(error) => {
            return Err(endpoint_error(error).context("create destination directory"));
        }
        Response::EndpointError(error) => {
            if debug() {
                crate::output::diagnostic!("syq: small copy declined: {}", error.message);
            }
            return Ok(SmallCopy::Declined);
        }
        other => bail!("unexpected response {other:?}"),
    };
    // Whether that was file work as well as planning shows only now.
    let any_needed = results.iter().any(|result| {
        !matches!(
            result.disposition,
            SmallCopyDisposition::QuickChecked | SmallCopyDisposition::Excluded
        )
    });
    if let Some(began) = sent_since.filter(|_| any_needed) {
        drop(planning.take());
        copying = Some(progress.copying_interval_since(began));
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: small copy: published at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    progress.files_excluded.fetch_add(excluded as u64, Relaxed);
    progress.filtered.fetch_add(excluded as u64, Relaxed);
    progress
        .scanned
        .fetch_add((srcs.len() + excluded) as u64, Relaxed);
    announce_detached_ready()?;
    print_small_copy_diagnostics(args, dst_ep);
    for line in skipped {
        progress.println(&line);
    }

    // Payload sources were rechecked before sending. Quick checks keep the
    // planning-time snapshot, including metadata-only repairs.
    for (((entry, (target, rel_bytes, rel)), result), source) in
        entries.iter().zip(&targets).zip(results).zip(srcs)
    {
        if result.disposition == SmallCopyDisposition::Excluded {
            progress.files_excluded.fetch_add(1, Relaxed);
            progress.filtered.fetch_add(1, Relaxed);
            if opts.verbose > 0 {
                progress.println(&format!(
                    "skip {} (--copy-if)",
                    display_plan_target(dst, target, args)
                ));
            }
            continue;
        }
        if matches!(
            result.disposition,
            SmallCopyDisposition::QuickChecked | SmallCopyDisposition::ContentMatched
        ) {
            progress.files_unchanged.fetch_add(1, Relaxed);
            progress.bytes_unchanged.fetch_add(entry.size, Relaxed);
            progress.add_unchanged_file_bytes(entry.size);
            if result.disposition == SmallCopyDisposition::ContentMatched {
                progress.hash_matches.fetch_add(1, Relaxed);
            }
            let listing = kept_small_file_listing(&result);
            if let Some(error) = result.error {
                crate::open_files::explain_wire(&error);
                let error = endpoint_error(error);
                progress.entry_error_classified(
                    &format!("syq: {error}"),
                    Some("io"),
                    os_kind_of(&error),
                    Some((rel_bytes, listing)),
                );
            } else if let Some(outcome) = result.repair.filter(|r| *r != MetadataOutcome::default())
            {
                MetadataReport::confirmed(outcome, false)
                    .settled(opts, progress, || display_plan_target(dst, target, args));
            } else if opts.verbose > 0 {
                let reason = if result.disposition == SmallCopyDisposition::QuickChecked {
                    opts.quick_match_reason()
                } else {
                    "contents matched"
                };
                progress.println(&format!(
                    "skip {} ({reason})",
                    display_plan_target(dst, target, args)
                ));
            }
            continue;
        }
        progress.files_total.fetch_add(1, Relaxed);
        progress.bytes_total.fetch_add(entry.size, Relaxed);
        let failure = result.error.map(|error| {
            CopyFailure::of(
                &endpoint_error(error).context("put"),
                // It writes only into the directory the copy goes into.
                opts.hint_for(WidenDirs::All)
                    .filter(|_| !args.only_new_native_entries()),
            )
        });
        if let Some(CopyFailure {
            class,
            retryable,
            os_kind,
            message,
        }) = failure
        {
            // A restricted receiver lists the failure of a file it was
            // asked to publish itself, as it does every change's.
            let listing = crate::results::ReceiverListing::Listed;
            progress.entry_error_classified(
                &format!("syq: {rel}: {message}"),
                Some(class),
                os_kind,
                Some((rel_bytes, listing)),
            );
            if let Some(results) = progress.results_writer() {
                results.emit_operation_listed(
                    &crate::results::OperationRecord {
                        action: "transfer_file",
                        dst: rel_bytes,
                        src: None,
                        kind: "file",
                        disposition: "failed",
                        bytes: None,
                        attempts: Some(1),
                        retryable: Some(retryable),
                        class: Some(class),
                        os_kind,
                        message: Some(&message),
                    },
                    None,
                    listing,
                );
            }
            continue;
        }
        progress.add_bytes(entry.size);
        progress.add_files(1);
        if let Some(results) = progress.results_writer() {
            results.emit_operation(&crate::results::OperationRecord {
                action: "transfer_file",
                dst: rel_bytes,
                src: None,
                kind: "file",
                disposition: "succeeded",
                bytes: Some(entry.size),
                attempts: Some(1),
                retryable: None,
                class: None,
                os_kind: None,
                message: None,
            });
        }
        if opts.verbose > 0 {
            progress.println(&format!(
                "{} → {}",
                display_plan_source(source, args),
                display_plan_target(dst, target, args)
            ));
        }
    }

    // Every change is settled: end the destination's results, which also
    // ends its grant.
    if crate::destination::reports_results(args) {
        let finished = dst_ctl
            .call(Request::FinishDestinationResults)
            .and_then(|response| ok(response, "end the destination's results"));
        if let Err(error) = finished {
            progress.note_lost_server(&error);
            progress.error(&format!("syq: destination results: {error:#}"));
        }
    }
    progress.stop();
    progress.clear();
    let errors = progress.errors.load(Relaxed);
    let (status, exit_code) = if errors > 0 {
        (crate::results::Status::Partial, 23)
    } else {
        (crate::results::Status::Success, 0)
    };
    drop(planning);
    drop(copying);
    progress.finish_transfer();
    let finalization = progress.clock.finalization.begin();
    if progress.observations.enabled.load(Relaxed) {
        if let Some(reader) = &mut source_reader {
            reader.transport_stats();
        }
        dst_ctl.transport_stats();
    }
    drop(_native_work);
    drop(finalization);
    progress.finish(exit_code == 0);
    let mut terminal = progress.result_record(status, exit_code, false, false, false);
    if args.native.placement == Placement::Into {
        terminal.container_created = Some(progress.container_created.load(Relaxed));
    }
    let elapsed = progress.display_elapsed().as_secs_f64();
    if !args.quiet && !args.output.suppress_summary {
        print_transfer_summary(
            &terminal,
            Some(summary::Details {
                progress,
                opts,
                container: progress
                    .container_created
                    .load(Relaxed)
                    .then(|| display_plan_target(dst, &operator_dst_root, args)),
                target: display_plan_target(
                    dst,
                    if targets.len() + excluded == 1 {
                        &targets[0].0
                    } else {
                        &operator_dst_root
                    },
                    args,
                ),
            }),
            elapsed,
            "",
            &received_at(args, dst, args.native.placement == Placement::Into),
        );
    }
    print_timings(args, progress);
    if let Some(benchmark) = &opts.benchmark {
        benchmark.lock().unwrap().native_small_copies += 1;
    }
    print_benchmark_observations(opts);
    if args.stats && !args.quiet {
        print_statistics(opts, progress, COPIED_ON_CONTROL, NO_DATA_CONNECTION);
    }
    if let Some(results) = progress.results_writer() {
        results.emit_result(&terminal);
    }
    Ok(SmallCopy::Done(exit_code))
}

/// The control connection a copy goes on over when the small-copy shortcut
/// does not finish it: a restricted receiver's copy has only one.
fn fallback_connection(args: &Args) -> &'static str {
    if args.receiver.restricted_grant.is_some() {
        "the same control connection"
    } else {
        "a new control connection"
    }
}

fn show_statistics(args: &Args) -> bool {
    // Restricted coordinators suppress their outcome summary because the
    // invoking machine prints it from the destination's results. Those do
    // not contain diagnostics, so requested statistics still come from here.
    !args.output.suppress_summary || args.receiver.restricted_grant.is_some()
}

/// Phase timings are opt-in, including when stderr is a terminal.
fn print_timings(args: &Args, progress: &Progress) {
    if (args.stats || args.progress) && show_statistics(args) && !args.quiet {
        let t = progress.timings();
        let seconds = |ms: Option<u64>| ms.unwrap_or(0) as f64 / 1000.0;
        let install = t
            .helper_install_ms
            .filter(|ms| *ms > 0)
            .map(|ms| format!(" · helper install {:.3}s", ms as f64 / 1000.0))
            .unwrap_or_default();
        // Setup here is the wait before file work began. Connections the
        // tuner adds while copying belong to the transfer.
        crate::output::human_stdout!(
            "  timing: setup {:.3}s · planning {:.3}s · transfer {:.3}s · finalization {:.3}s · total {:.3}s{}",
            seconds(Some(progress.setup_before_transfer_ms())), seconds(t.planning_ms),
            seconds(t.transfer_ms), seconds(t.finalization_ms), t.total_ms as f64 / 1000.0,
            install
        );
    }
}

/// How statistics describe a copy without data workers.
const COPIED_ON_CONTROL: &str = "none (small files sent on the control connection)";
const NO_DATA_CONNECTION: &str =
    "\n  tcp statistics: unavailable (data used the control connection)";

/// The `--stats` block after the summary line: the counters that line
/// renders, plus how the data travelled. `connections` and `tcp_stats` come
/// from the path that carried the copy, since a copy that never started data
/// workers has neither a worker count nor data sockets to report.
fn print_statistics(opts: &Opts, progress: &Progress, connections: &str, tcp_stats: &str) {
    // --stats is additional human output, not the summary line the invoking
    // machine re-renders from a restricted copy's results; a delegated
    // coordinator keeps it.
    let (files_label, unchanged_files_label, bytes_label, unchanged_bytes_label, files_work) =
        if opts.dry_run {
            (
                "files planned",
                "files matched",
                "logical bytes planned",
                "logical bytes matched",
                progress.files_done.load(Relaxed),
            )
        } else {
            (
                "files to transfer",
                "files unchanged",
                "bytes transferred",
                // Like `bytes_unchanged`, also data reused inside
                // transferred files.
                "bytes unchanged or reused",
                progress.files_total.load(Relaxed),
            )
        };
    crate::output::human_stdout!(
        "  scanned entries: {}\n  {files_label}: {}\n  {unchanged_files_label}: {}\n  files excluded: {}\n  {bytes_label}: {}\n  {unchanged_bytes_label}: {}\n  connections: {connections}{tcp_stats}",
        commas(progress.scanned.load(Relaxed)),
        commas(files_work),
        commas(progress.files_unchanged.load(Relaxed)),
        commas(progress.excluded()),
        commas(progress.bytes_done.load(Relaxed)),
        commas(progress.bytes_unchanged.load(Relaxed)),
    );
}

/// Under `--in-place=update`, what replaced or, in a dry run, would replace
/// existing files rather than update them in place, as "N existing files
/// ...: M with other hard links, ...", or `None` when nothing did.
pub(crate) fn in_place_refusal_summary(
    counts: &[(crate::proto::ReplaceReason, u64)],
    dry_run: bool,
) -> Option<String> {
    let total: u64 = counts.iter().map(|(_, count)| count).sum();
    if total == 0 {
        return None;
    }
    let reasons = counts
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(reason, count)| format!("{} {}", commas(*count), reason.label()))
        .collect::<Vec<_>>()
        .join(", ");
    let files = if total == 1 { "file" } else { "files" };
    let them = if total == 1 { "it" } else { "them" };
    Some(if dry_run {
        format!(
            "would replace {} existing {files} instead of updating {them} in place: {reasons}",
            commas(total)
        )
    } else {
        format!(
            "replaced {} existing {files} instead of updating {them} in place: {reasons}",
            commas(total)
        )
    })
}

/// The transferred and unchanged parts of the summary line. `bytes_unchanged`
/// also counts data reused inside transferred files; that part is shown with
/// them, so "unchanged" covers only files left alone. `reused` is None when
/// only the results are known; with no unchanged files, all of it was reused.
/// `destination`, when not empty, follows what was transferred, as
/// [`received_at`] says it.
fn transfer_summary_counts(
    terminal: &crate::results::ResultRecord,
    reused: Option<u64>,
    destination: &str,
) -> String {
    let reused = reused.or((terminal.files_unchanged == 0).then_some(terminal.bytes_unchanged));
    let Some(reused) = reused.map(|reused| reused.min(terminal.bytes_unchanged)) else {
        return format!(
            "transferred {} ({}){destination}, {} unchanged or reused ({} unchanged)",
            count_label(terminal.files_transferred, "file", "files"),
            human(terminal.bytes_transferred),
            human(terminal.bytes_unchanged),
            count_label(terminal.files_unchanged, "file", "files"),
        );
    };
    let reused_note = if reused > 0 {
        format!(", plus {} reused", human(reused))
    } else {
        String::new()
    };
    format!(
        "transferred {} ({}{reused_note}){destination}, {} unchanged ({})",
        count_label(terminal.files_transferred, "file", "files"),
        human(terminal.bytes_transferred),
        human(terminal.bytes_unchanged - reused),
        count_label(terminal.files_unchanged, "file", "files"),
    )
}

/// Where a copy to a receiving machine (`--to @NAME`) put its files, for its
/// summary line: " into @laptop:/home/alice/Downloads", or " to" an exact
/// path given with `--as`. The machine resolves the destination in its
/// receiving profile's directory and its approval returns the full path, so
/// the summary says where the files are rather than leaving the user to
/// work out the profile's directory. Other native copies append their
/// resolved destination after the counts.
fn received_at(args: &Args, dst: &Location, into: bool) -> String {
    if !crate::destination::is_named(&args.receiver.restricted_grant)
        || !dst
            .host
            .as_deref()
            .is_some_and(|host| host.starts_with('@'))
    {
        return String::new();
    }
    format!(
        " {} {}",
        if into { "into" } else { "to" },
        display_location(dst, &clean_root(&dst.path))
    )
}

#[derive(Clone, Debug)]
struct DestinationAnchor {
    destination: RegisteredDestinationRoot,
    dev: u64,
    ino: u64,
}
type DestinationAnchorSlot = std::sync::Arc<std::sync::OnceLock<DestinationAnchor>>;
type SourceRootsSlot = std::sync::Arc<std::sync::OnceLock<Vec<RegisteredSourceRoot>>>;

/// How a data worker opens its source and destination connections.
#[derive(Clone)]
struct WorkerConnector {
    src_ep: Endpoint,
    dst_ep: Endpoint,
    compress: bool,
    sources: Vec<RegisteredSourceRoot>,
    destination: Option<RegisteredDestinationRoot>,
    copy_sources: Vec<RegisteredSourceRoot>,
    opts: Arc<Opts>,
    setups: Arc<crate::conn::WorkerSetups>,
}

/// The connections that a worker opens after one that the server did not accept.
#[derive(Default)]
struct NextConnections {
    /// Why there is no use in opening them.
    error: Option<anyhow::Error>,
    /// Which of the server's addresses each goes to, if that matters.
    source_turn: Option<usize>,
    destination_turn: Option<usize>,
}

/// A connection that a worker had begun to use, and that the server did not accept.
struct UnopenedConnection {
    is_source: bool,
    unopened: crate::conn::Unopened,
    /// What the server said about it, if something else failed first.
    reason: Option<anyhow::Error>,
}

impl UnopenedConnection {
    /// If one of these is that. If both are, the source: the worker finds out about
    /// the destination when it opens another one.
    fn of(src: Option<&mut Box<dyn Conn>>, dst: Option<&mut Box<dyn Conn>>) -> Option<Self> {
        let src = src.map(|src| (true, src));
        let dst = dst.map(|dst| (false, dst));
        src.into_iter().chain(dst).find_map(|(is_source, conn)| {
            let (unopened, reason) = conn.unopened()?;
            Some(Self {
                is_source,
                unopened,
                reason,
            })
        })
    }
}

impl WorkerConnector {
    /// `turn` is from `NextConnections`.
    fn source(&self, reuse_control: bool, turn: Option<usize>) -> Result<Box<dyn Conn>> {
        self.src_ep.connect_worker(
            self.compress && !self.opts.same_host,
            ConnectionRole::SourceWorker {
                roots: self.sources.clone(),
                send_budget: None,
            },
            reuse_control,
            turn,
            &self.setups,
        )
    }

    /// `turn` is from `NextConnections`.
    fn destination(&self, reuse_control: bool, turn: Option<usize>) -> Result<Box<dyn Conn>> {
        self.dst_ep.connect_worker(
            self.compress,
            ConnectionRole::DestinationWorker {
                destination: self.destination.clone(),
                copy_sources: self.copy_sources.clone(),
            },
            reuse_control,
            turn,
            &self.setups,
        )
    }

    /// What to do after `connection` failed a worker with this `error`, as if it had
    /// not connected. The next one goes another way, if there is one.
    fn after_unopened(
        &self,
        connection: UnopenedConnection,
        error: anyhow::Error,
    ) -> NextConnections {
        let mut next = NextConnections::default();
        // Nobody needs another one.
        if self.setups.cancelled() {
            return next;
        }
        let (endpoint, turn) = if connection.is_source {
            (&self.src_ep, &mut next.source_turn)
        } else {
            (&self.dst_ep, &mut next.destination_turn)
        };
        let error = connection.reason.unwrap_or(error);
        match endpoint.failed_to_open(connection.unopened, error, &self.setups) {
            Ok(which) => *turn = which,
            Err(error) => next.error = Some(error),
        }
        next
    }

    fn configure_source(&self, src: &mut dyn Conn) -> Result<()> {
        configure_preservation(
            src,
            self.opts.inode_preservation,
            self.opts.sparse,
            false,
            false,
            (false, false, false),
        )
    }

    fn configure_destination(&self, dst: &mut dyn Conn) -> Result<()> {
        let opts = &self.opts;
        configure_preservation(
            dst,
            opts.inode_preservation,
            opts.sparse,
            true,
            opts.rsync_creation,
            (
                opts.own_links,
                opts.skips_unmet_conditions,
                opts.unchecked_keep,
            ),
        )
    }

    /// Log a worker on the copy's shared SSH login in on its own, for the
    /// sides that share it (`source`, `destination`), and configure the new
    /// connections fully, so the worker can move to them between requests.
    fn own_login(&self, source: bool, destination: bool) -> Result<worker::OwnConnections> {
        // This and every later connection log in on their own.
        for spec in [&self.src_ep, &self.dst_ep]
            .into_iter()
            .filter_map(real_remote_spec)
        {
            spec.set_ssh_multiplexing(false);
        }
        let src = if source {
            let mut src = self.source(false, None)?;
            self.configure_source(&mut *src)?;
            configure_hashing(&mut *src, self.opts.hash_policy)?;
            Some(src)
        } else {
            None
        };
        let dst = if destination {
            let mut dst = self.destination(false, None)?;
            self.configure_destination(&mut *dst)?;
            configure_hashing(&mut *dst, self.opts.hash_policy)?;
            Some(dst)
        } else {
            None
        };
        Ok((src, dst))
    }
}

fn handle_tcp_setup_error(
    args: &Args,
    spec: &RemoteSpec,
    ports: (u16, u16),
    error: anyhow::Error,
    sched: &Sched,
    progress: &Progress,
) -> Result<()> {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_some() {
        sched.abort();
        progress.stop();
        return Err(error).context("TCP data transport required by test");
    }
    if crate::conn::is_deferred_request_error(&error) {
        sched.abort();
        progress.stop();
        return Err(error);
    }
    if crate::conn::is_tcp_congestion_error(&error) {
        sched.abort();
        progress.stop();
        return Err(error).with_context(|| {
            format!(
                "{} could not apply {} {}",
                spec.label(),
                interface_option(args, "--tcp-congestion", "--syq-tcp-congestion"),
                args.tcp_congestion.as_deref().unwrap_or_default()
            )
        });
    }
    if !args.quiet || debug() {
        let congestion_note =
            crate::conn::tcp_congestion_fallback_note(args.tcp_congestion.as_deref());
        if let Some(route) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<crate::conn::NoTcpRoute>())
        {
            if first_tcp_fallback_notice(&spec.label()) {
                crate::output::diagnostic!(
                    "syq: {}{congestion_note}",
                    no_tcp_route_notice(
                        &spec.label(),
                        route,
                        interface_option(args, "--no-tcp", "--syq-no-tcp"),
                        args.dry_run
                    )
                );
            }
        } else if args.verbose >= 2 || debug() {
            crate::output::diagnostic!(
                "syq: {}: data over ssh (TCP ports {}-{} not reachable: {error:#}{congestion_note})",
                spec.label(),
                ports.0,
                ports.1
            );
        } else {
            crate::output::diagnostic!("syq: {}: data over ssh{congestion_note}", spec.label());
        }
    }
    Ok(())
}

/// Whether this process has not yet said that data to `label` falls back to
/// SSH because TCP did not get through. A copy says so once per host.
fn first_tcp_fallback_notice(label: &str) -> bool {
    static SHOWN: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    SHOWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(label.to_owned())
}

/// Say plainly that file data goes over SSH because no data address accepted
/// a TCP connection or answered over UDP, and how to skip trying when that
/// never works there.
fn no_tcp_route_notice(
    label: &str,
    route: &crate::conn::NoTcpRoute,
    no_tcp: &str,
    dry_run: bool,
) -> String {
    let sending = if dry_run {
        "a copy would send file data over SSH instead"
    } else {
        "sending file data over SSH instead"
    };
    let (tried, failed, never) = if route.tried_udp {
        ("TCP or UDP", "TCP and UDP", "neither ever works")
    } else {
        ("TCP", "TCP connections", "TCP never works")
    };
    match route.unanswered_after {
        Some(wait) => format!(
            "{label}: no answer over {tried} within {:.2}s; {sending}, which can be slower. If {never} with this host, {no_tcp} skips the wait",
            wait.as_secs_f64()
        ),
        None => format!(
            "{label}: {failed} did not get through; {sending}, which can be slower. If {never} with this host, {no_tcp} skips trying"
        ),
    }
}

/// What a detached copy creates once it is under way.
fn detached_ready_file() -> Option<std::path::PathBuf> {
    crate::job::job_file(crate::job::READY, "ready")
}

fn announce_detached_ready() -> Result<()> {
    let Some(path) = detached_ready_file() else {
        return Ok(());
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("create detached-readiness marker {}", path.display()))?;
    use std::io::Write as _;
    file.write_all(b"ready\n")?;
    Ok(())
}

pub fn run(mut args: Args) -> Result<i32> {
    let _receiver_ssh = crate::remote_to_remote::prepare_receiver_ssh(&mut args)?;
    // Authorization selection may open the destination SSH connection. Count
    // that setup in the total run, including across a local helper exec.
    let show_progress = !args.no_progress && !args.quiet && !args.dry_run;
    let mut progress = Progress::transfer_starting_at(
        show_progress,
        args.progress,
        args.output.width,
        crate::destination::handoff::copy_start(),
    );
    let display = Arc::get_mut(&mut progress).expect("new progress");
    display.local_copy = args.native.interface == Interface::NativeCp
        && !args.native.locations.iter().any(Location::is_remote);
    display.retry_hint = args.native.interface == Interface::NativeCp
        && !args.copy_policy.moving
        && !args.inplace
        && !args.delete
        && args.native.target_existence == Existence::Any
        && args.mapping.input.is_none()
        && args.output.results_override.is_none()
        && args.output.results.is_none()
        && args.output.results_token.is_none()
        && matches!(
            args.copy_policy.if_exists,
            None | Some(crate::cli::IfExists::Update)
        );
    // Re-exec before consuming stdin or opening results. A failed handoff still
    // settles the normal automation stream below.
    let handoff = crate::destination::handoff::copy(&mut args, &progress);
    if handoff.is_ok() {
        // Finish input validation in the executing build, before opening results.
        // Preserve the argument-error exit status and absence of an automation
        // stream when reading an input fails.
        if let Err(error) = args.read_copy_inputs() {
            crate::output::diagnostic!("syq: {error:#}");
            return Ok(2);
        }
    }
    // Open results before reporting any setup failure, so a failure in this
    // process settles with a terminal record (spec: automation results).
    // A successful exec hands that responsibility to the helper.
    if args.stats || debug() {
        progress
            .observations
            .human_summary
            .store(show_statistics(&args) && !args.quiet, Relaxed);
        progress.observations.enable();
    }
    // A remote coordinator relays a restricted destination's results frames
    // from whichever connection they arrive on.
    if let Some(token) = &args.output.results_token {
        crate::destination_results::relay::install(token);
    }
    // Detached runs were refused at argument parsing (exit 2, no stream);
    // every request that reaches this point settles with a terminal record.
    if let Some(writer) = crate::results::start(
        &args,
        crate::results::RunMode::Cp {
            prune: args.delete,
            mapping: args.mapping.input.is_some(),
        },
    )? {
        progress.set_results(writer);
    }
    let mut history_details = (!args.dry_run).then(|| serde_json::json!({
                "policy_version": tune::POLICY_VERSION, "automatic": args.transfer.connections_default,
                "configured_workers": (!args.transfer.connections_default).then_some(args.transfer.connections), "worker_limit": (args.automatic_worker_limit() != usize::MAX).then(|| args.automatic_worker_limit()),
                "bandwidth_limit": args.transfer.bwlimit_bytes, "compression": args.compress,
                "inplace": args.inplace, "checksum": args.checksum,
                "comparison_hash": args.hashing.algorithm, "transfer_integrity": args.hashing.transfer_integrity,
                "transfer_hash": args.hashing.transfer_hash_type, "overrides": args.transfer.tuning_options,
                "sample_ms": tune::SAMPLE.as_millis(), "file_credit": tune::FILE_CREDIT
            }));
    let dry_run = args.dry_run;
    let prune = args.delete;
    let in_place_update = args.copy_policy.in_place_update;
    // A caller that lends this copy its stream, as a stream mapping does for
    // its pathname phase, records a fatal failure there itself.
    let records_failure = args.output.results_override.is_none();
    let advice = rerun_advice(&args);
    let pathname_directory = args.streams.pathname_directory.clone();
    let destination_anchor = DestinationAnchorSlot::default();
    let mut outcome = handoff.and_then(|()| {
        run_transfer(
            args,
            Arc::clone(&progress),
            &mut history_details,
            destination_anchor.clone(),
        )
    });
    if let (Some(directory), Some(anchor)) = (pathname_directory, destination_anchor.get()) {
        let _ = directory.set((anchor.dev, anchor.ino));
    }
    let unfinished = |server: &str| {
        format!("the connection to {server} was lost before the copy was finished. {advice}")
    };
    let error = outcome.as_ref().err();
    if let Some((error, lost)) = error.and_then(|e| Some((e, e.downcast_ref::<ControlLost>()?))) {
        // What ssh says can have another reason.
        let causes = error.chain().map(|cause| cause.to_string());
        causes
            .filter(|cause| *cause != lost.to_string())
            .for_each(|cause| progress.eprintln(&format!("syq: {cause}")));
        outcome = Err(anyhow::anyhow!(unfinished(&lost.server)));
    } else if let Some(server) = progress.lost_server.get() {
        // It has said what went wrong.
        progress.eprintln(&format!("syq: {}", unfinished(server)));
    }
    // Keep early failures inspectable even if the worker path never started.
    if !matches!(outcome, Ok(0)) {
        start_tuning_history(&progress, &mut history_details);
    }
    if let Some(history) = progress.tuning_history.get() {
        history.complete(matches!(&outcome, Ok(0)), serde_json::json!({
            "elapsed_ms": progress.start.elapsed().as_millis(),
            "copying_elapsed_ms": progress.copying_elapsed_ms(),
            "bytes": progress.bytes_done.load(Relaxed), "files": progress.files_done.load(Relaxed),
            "unchanged_bytes": progress.bytes_unchanged.load(Relaxed),
            "errors": progress.errors.load(Relaxed)
        }));
    }
    if outcome.is_err() {
        // run_transfer's ticker guard has stopped and joined on every return,
        // including failures in deferred metadata and deletion finalization.
        progress.stop();
        progress.finish(false);
        record_failure(
            &progress,
            outcome.as_ref().err().filter(|_| records_failure),
            (dry_run, prune, in_place_update),
        );
    }
    outcome
}

/// How to finish a copy that stopped before its end.
pub(crate) fn rerun_advice(args: &Args) -> String {
    let native = args.native.interface == Interface::NativeCp;
    let mut changes = Vec::new();
    if args.native.target_existence == Existence::New {
        changes.push(match args.native.placement {
            Placement::As => "--as instead of --as-new if it has created the target",
            _ => "--into instead of --into-new if it has created the target",
        });
    }
    // Under these, a new file gets its name once it is complete (`in_place_allowed`).
    use crate::cli::{
        CopyCompare,
        IfExists::{Error, ErrorIfDifferent},
        ResultsTarget,
    };
    let if_exists = args.copy_policy.if_exists;
    let in_place = args.inplace && !matches!(if_exists, Some(Error | ErrorIfDifferent));
    if in_place && !args.checksum && !args.hash_or_copy {
        // Such a file can have its size and time already.
        changes.push(match args.copy_policy.compare {
            _ if !native => "--checksum to find files that are half written",
            CopyCompare::Size => {
                "--compare hash instead of --compare size to find files that are half written"
            }
            _ => "--compare hash to find files that are half written",
        });
    }
    if matches!(args.output.results, Some(ResultsTarget::File(_))) {
        changes.push("another file for --results");
    } else if args.output.move_results {
        // The move owns the output. Its copy sees a pipe for either option.
        changes.push("a new file if you used --results");
    }
    if if_exists == Some(Error) {
        changes.push("another --if-exists, as https://greaber.github.io/syq/copy-files.html#resume-an-interrupted-copy says");
    }
    if changes.is_empty() {
        return "Run the same command again: it goes on where this one stopped.".into();
    }
    let changes = changes.join(", and ");
    format!("Run the command again with {changes}. It goes on where this one stopped.")
}

/// Settle a copy's results stream after a fatal `error`, which the stream
/// records unless the caller that lent this copy its stream records it.
/// The error text reaches stderr via main; the stream gets it as a counted
/// error record, then its terminal record, so a consumer never mistakes a
/// handled fatal for a crash (only a real crash leaves the terminal record
/// missing) and can say why it failed.
fn record_failure(
    progress: &Progress,
    error: Option<&anyhow::Error>,
    (dry_run, prune, in_place_update): (bool, bool, bool),
) {
    let Some(results) = progress.results_writer() else {
        return;
    };
    if let Some(error) = error {
        let (class, os_kind) = copy_error_details(error);
        progress.errors.fetch_add(1, Relaxed);
        results.emit_error_classified(&format!("syq: {error:#}"), class, os_kind);
    }
    // Mutations that settled (and streamed their records) before the run
    // died must not vanish from the aggregates. Deletion counts are what the
    // deletion pass did before the run died; zeros mean it never got that
    // far, and status "failed" already marks every aggregate here as
    // pre-failure state.
    results.emit_result(&progress.result_record(
        crate::results::Status::Failed,
        1,
        dry_run,
        prune,
        in_place_update,
    ));
}

pub(crate) fn uses_remote_coordinator(args: &Args, sources: &[Location], dst: &Location) -> bool {
    let Some(source) = sources.first() else {
        return false;
    };
    source.is_remote()
        && dst.is_remote()
        && !args.route.relay
        && (args.native.interface == Interface::Rsync
            || args.route.coordinate_at != CoordinateAt::Local)
}

/// A choice that cannot work for the selected paths. Keep the reason typed
/// through planning and worker errors, independently of the displayed paths.
#[derive(Debug)]
pub(crate) enum CopyProblem {
    Conflict(String),
    Usage(String),
}

impl std::fmt::Display for CopyProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(message) | Self::Usage(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CopyProblem {}

pub(crate) fn copy_error_details(
    error: &anyhow::Error,
) -> (Option<&'static str>, Option<&'static str>) {
    let os_kind = os_kind_of(error);
    let class = match error.downcast_ref::<CopyProblem>() {
        Some(CopyProblem::Conflict(_)) => Some("conflict"),
        Some(CopyProblem::Usage(_)) => Some("usage"),
        None if crate::fsops::is_condition_not_met(error) => Some("conflict"),
        None => os_kind.map(|_| "io"),
    };
    (class, os_kind)
}

fn os_kind_of(error: &anyhow::Error) -> Option<&'static str> {
    if let Some(error) = crate::conn::wire_error_of(error) {
        return wire_os_kind(error);
    }
    let io = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())?;
    Some(io_os_kind(io))
}

/// The results `os_kind` of a local OS error.
pub(crate) fn io_os_kind(io: &std::io::Error) -> &'static str {
    match io.kind() {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::AlreadyExists => "already_exists",
        std::io::ErrorKind::InvalidInput => "invalid_input",
        _ => match io.raw_os_error() {
            Some(libc::ENOSPC) => "no_space",
            Some(libc::EDQUOT) => "quota_exceeded",
            Some(libc::EROFS) => "read_only",
            _ => "other",
        },
    }
}

/// The OS error kind of an error the receiver sent; none for data
/// corrupted in transit, which no OS error caused.
pub(crate) fn wire_os_kind(error: &WireError) -> Option<&'static str> {
    Some(match error.io_kind? {
        WireIoKind::CorruptedInTransit => return None,
        WireIoKind::NotFound => "not_found",
        WireIoKind::PermissionDenied | WireIoKind::OwnedDirectoryPermissions => "permission_denied",
        WireIoKind::AlreadyExists => "already_exists",
        WireIoKind::InvalidInput => "invalid_input",
        WireIoKind::NoSpace => "no_space",
        WireIoKind::QuotaExceeded => "quota_exceeded",
        WireIoKind::ReadOnly => "read_only",
        WireIoKind::Other | WireIoKind::ReplaceRequired(_) | WireIoKind::NotCloned(_) => "other",
    })
}

/// The hint for a failure in a directory the receiving user owns but lacks
/// the owner permission for, naming `needed`, the mode that would have
/// widened it, unless the `current` mode already does.
pub(crate) fn mode_hint(
    current: WidenDirs,
    needed: WidenDirs,
    rsync: bool,
) -> Option<&'static str> {
    if current >= needed {
        return None;
    }
    Some(match (needed, rsync) {
        (WidenDirs::Rsync, false) => "--widen-dirs=rsync may help",
        (WidenDirs::Rsync, true) => "--syq-widen-dirs=rsync may help",
        (_, false) => "--widen-dirs=all may help",
        (_, true) => "--syq-widen-dirs=all may help",
    })
}

/// Why `--widen-dirs` widens no directory inside the copy
/// (`Opts::keep_bars_widening`), in place of the hint naming a wider mode.
const KEEP_BARS_WIDENING: &str = "--if-exists=keep lets the restricted receiver change no existing directory's permissions, so --widen-dirs does not widen it";

/// Add the hint to a failed lookup or creation of the destination path, which
/// the receiver found blocked by an owned directory lacking owner permission.
/// Only `all` widens the directories on the way to the destination.
fn with_failure_hint(opts: &Opts, mut error: anyhow::Error) -> anyhow::Error {
    if let (Some(hint), Some(wire)) = (
        opts.hint_for(WidenDirs::All),
        error.downcast_mut::<WireError>(),
    ) {
        if wire.io_kind == Some(WireIoKind::OwnedDirectoryPermissions) {
            wire.message.push_str("; ");
            wire.message.push_str(hint);
        }
    }
    error
}

fn permission_error_message(
    message: String,
    kind: Option<WireIoKind>,
    hint: Option<&str>,
) -> String {
    match hint {
        Some(hint) if kind == Some(WireIoKind::OwnedDirectoryPermissions) => {
            format!("{message}; {hint}")
        }
        _ => message,
    }
}

/// A change that the receiver could not make, for the user.
fn failed_change_message(error: &WireError, hint: Option<&str>) -> String {
    crate::open_files::explain_wire(error);
    permission_error_message(error.to_string(), error.io_kind, hint)
}

/// What a copy reports about a failed operation, including a deletion.
pub(crate) struct CopyFailure {
    pub(crate) class: &'static str,
    pub(crate) retryable: &'static str,
    pub(crate) os_kind: Option<&'static str>,
    pub(crate) message: String,
}

impl CopyFailure {
    /// Data corrupted in transit is retryable. A policy conflict needs a
    /// change before retrying. Other I/O errors may or may not persist.
    pub(crate) fn of(error: &anyhow::Error, hint: Option<&str>) -> Self {
        if crate::fsops::corrupted_in_transit(error) {
            return Self {
                class: "integrity",
                retryable: "yes",
                os_kind: None,
                message: crate::fsops::CorruptedInTransit.to_string(),
            };
        }
        let (class, os_kind) = copy_error_details(error);
        Self {
            class: class.unwrap_or("io"),
            retryable: if matches!(class, Some("conflict" | "usage")) {
                "no"
            } else {
                "unknown"
            },
            os_kind,
            message: copy_error_message(error, hint),
        }
    }
}

/// A copy failure, with `hint` when it is one the hint is for.
fn copy_error_message(error: &anyhow::Error, hint: Option<&str>) -> String {
    crate::open_files::explain(error);
    let kind = crate::conn::wire_error_of(error).and_then(|error| error.io_kind);
    permission_error_message(format!("{error:#}"), kind, hint)
}

impl Opts {
    /// Dry runs never change permissions, whatever the mode.
    fn may_widen_directory_permissions(&self) -> bool {
        self.widen_dirs != WidenDirs::None && !self.dry_run
    }

    /// A restricted receiver whose grant keeps what exists
    /// (`--if-exists=keep`) changes no directory the copy did not create,
    /// not even its permissions while the copy runs, and refuses whole a
    /// request to widen one. So the copy asks it to widen none inside the
    /// copy, whatever the mode: changes in a directory lacking owner
    /// permission fail one by one, as they do without `--widen-dirs`. The
    /// directory the copy goes into is not the grant's to keep, and `all`
    /// still widens it.
    pub(super) fn keep_bars_widening(&self) -> bool {
        self.restricted_receiver && self.preserve_existing_directory_metadata
    }

    /// Whether existing directories inside the copy are widened.
    pub(super) fn widens_inside_copy(&self) -> bool {
        self.may_widen_directory_permissions() && !self.keep_bars_widening()
    }

    /// Only a copy that widens nothing inside it names, ahead of time, the
    /// directories it would need to widen.
    fn may_suggest_directory_access(&self) -> bool {
        self.widen_dirs == WidenDirs::None || self.keep_bars_widening()
    }

    /// The hint naming `needed`, as this command spells it, when this copy's
    /// mode is narrower; or, for a directory inside a copy whose grant bars
    /// widening it, why no mode helps.
    pub(super) fn hint_for(&self, needed: WidenDirs) -> Option<&'static str> {
        if needed == WidenDirs::Rsync && self.keep_bars_widening() {
            return Some(KEEP_BARS_WIDENING);
        }
        mode_hint(self.widen_dirs, needed, self.rsync_creation)
    }

    /// The hint for a directory inside the copy that only `all` lets the
    /// copy enter, and no mode where the grant bars widening: a
    /// destination-only directory pruning could not list, or an existing
    /// `--as` directory the copy cannot search.
    pub(super) fn entering_hint(&self) -> Option<&'static str> {
        if self.keep_bars_widening() {
            return Some(KEEP_BARS_WIDENING);
        }
        self.hint_for(WidenDirs::All)
    }

    /// `hint` as a message that names a directory carries it: why a grant
    /// bars widening is said in full once in a copy, and briefly after that.
    pub(super) fn said_once(&self, hint: &'static str) -> &'static str {
        if hint == KEEP_BARS_WIDENING && self.keep_widening_explained.swap(true, Relaxed) {
            "it is not widened either"
        } else {
            hint
        }
    }

    /// The hint for a failure inside the copy, which `rsync` widens.
    pub(super) fn failure_hint(&self) -> Option<&'static str> {
        self.hint_for(WidenDirs::Rsync)
    }

    /// The hint for a failure at `path`: `all` for one in the directory the
    /// copy goes into, `rsync` for one inside the copy, and none beneath a
    /// directory already named.
    fn failure_hint_at(&self, path: &[u8]) -> Option<&'static str> {
        let needed = if self
            .outer_directory
            .get()
            .is_some_and(|outer| *outer == parent_path(path))
        {
            WidenDirs::All
        } else {
            WidenDirs::Rsync
        };
        self.hint_for(needed)
            .filter(|_| !self.access_noted_above(path))
    }

    /// Name, once and before the first change planned at `path`, its
    /// directory when the user owns it but lacks the owner permission the
    /// change needs.
    pub(super) fn note_directory_change(
        &self,
        progress: &Progress,
        path: &[u8],
        replaces_entry: bool,
    ) {
        let parent = parent_path(path);
        let (mode, widens) = {
            let mut limited = self.access_limited.lock().unwrap();
            let Some(&(mode, widens)) = limited.get(&parent) else {
                return;
            };
            let needed = if replaces_entry { 0o300 } else { 0o100 };
            if !mode & needed == 0 {
                return;
            }
            limited.remove(&parent);
            (mode, widens)
        };
        self.access_noted.lock().unwrap().insert(parent.clone());
        let missing = !mode & 0o300;
        let hint = self.said_once(self.hint_for(widens).unwrap_or_default());
        progress.warning(&format!(
            "{}: you own this directory, but it lacks owner {} permission; {hint}",
            display(&parent),
            match (missing & 0o200 != 0, missing & 0o100 != 0) {
                (true, true) => "write and search",
                (true, false) => "write",
                _ => "search",
            },
        ));
    }

    /// Whether a directory containing `path` was already named as needing
    /// temporary access, with the hint.
    fn access_noted_above(&self, path: &[u8]) -> bool {
        let noted = self.access_noted.lock().unwrap();
        if noted.is_empty() {
            return false;
        }
        let mut end = path.len();
        while let Some(separator) = path[..end].iter().rposition(|&byte| byte == b'/') {
            if noted.contains(&path[..separator]) {
                return true;
            }
            end = separator;
        }
        false
    }

    fn wire_error_message(&self, error: &WireError) -> String {
        failed_change_message(error, self.failure_hint())
    }

    fn wire_error_message_at(&self, error: &WireError, path: &[u8]) -> String {
        failed_change_message(error, self.failure_hint_at(path))
    }

    /// A failure only `needed` would have avoided.
    fn wire_error_message_needing(&self, error: &WireError, needed: WidenDirs) -> String {
        failed_change_message(error, self.hint_for(needed))
    }
}

fn capacity_os_kind(kind: Option<&str>) -> bool {
    matches!(kind, Some("no_space" | "quota_exceeded"))
}

fn first_capacity_error<'a>(mut errors: impl Iterator<Item = &'a WireError>) -> Option<WireError> {
    errors
        .find(|error| capacity_os_kind(wire_os_kind(error)))
        .cloned()
}

fn start_tuning_history(progress: &Progress, details: &mut Option<serde_json::Value>) {
    if let Some(history) = details
        .take()
        .and_then(|d| tune::history::start_recorder(progress.start, d))
    {
        let _ = progress.tuning_history.set(history);
    }
}

fn run_transfer(
    args: Args,
    progress: Arc<Progress>,
    history_details: &mut Option<serde_json::Value>,
    destination_anchor: DestinationAnchorSlot,
) -> Result<i32> {
    let setup = progress.clock.setup.begin();
    // Post-parse validation lives inside the wrapper's error coverage, so
    // its failures still settle the stream with a failed terminal record.
    let mut args = args;
    // A remote coordinator started by an attached syq ends with it. Its
    // manifest, if any, arrives first on the same input.
    crate::remote_to_remote::follow_requester(&mut args)?;
    crate::data_path::prepare(&mut args)?;
    // The executing build consumes stdin once, then shares immutable bytes with
    // authorization and remote coordination. Neither may reopen the manifest.
    let mapping_entries = if args.mapping.input.is_some() {
        if args.route.detach {
            bail!("--mapping requires an attached copy");
        }
        let parsed = match args.mapping.parsed.take() {
            Some(parsed) => parsed,
            None => crate::mapping::load(&args)?,
        };
        let parsed = Arc::unwrap_or_clone(parsed);
        args.mapping.contents = Some(Arc::new(parsed.input));
        Some(parsed.entries)
    } else {
        None
    };
    // Authorization failures settle the already-open automation stream too.
    if args.native.interface == Interface::NativeCp {
        crate::destination::prepare(&mut args)?;
    }
    args.transfer
        .tuning_options
        .unwrap_or_default()
        .validate()?;
    let max_size = args.max_size.as_deref().map(parse_size).transpose()?;
    let min_size = args.min_size.as_deref().map(parse_size).transpose()?;
    let bwlimit = (args.transfer.bwlimit_bytes > 0)
        .then_some(args.transfer.bwlimit_bytes)
        .map(BandwidthLimit::new)
        .map(Arc::new);
    let native_locations = !args.native.locations.is_empty();
    let locs: Vec<Location> = if !native_locations {
        args.paths
            .iter()
            .map(|p| Location::parse(p))
            .collect::<Result<_>>()?
    } else {
        args.native.locations.clone()
    };
    if locs.len() < 2 {
        bail!("need at least one source and a destination");
    }
    let raw_source_operands = args
        .paths
        .split_last()
        .map(|(_, sources)| sources)
        .unwrap_or(&[]);
    let (dst, original_srcs) = locs.split_last().unwrap();
    if args.native.interface == Interface::Rsync && original_srcs[0].is_remote() && dst.is_remote()
    {
        bail!("syq rsync does not support remote-to-remote transfers");
    }
    let coordinator_is_remote = uses_remote_coordinator(&args, original_srcs, dst);
    let direct_remote_to_remote = original_srcs[0].is_remote()
        && dst.is_remote()
        && !original_srcs[0].same_host(dst)
        && !args.route.relay
        && args.route.coordinate_at != CoordinateAt::Local;
    if (args.route.detach || args.route.peer_auth != crate::cli::PeerAuth::Restricted)
        && !direct_remote_to_remote
    {
        bail!(
            "--detach and --peer-auth apply only to a direct copy between two different remote endpoints"
        );
    }
    if direct_remote_to_remote && args.route.path.is_none() {
        // The server that runs it shares none of its logins.
        args.transfer.refuse_nice(
            "copies straight between two servers; run the copy on one of them, or through this machine with --coordinate-at local",
        )?;
    }
    if args.receiver.restricted_grant.is_some()
        && (original_srcs[0].is_remote() || !dst.is_remote())
    {
        bail!("a signed receiver grant is valid only for a local-to-remote coordinator");
    }
    for source in original_srcs {
        if !source.same_host(&original_srcs[0]) {
            bail!("all sources must be on the same host");
        }
    }
    let source_operand_count = if native_locations {
        original_srcs.len()
    } else {
        raw_source_operands.len()
    };
    if args.files_from.is_some() && source_operand_count > 1 {
        bail!("--files-from takes exactly one source directory");
    }
    // Rsync's file-list cleanup collapses an exactly repeated source. Key that
    // decision on the raw operands, before parsing has normalized spellings,
    // while retaining original multiplicity for destination placement:
    // `file file new-dest` still creates a directory like other multi-source
    // commands.
    let multiple_source_operands = source_operand_count > 1;
    let srcs: Vec<Location> = if native_locations {
        distinct_native_sources(original_srcs)
    } else {
        let mut seen_sources = std::collections::HashSet::new();
        raw_source_operands
            .iter()
            .zip(original_srcs)
            .filter(|(raw, _)| seen_sources.insert(raw.as_str()))
            .map(|(_, source)| source.clone())
            .collect()
    };
    let srcs = srcs.as_slice();
    let multiple_distinct_sources = srcs.len() > 1;
    // Reject up front when two sources would land on the same destination name
    // (e.g. a/same and b/same into dest/) — before any bytes are written.
    {
        let mut seen = std::collections::HashSet::new();
        for s in srcs {
            if !s.copies_contents() {
                let base = s.basename();
                if !base.is_empty() && !seen.insert(base.clone()) {
                    bail!(CopyProblem::Conflict(format!(
                        "two sources named {:?} map to the same destination; rename one or copy them separately",
                        display(&base)
                    )));
                }
            }
        }
    }
    // A remote coordinator owns the data route. Its launcher selects persistence
    // only for the invoking machine's connection to that coordinator.
    if coordinator_is_remote {
        // The remote coordinator parses its own immutable input. Release this
        // process's preflight entries before waiting for the remote copy.
        drop(mapping_entries);
        if args.rsh.is_some() {
            let rsh = parse_rsh(&args.rsh)?;
            if !rsh[0].ends_with("ssh")
                && srcs
                    .iter()
                    .chain(std::iter::once(dst))
                    .any(|location| location.port.is_some())
            {
                bail!(
                    "an explicit endpoint SSH port requires the default ssh or an --rsh command whose executable is ssh"
                );
            }
        }
        if args.transfer.connections_default {
            args.transfer.connections = tune::START_SSH.min(args.automatic_worker_limit());
        }
        if args.native.interface != Interface::Rsync
            && args.route.coordinate_at == CoordinateAt::Dst
        {
            return crate::remote_to_remote::coordinate_at_dst(
                &args,
                srcs,
                dst,
                progress.results_writer().cloned(),
            );
        }
        return crate::remote_to_remote::run(&args, srcs, dst, progress.results_writer().cloned());
    }
    if srcs[0].is_remote() && dst.is_remote() {
        if args.native.interface != Interface::Rsync
            && args.route.coordinate_at == CoordinateAt::Local
        {
            args.route.relay = true;
        }
        // Delegated operands are base64 in the remote argv, so every
        // non-relay remote-to-remote copy took the direct return above; the
        // only way here is the operator's explicit --coordinate-at local.
        debug_assert!(args.route.relay);
        if !args.quiet {
            crate::output::diagnostic!(
                "syq: remote-to-remote transfer: relaying data through this machine"
            );
        }
    } else if args.native.interface != Interface::Rsync
        && args.route.coordinate_at != CoordinateAt::Auto
    {
        bail!("--coordinate-at currently applies only to copies between two remote endpoints");
    }
    // The copy runs here, not on a remote coordinator, which warns itself.
    // `syq rsync --inplace` warns of nothing, as rsync does not.
    if args.copy_policy.in_place_update
        && !args.dry_run
        && !args.quiet
        && args.native.interface != Interface::Rsync
    {
        crate::output::diagnostic!(
            "syq: warning: --in-place=update: anyone who already has an existing file open can read its new contents, and an interruption leaves a file partly updated"
        );
    }
    let prepared_source = args.route.prepared_source.take();
    let src_ep = match args.route.direct_source.take() {
        Some(spec) => Endpoint::Remote(*spec),
        None => match &prepared_source {
            Some(source) => source.endpoint.clone(),
            None => endpoint(&srcs[0], &args)?,
        },
    };
    let mut dst_ep = match args.route.direct_destination.take() {
        Some(spec) => Endpoint::Remote(*spec),
        None => endpoint(dst, &args)?,
    };
    if args.tcp_congestion.is_some() && !src_ep.is_remote() && !dst_ep.is_remote() {
        bail!(
            "{} applies only to copies with a remote endpoint",
            interface_option(&args, "--tcp-congestion", "--syq-tcp-congestion")
        );
    }
    // Every destination worker runs in a receiver process. On Darwin this
    // also keeps foreign descriptor claims out of the spawning coordinator;
    // the receiver itself has no child-process launch paths on that platform.
    if matches!(dst_ep, Endpoint::Local { .. }) {
        let mut receiver = RemoteSpec::local_receiver(args.quiet);
        receiver.read_ahead = args
            .transfer
            .tuning_options
            .unwrap_or_default()
            .pipeline_depth();
        dst_ep = Endpoint::Remote(receiver);
    }
    // TCP data connections are the default (auto-selecting the fastest reachable
    // NIC and falling back to ssh if unreachable); the interface's no-TCP
    // option forces SSH data.
    // A local receiver uses one child process and a loopback data listener so
    // every worker shares its retained destination cwd without changing the
    // coordinator process's cwd.
    let use_tcp = !args.no_tcp && (src_ep.has_data_server() || dst_ep.has_data_server());
    // Without -j the worker count is tuned while the transfer runs (see tune.rs);
    // start conservatively until TCP reachability has been established below.
    let autotune = args.transfer.connections_default;
    if autotune {
        args.transfer.connections = if src_ep.is_remote() || dst_ep.is_remote() {
            tune::START_SSH
        } else {
            tune::start_local()
        }
        .min(args.automatic_worker_limit());
    }
    #[cfg(not(target_os = "linux"))]
    if let Some(algorithm) = &args.tcp_congestion {
        bail!(
            "{} {algorithm} requires a Linux transfer coordinator and Linux remote endpoints",
            interface_option(&args, "--tcp-congestion", "--syq-tcp-congestion")
        );
    }

    // An approval or grant names whole units, as a restricted receiver takes
    // (`proto::MIN_HASH_BLOCK_BYTES`).
    let restricted = args.receiver.restricted_grant.is_some()
        || matches!(&src_ep, Endpoint::Remote(spec) if spec.restricted_grant.is_some());
    let block = if restricted {
        crate::proto::whole_units(args.block_size)
    } else {
        args.block_size
    };
    let mut opts = Opts {
        hashed_ahead: Default::default(),
        done_ahead: Default::default(),
        source_base: args
            .native
            .source_root
            .as_ref()
            .or(args.native.source_cwd.as_ref())
            .cloned(),
        source_host: plan_host(&srcs[0], &args),
        local_copy_fd_budget: true,
        local_range_workers: Default::default(),
        hash_policy: args.hashing,
        listed_contents: Default::default(),
        mapping_metadata: mapping_entries
            .as_ref()
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|(_, entry)| entry.metadata.map(|meta| (entry.dst.clone(), meta)))
                    .collect()
            })
            .unwrap_or_default(),
        hardlink_expected_hashes: Default::default(),
        mapping_expected_hashes: mapping_entries
            .as_ref()
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|(_, entry)| {
                        entry
                            .expected_hash
                            .clone()
                            .map(|digest| (entry.dst.clone(), digest))
                    })
                    .collect()
            })
            .unwrap_or_default(),
        block,
        block_explicit: args.transfer.block_size_explicit,
        tuning: args.transfer.tuning_options.unwrap_or_default(),
        capacity: Default::default(),
        ssh_channels: Default::default(),
        transfer_strategy: args.transfer.strategy.unwrap_or_default(),
        benchmark: ((args.transfer.tuning_options.is_some() || debug())
            && !args.quiet
            && (args.stats || args.verbose > 0 || debug()))
        .then(|| Mutex::new(crate::transfer_tuning::BenchmarkStats::default())),
        flags: args.meta_flags(),
        matching_flags: args.matching_meta_flags(),
        if_exists: args.copy_policy.if_exists,
        recursive: args.recursive,
        links: args.links,
        perms: args.perms,
        rsync_creation: args.native.interface == Interface::Rsync,
        widen_dirs: args.widen_dirs,
        hardlinks: args.hardlinks,
        snapshots: args.copy_policy.snapshots.clone(),
        sparse: args.sparse,
        inode_preservation: crate::inode_metadata::Selection {
            acls: args.acls,
            xattrs: args.xattrs,
            atimes: args.atimes > 0,
            crtimes: args.crtimes,
            open_noatime: args.open_noatime || args.atimes > 1,
        },
        hardlink_completions: Mutex::new(Default::default()),
        access_limited: Default::default(),
        outer_directory: Default::default(),
        access_noted: Default::default(),
        keep_widening_explained: Default::default(),
        devices: args.devices,
        checksum: args.checksum,
        hash_or_copy: args.hash_or_copy && !args.checksum,
        size_only: args.copy_policy.compare == crate::cli::CopyCompare::Size,
        precise_mtime: !matches!(args.native.placement, Placement::Rsync),
        two_second_mtimes: Default::default(),
        symlink_times: AtomicBool::new(true),
        destination_link_counts_trusted: AtomicBool::new(true),
        inplace: args.inplace,
        inplace_update: args.copy_policy.in_place_update,
        new_target: args.native.target_existence == Existence::New,
        same_host: !src_ep.is_remote() && !dst_ep.is_remote(),
        same_machine: (!srcs[0].is_remote() && !dst.is_remote())
            || (srcs[0].is_remote() && dst.is_remote() && srcs[0].same_host(dst)),
        allow_sequential_nfs_fallback: args.transfer.connections_default
            || args.transfer.connections == 1,
        src_remote: src_ep.is_remote(),
        dst_remote: dst_ep.is_remote(),
        destination_host: plan_host(dst, &args),
        restricted_source: matches!(&src_ep, Endpoint::Remote(spec) if spec.restricted_grant.is_some()),
        restricted_receiver: args.receiver.restricted_grant.is_some(),
        own_links: args.hardlinks
            && args.ignore_existing
            && crate::checks::enabled(crate::checks::Check::OwnLinks),
        skips_unmet_conditions: (args.ignore_existing && !args.protects_existing_contents())
            || args.existing,
        unchecked_keep: args.keeps_unchecked(),
        dry_run: args.dry_run,
        quiet: args.quiet,
        verbose: if args.quiet { 0 } else { args.verbose },
        copy_id: crate::resume::fresh_copy_id()?,
        ignore: args.selection.ignore_lines.clone(),
        delete: args.delete,
        delete_excluded: args.delete_excluded,
        max_delete: args.max_delete,
        max_delete_from_approver: args.receiver.max_delete_from_approver,
        expressions: args.selection.expressions.clone(),
        update: args.update,
        ignore_existing: args.ignore_existing,
        publishes_conditionally: args.publishes_conditionally(),
        preserve_existing_directory_metadata: args.only_new_native_entries(),
        existing: args.existing,
        operator_symlink_policy: destination_operator_symlink_policy(&args, !dst_ep.is_remote()),
        max_size,
        min_size,
        rsync_filter: args.selection.rsync_filter.clone(),
        itemize: args.itemize_changes > 0 && !args.quiet,
        itemize_root_name: srcs.first().map(Location::basename).unwrap_or_default(),
        source_removals: (args.remove_source_files && !args.dry_run).then(Default::default),
        clones_small_files: Default::default(),
        unclonable_devices: Default::default(),
        moving: args.copy_policy.moving,
        numbered_devices: Default::default(),
        cards: Default::default(),
        numbered_destination: Default::default(),
        local_devices: Default::default(),
        doubtful: Default::default(),
    };
    let nice = args.transfer.nice();
    let nice = nice.filter(|_| !opts.dry_run && (opts.src_remote || opts.dst_remote));
    // Nothing may take a shorter way around the pacer.
    let is_paced = bwlimit.is_some() || nice.is_some();
    // Every link of an explicit path already paces its own sends. The
    // endpoint sessions still share the copy's hard bandwidth limit.
    let session_nice = nice.filter(|_| args.route.file_paths.is_empty());
    // A private upload control may become a destination worker. Its reader
    // is created before planning, so allow the full comparison queue in case
    // Prepare discovers a partial. Planning still bounds its own lookups and
    // metadata batches. Never enlarge a scan reader (source or --delete).
    let may_lend_control = autotune
        && opts.dst_remote
        && !opts.src_remote
        && !opts.delete
        && !opts.hardlinks
        && !opts.dry_run
        && !opts.inplace
        && !opts.sparse
        && !opts.block_explicit
        && opts.reuses_blocks()
        && args.transfer.tuning_options.is_none()
        && !is_paced
        && dst_ep.private_ssh_login().is_some();
    if may_lend_control {
        if let Endpoint::Remote(spec) = &mut dst_ep {
            spec.read_ahead = crate::transfer_tuning::COMPARE_REQUESTS;
        }
    }
    if let Some(results) = progress.results_writer() {
        results.mapping_metadata(opts.mapping_metadata.clone());
    }

    if opts.benchmark.is_some() {
        crate::output::diagnostic!(
            "syq: tuning before transport selection: request-size={} bytes (ordinary ceiling, after logical pacing), adaptive-ordinary-requests={}, streaming-block-size={} bytes, pipeline-depth={}, hash-block-size={} bytes, copy-path={}, transfer-strategy={} (block reuse {}), batch-files={}, batch-bytes={}, split-min-size={}",
            opts.write_size(opts.tuning.request_size(block, bwlimit.as_deref())),
            opts.adaptive_ranges(),
            opts.write_size(opts.tuning.streaming_request_size(block, bwlimit.as_deref())),
            opts.tuning.pipeline_label(opts.same_host, opts.write_size(opts.tuning.request_size(block, bwlimit.as_deref()))), block,
            opts.tuning.copy_path.unwrap_or_default(),
            opts.transfer_strategy.as_str(),
            if opts.transfer_strategy.reuse_destination_blocks(opts.same_host) { "on" } else { "off" },
            opts.tuning.batch_files.unwrap_or(FAST_BATCH_FILES),
            opts.tuning.batch_bytes(), opts.tuning.split_min_size(block),
        );
    }
    let mapping_contents = args.mapping.contents.clone();
    let t0 = std::time::Instant::now();
    // Pooled sessions are received as descriptors; take them on this thread
    // before the parallel connect can spawn a child beside the receipt.
    for endpoint in [&src_ep, &dst_ep] {
        if let Endpoint::Remote(spec) = endpoint {
            spec.prime_pooled_control(args.compress);
        }
    }
    // A receiving process serves at most `MAX_WORKER_CONNECTIONS` worker
    // connections at once, so automatic tuning asks for no more.
    let maximum_workers = if autotune {
        args.automatic_worker_limit()
            .min(crate::server::MAX_WORKER_CONNECTIONS)
    } else {
        args.transfer.connections
    };
    let local_descriptors = autotune
        .then(crate::resources::Descriptors::current)
        .flatten();
    // Descriptor preflight is an estimate, not a reservation. For automatic
    // copies check the source roots and control session, not every worker the
    // tuner might someday try. Fixed counts retain their up-front estimate.
    let budgeted_workers = if autotune {
        0
    } else {
        args.transfer.connections
    };
    let source_shared_workers = match &src_ep {
        Endpoint::Local { .. } => budgeted_workers,
        Endpoint::Remote(_) if use_tcp => budgeted_workers,
        Endpoint::Remote(_) => 0,
    };
    // Only workers that can attempt local offload need foreign source claims.
    // Actual local destinations live in a separate receiver process.
    let copy_local_claim_workers = if opts.copy_policy(bwlimit.is_some()).allows_receiver_copy() {
        budgeted_workers
    } else {
        0
    };
    let remote_source_handoff_workers = match &src_ep {
        Endpoint::Local { .. } => 0,
        Endpoint::Remote(_) => budgeted_workers.min(crate::conn::MAX_CONCURRENT_CONNECTS),
    };
    let defer_destination_mutations =
        args.hardlinks || multiple_distinct_sources || args.copy_policy.prune_before;
    let automatic_scan = cfg!(target_os = "linux")
        && autotune
        && !opts.block_explicit
        && opts.tuning == Default::default()
        && !opts.restricted_source
        && !opts.restricted_receiver
        && !defer_destination_mutations
        && !opts.dry_run;
    let automatic_local_scan = automatic_scan && opts.same_host;
    let small_copy_candidate = small_copy_eligible(&args, srcs, dst, &src_ep, &dst_ep);
    if !small_copy_candidate {
        start_tuning_history(&progress, history_details);
    }
    drop(setup);
    let follows_source =
        |source: &Location| source.follows_root(args.follows_native_source_paths());
    // The scan of the sources can be requested along with registering them.
    let scans_registered = opts.can_queue_scans()
        && early_contents::listings_fit(srcs)
        && (srcs.len() == 1
            || !srcs.iter().any(follows_source)
                && crate::conn::patterns_size(&opts.ignore) <= crate::conn::SCANS_BYTES / 2)
        && !is_paced
        // Nothing in a source that the rules leave out is to be read.
        && !opts.may_leave_out_any(srcs)
        && !opts.snapshots.enabled()
        && args.files_from.is_none()
        && args.mapping.input.is_none();
    // And the contents of files may come along with it (`early_contents`).
    let contents_ahead = scans_registered
        && !opts.dry_run
        && !opts.existing
        && args.transfer.tuning_options.is_none();
    // The same goes the other way along with the request that prepares the
    // destination (`ahead`).
    let uploads_whole = opts.dst_remote
        && !opts.src_remote
        && !opts.restricted_receiver
        && srcs.len() <= foreseen::ENTRIES
        && !opts.dry_run
        && !opts.existing
        && args.files_from.is_none()
        && args.mapping.input.is_none();
    // Tells which files have changed since this copy was made before.
    let mut last_listing = None;
    let (mut src_ctl, early_sources, mut dst_ctl, local_capacity) = {
        let (a, b) = (src_ep.clone(), args.clone());
        // The local receiver inherits our limits. On a local copy sample
        // once on the source thread while the receiver process starts.
        // On remote copies wait until after connecting and any installs.
        let sample_here = autotune && opts.same_host;
        let candidates = small_copy_candidate.then(|| srcs.to_vec());
        let source_progress = progress.clone();
        // Local metadata is usually ready before the SSH handshake completes.
        let t = std::thread::Builder::new()
            .spawn(move || -> Result<_> {
                let control = if let Some(source) = prepared_source {
                    source
                        .control
                        .lock()
                        .unwrap()
                        .take()
                        .context("prepared source already consumed")?
                } else {
                    connect_source(
                        &a,
                        &b,
                        Some(&source_progress),
                        candidates.as_deref(),
                        source_shared_workers,
                        copy_local_claim_workers,
                        remote_source_handoff_workers,
                    )
                }?;
                Ok((control, sample_here.then(crate::resources::Capacity::local)))
            })
            .map_err(crate::resources::allocation_error)
            .context("start source connection setup thread")?;
        // The small-copy offer configures hashing and selects entries in the
        // same turn. General copies keep the usual control initialization.
        let destination_setup = progress.clock.setup.begin();
        let dst_ctl = if small_copy_candidate {
            open_control_connection(&dst_ep, &args)
        } else if automatic_local_scan {
            // The local receiver shares our limits. Mark this control as an
            // automatic copy so it can also size metadata work for tmpfs.
            configured_control(
                &dst_ep,
                &args,
                Request::ConfigureTransferHashing(args.hashing),
            )
        } else {
            copy_control(&dst_ep, &args)
        };
        destination_setup.exclude(
            real_remote_spec(&dst_ep).and_then(|spec| spec.diagnostics().helper_installation),
        );
        // What has changed since the last copy is all that a download needs then, and
        // what an upload probably has to send. The cache can be on a network
        // filesystem. A new destination is copied to once.
        let needs_changes = contents_ahead && passes_over_unchanged(&opts)
            || uploads_whole && replace_rule(&args, &opts).is_some();
        if needs_changes && args.native.target_existence != Existence::New {
            let base = opts.source_base.as_deref();
            // What one copy leaves alone can be news to another one.
            let rules = format!(
                "{:?}",
                (
                    (&opts.ignore, opts.min_size, opts.max_size),
                    &args.selection.where_expression,
                    (opts.update, opts.ignore_existing, opts.if_exists),
                    (opts.checksum, opts.size_only, opts.flags & flags::TIMES),
                    opts.recursive,
                )
            );
            let how = (args.native.placement == Placement::As, &rules[..]);
            last_listing = match (contents_ahead, &src_ep, &dst_ep) {
                (true, Endpoint::Remote(server), _) => {
                    last_listing::LastListing::of_download(server, (base, srcs), dst, how)
                }
                (false, _, Endpoint::Remote(server)) => {
                    last_listing::LastListing::of_upload(server, (base, srcs), dst, how)
                }
                _ => None,
            };
        }
        let src_ctl = t
            .join()
            .map_err(|_| anyhow::anyhow!("connect thread panicked"))?;
        for installation in [&src_ep, &dst_ep].into_iter().filter_map(|ep| {
            real_remote_spec(ep).and_then(|spec| spec.diagnostics().helper_installation)
        }) {
            progress.clock.helper_install.record(installation);
        }
        match (src_ctl, dst_ctl) {
            (Ok(((a, sources), capacity)), Ok(b)) => (a, sources, b, capacity),
            (Err(e), _) | (_, Err(e)) => {
                progress.stop();
                return Err(e);
            }
        }
    };
    let _watches = [&src_ep, &dst_ep].map(|endpoint| {
        let (progress, quiet) = (progress.clone(), args.quiet);
        endpoint.watch(move |server, lost| {
            if !quiet {
                progress.eprintln(&format!(
                    "syq: {server}: {} got no answers any more, while a new login did; the network has lost {}",
                    count_label(lost, "connection", "connections"),
                    if lost == 1 { "it" } else { "them" }
                ));
            }
        })
    });
    let snapshot_directories = if opts.snapshots.enabled() {
        let request = Request::RegisterSnapshots(SnapshotRegistration {
            directories: opts
                .snapshots
                .link_dest
                .iter()
                .map(|dir| crate::fsops::path_bytes(dir))
                .collect(),
            // Local snapshots have always taken literal paths. On a server,
            // a quoted ~/… names the login's home, even when it runs the copy.
            expand_home: opts.dst_remote || args.route.delegated,
            follow: args.follows_native_destination_paths(),
            dedupe: opts.snapshots.dedupe,
            prune: opts.delete,
        });
        match ok(dst_ctl.call(request)?, "register --link-dest directories")? {
            Response::SnapshotDirectories(roots)
                if roots.len() == opts.snapshots.link_dest.len() =>
            {
                roots
            }
            other => bail!("unexpected snapshot registration reply {other:?}"),
        }
    } else {
        Vec::new()
    };
    // A restricted destination between two servers reports its own results
    // to the syq that started this coordinator, from before any change.
    let destination_results = crate::destination::reports_results(&args);
    if destination_results {
        let start = Request::DestinationResults {
            records: args.output.relay_results,
        };
        let what = "start the destination's results";
        // The receiver goes on after it refused this, and would change things
        // that nobody hears of. So only what looks may follow at once: the
        // reply to the lookup of the destination then tells of the refusal.
        // The offer of a small copy and `all` change something before that.
        if small_copy_candidate || widens_destination_container(&opts) {
            ok(dst_ctl.call(start)?, what)?;
        } else {
            dst_ctl.send_expecting_ok(start, what)?;
        }
    }
    let planning = progress.clock.planning.begin();
    let clone_claim_workers = match &early_sources {
        Some(sources) => sources.claim_workers,
        None => admitted_clone_claim_workers(
            srcs.len(),
            source_shared_workers,
            copy_local_claim_workers,
        ),
    };
    if clone_claim_workers < copy_local_claim_workers {
        opts.local_copy_fd_budget = false;
    }
    let source_independent_handoff_workers = clone_claim_workers
        .checked_add(remote_source_handoff_workers)
        .context("source worker count overflow")?;
    let platform = |endpoint: &Endpoint| -> Result<String> {
        match endpoint {
            Endpoint::Remote(spec) => Ok(spec
                .diagnostics()
                .peer
                .context("handshake did not report metadata platform")?
                .platform),
            Endpoint::Local { .. } => Ok(crate::identity::platform()),
        }
    };
    let destination_metadata_platform =
        if opts.inode_preservation.acls || opts.inode_preservation.xattrs {
            platform(&dst_ep)?
        } else {
            String::new()
        };
    if opts.inode_preservation.acls {
        crate::inode_metadata::validate_acl_platforms(
            &platform(&src_ep)?,
            &destination_metadata_platform,
        )?;
    }
    // A copy that keeps existing files gives new names by hard link only to
    // files it created, on every receiver (`fsops::owned`).
    if opts.inode_preservation.crtimes
        || opts.own_links
        || opts.skips_unmet_conditions
        || opts.unchecked_keep
    {
        configure_preservation(
            &mut *dst_ctl,
            opts.inode_preservation,
            opts.sparse,
            true,
            opts.rsync_creation,
            (
                opts.own_links,
                opts.skips_unmet_conditions,
                opts.unchecked_keep,
            ),
        )?;
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: control connections up in {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    if args.receiver.restricted_grant.is_some() {
        if let Some(contents) = &mapping_contents {
            crate::mapping::send(&contents.contents, &mut *dst_ctl)?;
        }
    }
    let destination_supports_confined_socket_nodes = match &dst_ep {
        Endpoint::Remote(spec) => {
            spec.diagnostics()
                .peer
                .context("destination handshake did not report receiver capabilities")?
                .supports_confined_socket_nodes
        }
        Endpoint::Local { .. } => crate::identity::supports_confined_socket_nodes(),
    };
    let opts = Arc::new(opts);
    let sched = Arc::new(Sched::new(block, opts.tuning.split_min_size(block)));
    sched.watch_worker_setups();
    let _close_setups = crate::conn::CloseSetups(sched.worker_setups().clone());

    // Workers connect on their own threads once the control connections are
    // up: everything waits on those, so they must never compete with worker
    // handshakes (at sshd's MaxStartups or a serialized ssh agent). The tuner
    // may spawn more workers later, so the handles live behind a mutex.
    let gate = Gate::new(args.transfer.connections);
    if args.signs_connection_limits() {
        // The grant admits the copy's worker maximum (see
        // `Args::automatic_worker_limit`); fixed counts stay within it.
        gate.set_connection_allowance(maximum_workers);
    }
    let source_roots: SourceRootsSlot = std::sync::Arc::new(std::sync::OnceLock::new());
    let destination_anchor_required = args.receiver.restricted_grant.is_none();
    let workers: Arc<Mutex<Vec<std::thread::JoinHandle<Result<()>>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let connect_after_file_plan = Arc::new(AtomicBool::new(false));
    let transport_stats: Arc<Mutex<Vec<TcpPairStats>>> = Arc::new(Mutex::new(Vec::new()));
    let spawn_worker: Arc<dyn Fn(usize) + Send + Sync> = {
        let (
            src_ep,
            dst_ep,
            sched,
            progress,
            opts,
            gate,
            workers,
            destination_anchor,
            source_roots,
            bwlimit,
            transport_stats,
            connect_after_file_plan,
        ) = (
            src_ep.clone(),
            dst_ep.clone(),
            sched.clone(),
            progress.clone(),
            opts.clone(),
            gate.clone(),
            workers.clone(),
            destination_anchor.clone(),
            source_roots.clone(),
            bwlimit.clone(),
            transport_stats.clone(),
            connect_after_file_plan.clone(),
        );
        let compress = args.compress;
        let collect_tcp_stats = progress.observations.enabled.load(Relaxed);
        Arc::new(move |id: usize| {
            let (
                src_ep,
                dst_ep,
                sched,
                progress,
                opts,
                gate,
                destination_anchor,
                source_roots,
                bwlimit,
                transport_stats,
                connect_after_file_plan,
            ) = (
                src_ep.clone(),
                dst_ep.clone(),
                sched.clone(),
                progress.clone(),
                opts.clone(),
                gate.clone(),
                destination_anchor.clone(),
                source_roots.clone(),
                bwlimit.clone(),
                transport_stats.clone(),
                connect_after_file_plan.clone(),
            );
            if !gate.connection_needed(id) {
                gate.mark_absent(id);
                return;
            }
            let extra_upload_channel =
                id == SHARED_UPLOAD_WORKERS - 1 && opts.ssh_channels.whole_upload.load(Relaxed);
            let shared_upload = extra_upload_channel
                || (id <= CONTROL_WORKER && opts.ssh_channels.shares_upload_control());
            let startup = shared_upload || reuse_startup_ssh(id, autotune);
            let admission = gate.clone();
            let failed_schedule = sched.clone();
            let failed_progress = progress.clone();
            let quiet = opts.quiet;
            #[cfg(debug_assertions)]
            let refused = std::env::var("SYQ_TEST_WORKER_THREAD_LIMIT")
                .ok()
                .and_then(|n| n.parse::<usize>().ok())
                .is_some_and(|n| id >= n);
            #[cfg(not(debug_assertions))]
            let refused = false;
            let work = move || -> Result<()> {
                if connect_after_file_plan.load(Relaxed) && !sched.wait_for_anticipated_file_work()
                {
                    gate.mark_absent(id);
                    return Ok(());
                }
                // A small copy uses one worker, on the control connection.
                if id > 0 && opts.ssh_channels.worker_control(0).is_some() {
                    gate.mark_absent(id);
                    return Ok(());
                }
                let initial_destination = if destination_anchor_required {
                    Some(
                        destination_anchor
                            .get()
                            .context("destination root was not anchored before workers started")?
                            .destination
                            .clone(),
                    )
                } else {
                    None
                };
                let initial_sources = source_roots
                    .get()
                    .context("source roots were not registered before workers started")?
                    .clone();
                let connector = WorkerConnector {
                    src_ep: src_ep.clone(),
                    dst_ep: dst_ep.clone(),
                    compress,
                    copy_sources: if opts.copy_policy(bwlimit.is_some()).allows_receiver_copy() {
                        initial_sources.clone()
                    } else {
                        Vec::new()
                    },
                    sources: initial_sources,
                    destination: initial_destination,
                    opts: opts.clone(),
                    setups: sched.worker_setups().clone(),
                };
                let mut control = opts.ssh_channels.worker_control(id);
                #[cfg(debug_assertions)]
                if id == 0 {
                    crate::fsops::test_race_barrier(
                        "SYQ_TEST_WORKER_CONNECT_READY_FILE",
                        "SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE",
                        "first worker connection",
                    )?;
                }
                // Planner wait is not connection setup. Start once here so
                // subsequent connection attempts still include retry backoff.
                let mut setup = Some(progress.clock.setup.begin());
                gate.mark_warming(id);
                let mut failures = 0u32;
                // The most that the copy had for good at any loss so far.
                let mut kept = 0;
                let mut next = NextConnections::default();
                let mut allow_planned_sharing = true;
                loop {
                    // Once every file is finished or the copy has failed, a
                    // connection, or a retry, would have nothing to do.
                    if !gate.connection_needed(id) || sched.finished() || sched.is_aborted() {
                        gate.mark_absent(id);
                        return Ok(());
                    }
                    let t0 = std::time::Instant::now();
                    // On reconnect the copy may already need separate logins.
                    let reuse_control = allow_planned_sharing
                        && (startup || opts.ssh_channels.share_at_start(id, &progress));
                    let NextConnections {
                        error,
                        source_turn,
                        destination_turn,
                    } = std::mem::take(&mut next);
                    let src = if let Some(error) = error {
                        Err(error)
                    } else if control.is_some_and(|lent| lent.source) {
                        Ok(None)
                    } else {
                        connector.source(reuse_control, source_turn).map(Some)
                    };
                    let conns = src.and_then(|src| {
                        if control.is_some_and(|lent| !lent.source) {
                            return Ok((src, None));
                        }
                        if extra_upload_channel && setup.is_some() {
                            let dst = connector.dst_ep.connect_upload_channel(
                                connector.compress,
                                connector.destination.clone(),
                                connector.copy_sources.clone(),
                                &connector.setups,
                            )?;
                            return Ok((src, dst));
                        }
                        let dst = if opts.ssh_channels.claim_upload_login(id) {
                            connector.dst_ep.connect_upload_login(
                                connector.compress,
                                connector.destination.clone(),
                                connector.copy_sources.clone(),
                                &connector.setups,
                            )?
                        } else {
                            connector.destination(reuse_control, destination_turn)?
                        };
                        Ok((src, Some(dst)))
                    });
                    // Tests fail the first worker's connection once every file
                    // is finished or the copy has failed: "reject" as a
                    // receiver rejecting its handshake, anything else as an
                    // ordinary failure.
                    #[cfg(debug_assertions)]
                    let conns = match std::env::var("SYQ_TEST_FAIL_WORKER_AFTER_COPY") {
                        Ok(failure) if id == 0 => {
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_secs(60);
                            while !sched.finished()
                                && !sched.is_aborted()
                                && std::time::Instant::now() < deadline
                            {
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                            conns.and_then(|_| {
                                Err(if failure == "reject" {
                                    crate::conn::injected_worker_initialization_error()
                                } else {
                                    anyhow::anyhow!("injected worker connection failure")
                                })
                            })
                        }
                        _ => conns,
                    };
                    let (mut src, mut dst) = match conns {
                        Ok((_, None)) if control.is_none() => {
                            // The server refused the extra channel. Do not retry
                            // a login or fail a copy that has two senders.
                            gate.limit_resources(id);
                            gate.mark_absent(id);
                            return Ok(());
                        }
                        Ok(conns) => conns,
                        // The copy no longer needs this connection, so its
                        // failure cannot fail the copy, and a retry would
                        // only delay its end. A failed copy has reported
                        // its own error.
                        Err(_) if sched.finished() || sched.is_aborted() => {
                            gate.mark_absent(id);
                            return Ok(());
                        }
                        Err(error)
                            if crate::conn::is_tcp_congestion_error(&error)
                                || (crate::conn::is_worker_initialization_error(&error)
                                    && (!autotune || !crate::resources::exhausted(&error))) =>
                        {
                            gate.mark_failed(id);
                            if !gate.allowed(id) && debug() {
                                crate::output::diagnostic!(
                                    "syq: worker {id}: optional connection setup failed ({error:#})"
                                );
                            }
                            return if gate.allowed(id) { Err(error) } else { Ok(()) };
                        }
                        Err(error) => {
                            failures += 1;
                            if autotune && crate::resources::exhausted(&error) {
                                let limit = (gate.active() / 2).max(1);
                                if gate.limit_resources(limit) && !opts.quiet {
                                    progress.eprintln(&format!("syq: worker setup exhausted resources; continuing with at most {limit} workers ({error:#})"));
                                }
                                if !gate.connection_needed(id) {
                                    gate.mark_absent(id);
                                    return Ok(());
                                }
                            }
                            if failures >= CONNECTION_RECOVERY_ATTEMPTS {
                                gate.mark_failed(id);
                                if !gate.allowed(id) && debug() {
                                    crate::output::diagnostic!(
                                        "syq: worker {id}: optional connection setup failed ({error:#})"
                                    );
                                }
                                return if gate.allowed(id) { Err(error) } else { Ok(()) };
                            }
                            gate.mark_warming(id);
                            if !opts.quiet {
                                crate::output::diagnostic!(
                                    "syq: worker {id}: connection setup failed; retrying in {}s ({error:#})",
                                    1 << (failures - 1)
                                );
                            }
                            // Stops early when the copy ends; the loop then returns.
                            let _ = sched
                                .worker_setups()
                                .sleep(std::time::Duration::from_secs(1 << (failures - 1)));
                            continue;
                        }
                    };
                    let configured = src
                        .as_mut()
                        .map_or(Ok(()), |src| connector.configure_source(&mut **src))
                        .and_then(|()| {
                            dst.as_mut()
                                .map_or(Ok(()), |dst| connector.configure_destination(&mut **dst))
                        });
                    if let Err(error) = configured {
                        let unopened = UnopenedConnection::of(src.as_mut(), dst.as_mut());
                        let Some(unopened) = unopened else {
                            return Err(error);
                        };
                        drop((dst, src));
                        next = connector.after_unopened(unopened, error);
                        continue;
                    }
                    // The control has already been configured, and has been
                    // used to scan the source or inspect the destination.
                    let take_control = || {
                        control
                            .expect("control worker")
                            .conn
                            .lock()
                            .unwrap()
                            .take()
                            .context("control connection already in use")
                    };
                    let src = src.map_or_else(take_control, Ok)?;
                    let dst = dst.map_or_else(take_control, Ok)?;
                    let fast_batch_files = opts.tuning.batch_files.unwrap_or(FAST_BATCH_FILES);
                    let transport_paced = (opts.src_remote || opts.dst_remote)
                        && (!opts.src_remote || src.transport_paced())
                        && (!opts.dst_remote || dst.transport_paced());
                    if transport_paced && id == 0 && opts.verbose > 0 {
                        crate::output::diagnostic!(
                            "syq: Sender bandwidth cap counts compressed transport bytes: request-size={}, streaming-block-size={}; normal batching applies",
                            opts.write_size(opts.tuning.request_size(opts.block, None)),
                            opts.write_size(opts.tuning.streaming_request_size(opts.block, None)),
                        );
                    }
                    // A worker sharing the login can move to its own
                    // login when the copy grows large enough.
                    let shared = (src.shares_ssh_login(), dst.shares_ssh_login());
                    let on_shared_login = !shared_upload
                        && (shared.0 || shared.1)
                        && opts
                            .ssh_channels
                            .register_channel(id, startup, t0.elapsed());
                    let own_login = if on_shared_login {
                        let connector = connector.clone();
                        OwnLogin::Unopened(Box::new(move || {
                            connector.own_login(shared.0, shared.1)
                        }))
                    } else {
                        OwnLogin::None
                    };
                    let mut worker = Worker {
                        id,
                        compact_windows: false,
                        job_access: None,
                        src,
                        dst,
                        sched: sched.clone(),
                        progress: progress.clone(),
                        opts: opts.clone(),
                        bwlimit: if transport_paced {
                            None
                        } else {
                            bwlimit.clone()
                        },
                        gate: gate.clone(),
                        observation: None,
                        benchmark: Default::default(),
                        cached_clone_staging: false,
                        fast_batch_files,
                        one_request: false,
                        staged_apart: false,
                        answered: std::time::Instant::now(),
                        batch_budget: match control {
                            Some(lent) if lent.is_far => WorkBudget::small_copy(),
                            _ => WorkBudget::default(),
                        },
                        sharing: None,
                        range_budget: None,
                        setup_latency: None,
                        comparison: Default::default(),
                        setup_elapsed: t0.elapsed(),
                        publications: Default::default(),
                        on_shared_login,
                        own_login,
                        leaving_shared_login: false,
                        allowance_share: None,
                        lent: control.map(|lent| lent.source),
                        closing: false,
                    };
                    worker.pair_connections();
                    #[cfg(debug_assertions)]
                    crate::fsops::record_test_event(
                        "SYQ_TEST_WORKER_EVENTS",
                        format_args!("connected {id} 0"),
                    )?;
                    if debug() {
                        crate::output::diagnostic!(
                            "syq: worker {id} connected in {:.2}s",
                            t0.elapsed().as_secs_f64()
                        );
                    }
                    let result = worker.run(setup.take());
                    if let Some(benchmark) = &opts.benchmark {
                        benchmark.lock().unwrap().add(worker.benchmark);
                    }
                    if let Some(lent) = control.filter(|lent| lent.may_be_lost) {
                        if result.is_err() && worker.transport_dead() {
                            lent.was_lost.store(true, Relaxed);
                            control = None;
                        }
                    }
                    if let Some(control) = control {
                        // The control owns the receiver's stages. Reconnecting
                        // it as an ordinary worker could lose that ownership.
                        // Never issue a best-effort stats RPC before returning
                        // the connection: its reply could outlive the timeout.
                        if let Err(error) = result {
                            sched.abort();
                            gate.mark_failed(id);
                            return Err(error.context(if id == CONTROL_WORKER {
                                "SSH upload on destination control"
                            } else {
                                "copy on the control connection"
                            }));
                        }
                        let (lent, mut own) = if control.source {
                            (worker.src, worker.dst)
                        } else {
                            (worker.dst, worker.src)
                        };
                        *control.conn.lock().unwrap() = Some(lent);
                        gate.mark_absent(id);
                        own.detach();
                        return Ok(());
                    }
                    let invalid_range = result
                        .as_ref()
                        .is_err_and(|error| error.is::<RangeReplyMismatch>());
                    if collect_tcp_stats && !invalid_range {
                        let stats = worker.collect_transport_stats();
                        transport_stats.lock().unwrap().extend(stats);
                    }
                    let dropped = result.is_err() && !invalid_range && worker.transport_dead();
                    let unopened = dropped
                        .then(|| {
                            UnopenedConnection::of(Some(&mut worker.src), Some(&mut worker.dst))
                        })
                        .flatten();
                    match result {
                        Ok(()) if worker.leaving_shared_login => {
                            // Use the ordinary login retry limit even if the
                            // plan later suggests sharing this worker again.
                            allow_planned_sharing = false;
                            for spec in [&src_ep, &dst_ep].into_iter().filter_map(real_remote_spec)
                            {
                                spec.set_ssh_multiplexing(false);
                            }
                            worker.src.detach();
                            worker.dst.detach();
                            gate.mark_warming(id);
                        }
                        Ok(()) if worker.is_outdated() => {
                            worker.src.detach();
                            worker.dst.detach();
                            gate.mark_warming(id);
                        }
                        Ok(()) => {
                            gate.mark_absent(id);
                            worker.src.detach();
                            worker.dst.detach();
                            return Ok(());
                        }
                        Err(_) if dropped && worker.was_ended() => {
                            // Another kind of connection is faster. As below, let
                            // go of what the receiver has first.
                            drop(worker.dst);
                            drop(worker.src);
                            gate.mark_warming(id);
                        }
                        Err(error) if unopened.is_some() => {
                            drop(worker.dst);
                            drop(worker.src);
                            gate.mark_warming(id);
                            let unopened = unopened.expect("just seen");
                            next = connector.after_unopened(unopened, error);
                        }
                        Err(error) if dropped => {
                            let lost = [&worker.src, &worker.dst].into_iter();
                            let lost = lost.filter(|conn| conn.is_dead());
                            let worked = lost.map(|conn| conn.worked_for()).min();
                            // A lost source can leave an open destination
                            // stream. Release it before the reconnect delay
                            // so a retry can resume its received prefix.
                            drop(worker.dst);
                            drop(worker.src);
                            let now = progress.kept();
                            let further = now > kept;
                            kept = kept.max(now);
                            let steady = further && worked >= Some(steady_connection());
                            failures = if steady { 1 } else { failures + 1 };
                            if failures >= CONNECTION_RECOVERY_ATTEMPTS {
                                gate.mark_failed(id);
                                return Err(error);
                            }
                            gate.mark_warming(id);
                            if !opts.quiet {
                                crate::output::diagnostic!(
                                    "syq: worker {id}: connection dropped; reopening in {}s ({error:#})",
                                    1 << (failures - 1)
                                );
                            }
                            let _ = sched
                                .worker_setups()
                                .sleep(std::time::Duration::from_secs(1 << (failures - 1)));
                        }
                        Err(error) => {
                            gate.mark_failed(id);
                            return Err(error);
                        }
                    }
                }
            };
            let spawned = if refused {
                Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
            } else {
                let ended = failed_schedule.clone();
                std::thread::Builder::new().spawn(move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                        .unwrap_or_else(|panic| {
                            // The worker may hold files its peers would
                            // wait for forever: stop the copy at once.
                            ended.abort();
                            Err(anyhow::anyhow!(
                                "internal error: a transfer worker panicked: {}",
                                panic_message(panic.as_ref())
                            ))
                        });
                    // A worker that leaves because the copy ended releases the
                    // join from waiting on peers that are still connecting.
                    ended.worker_exited(result.is_err());
                    result
                })
            };
            match spawned {
                Ok(thread) => workers.lock().unwrap().push(thread),
                Err(error) if autotune && id > 0 => {
                    admission.mark_absent(id);
                    let limit = (id / 2).max(1);
                    if admission.limit_resources(limit) && !quiet {
                        failed_progress.eprintln(&format!("syq: cannot start another worker; continuing with at most {limit} workers ({error})"));
                    }
                }
                Err(error) => {
                    admission.mark_failed(id);
                    failed_schedule.abort();
                    failed_progress.error(&format!("syq: cannot start copy worker: {error}"));
                }
            }
        })
    };
    let transport_profile = |all_remote_endpoints_use_tcp: bool| -> tune::TransportProfile {
        if !(src_ep.is_remote() || dst_ep.is_remote()) {
            tune::TransportProfile::Local
        } else if all_remote_endpoints_use_tcp {
            tune::TransportProfile::Tcp
        } else {
            tune::TransportProfile::Ssh
        }
    };
    let tuner: Mutex<Option<std::thread::JoinHandle<tune::Policy>>> = Mutex::new(None);
    let reserved_ssh_update = std::cell::Cell::new(false);
    // What an earlier copy taught, for the tuner that `spawn_workers` starts.
    let remembered = std::cell::OnceCell::new();
    let spawn_workers = |initial: usize,
                         refine_start: Option<usize>,
                         profile: tune::TransportProfile| {
        gate.set_active(initial);
        let initial = gate.active();
        if let Some(history) = progress.tuning_history.get() {
            history.event(
                "workers_start",
                serde_json::json!({"workers":initial,"active":initial,"automatic":autotune}),
            );
        }
        for id in gate.begin_warming(initial) {
            spawn_worker(id);
        }
        if autotune {
            let (gate, sched, progress, spawn_worker) = (
                gate.clone(),
                sched.clone(),
                progress.clone(),
                spawn_worker.clone(),
            );
            let n0 = gate.active();
            let maximum_workers = maximum_workers.min(gate.resource_limit());
            let policy = if reserved_ssh_update.get() && opts.src_remote {
                // Parking a download worker can discard data already in
                // flight. Upload workers can hand back unclaimed ranges.
                tune::Policy::new(n0, n0, n0)
            } else if refine_start == Some(n0) {
                tune::Policy::refine(n0, tune::MIN, maximum_workers)
            } else {
                tune::Policy::new(n0, tune::MIN, maximum_workers)
            }
            .with_transport(profile);
            let policy = match remembered.get() {
                Some(hint) => policy.remembering(hint, profile.default_start()),
                None => policy,
            };
            *tuner.lock().unwrap() = std::thread::Builder::new()
                .spawn(move || tune::run(policy, gate, sched, progress, |id| spawn_worker(id)))
                .inspect_err(|error| {
                    if debug() {
                        crate::output::diagnostic!(
                            "syq: cannot start tuner; continuing at the starting worker count ({error})"
                        );
                    }
                })
                .ok();
        }
    };
    let tcp_ports = use_tcp.then(|| parse_ports(&args.tcp_ports)).transpose()?;
    let mut requested_tcp_listeners = Vec::new();
    // A shared budget needs a reply from the source before its listener.
    // Otherwise that is requested along with registering the sources, and so
    // are their scans if nothing else can come before.
    let source_goes_ahead =
        opts.src_remote && !opts.restricted_source && early_sources.is_none() && !is_paced;
    let scan_at_once =
        source_goes_ahead && scans_registered && !helpers_hold_the_only_tcp_port(tcp_ports);
    let last_listing = last_listing.filter(|_| scan_at_once || uploads_whole);
    let (registered_sources, small_entries) = match early_sources {
        Some(SmallCopySources { roots, entries, .. }) => (roots, entries),
        None => {
            #[cfg(debug_assertions)]
            let requested = |what: &str| {
                crate::fsops::record_test_event("SYQ_TEST_SOURCE_REQUESTS", format_args!("{what}"))
            };
            let registration = request_source_roots(
                &mut *src_ctl,
                srcs,
                &args,
                source_shared_workers,
                source_independent_handoff_workers,
            )?;
            #[cfg(debug_assertions)]
            requested("register")?;
            // After the registration, which counts what the source has open.
            if let (true, Some(ports), Endpoint::Remote(spec)) =
                (source_goes_ahead, tcp_ports, &src_ep)
            {
                #[cfg(debug_assertions)]
                requested("listen")?;
                match spec.request_tcp_listener(
                    &mut *src_ctl,
                    args.no_tcp_encryption,
                    ports,
                    args.tcp_congestion.as_deref(),
                    None,
                ) {
                    Ok(requested) => requested_tcp_listeners.push((true, spec.clone(), requested)),
                    Err(error) => {
                        handle_tcp_setup_error(&args, spec, ports, error, &sched, &progress)?
                    }
                }
            }
            if scan_at_once {
                #[cfg(debug_assertions)]
                requested("scan")?;
                // What one worker would receive over this connection anyway.
                // Larger files are not copied in a batch.
                let bytes = bytes_ahead(&opts, tcp_ports.is_some(), false)
                    .min(fast_file_size_limit(&opts, None));
                let contents = if contents_ahead {
                    let last = last_listing.as_ref();
                    early_contents::wanted(&args, &opts, (srcs, dst), last, bytes)
                } else {
                    None
                };
                let contents = contents.map(|wanted| (wanted, opts.listed_contents.clone()));
                let selected = |source: &Location| (source.path.clone(), source.selection);
                src_ctl.scan_registered(
                    srcs.iter().map(selected).collect(),
                    srcs.iter().any(follows_source),
                    &opts.ignore,
                    contents,
                )?;
            }
            let roots = take_source_roots(&mut *src_ctl, registration, srcs, &args)?;
            if scan_at_once {
                let sources = roots.iter().map(|root| root.selection.clone());
                src_ctl.registered_scans_are_of(sources.collect());
            }
            (roots, None)
        }
    };
    let source_filesystem = registered_sources
        .first()
        .and_then(|root| root.filesystem.clone())
        .filter(|first| {
            registered_sources
                .iter()
                .all(|root| root.filesystem.as_ref() == Some(first))
        });
    if opts.moving {
        let devices = |of_kind: fn(&str) -> bool| {
            let filesystems = registered_sources
                .iter()
                .filter_map(|root| root.filesystem.as_ref());
            let devices = filesystems
                .filter(|filesystem| of_kind(&filesystem.kind))
                .map(|filesystem| filesystem.device);
            devices.collect()
        };
        opts.numbered_devices
            .set(devices(crate::fsops::kind_numbers_files))
            .expect("source devices set once");
        opts.cards
            .set(devices(syq_rooted::fs_caps::kind_is_card))
            .expect("source devices set once");
    }
    source_roots
        .set(registered_sources)
        .expect("source roots set once");
    if let Some(removals) = &opts.source_removals {
        let Endpoint::Local { descriptor_session } = &src_ep else {
            bail!("--remove-source-files supports only local sources");
        };
        removals.pin(
            descriptor_session,
            source_roots.get().expect("source roots registered"),
        )?;
    }
    // Configure each network leg before selecting TCP or SSH. Source helpers
    // share one mapped budget; coordinator sends share one local budget. The
    // sender paces on every route: a receiving machine's socket and the TCP
    // connections it opens, and a restricted receiver, are paced like any
    // other connection, and a source that a receiving machine or an enrolled
    // receiver approved paces its own sends at the rate its command states.
    // With a separate timing session, `nice` also sets this budget's rate.
    let bandwidth = Some(args.transfer.bwlimit_bytes).filter(|rate| *rate > 0);
    let transport_budget = bandwidth
        .or(session_nice.map(|_| u64::MAX))
        .filter(|_| opts.src_remote || opts.dst_remote)
        .map(|rate| Arc::new(crate::bwlimit::transport::Budget::new(rate)));
    if let Some(budget) = &transport_budget {
        for (ep, ctl, source) in [
            (&src_ep, &mut src_ctl, true),
            (&dst_ep, &mut dst_ctl, false),
        ] {
            if let Some(spec) = real_remote_spec(ep) {
                let remote_budget = if source {
                    let rate = budget.limit();
                    // Unless its login takes no session that could tell.
                    let gently = session_nice.is_some() && spec.can_share_login();
                    let reply = ctl.call(Request::CreateSendBudget { rate, gently })?;
                    Some(send_budget(reply)?)
                } else {
                    if session_nice.is_some() {
                        budget.start_gently();
                    }
                    None
                };
                // Count one data leg: destination sends for pushes/relays,
                // source receipts for pulls. A relay must not count twice, but a
                // nice one has to know how fast each leg is.
                let activity = if !source || !opts.dst_remote {
                    Some(progress.tuning_transport_bytes.clone())
                } else {
                    session_nice.map(|_| Arc::default())
                };
                *spec.pacing.lock().unwrap() = Some(crate::conn::TransportPacing {
                    activity,
                    budget: budget.clone(),
                    remote_sender: source,
                    remote_budget,
                    is_capped: bandwidth.is_some(),
                    scheduler: Arc::downgrade(&sched),
                });
            }
        }
    }
    drop(planning);
    // The directory of a small copy that was not finished, and the session
    // that keeps it open, so that its inode number stays its own.
    let mut offered_directory = None;
    let mut offered_session = None;
    // The bounded offer replaces the destination configuration turn. Its
    // selected payloads use this control connection without data workers.
    if small_copy_candidate {
        let outcome = attempt_small_copy(
            &args,
            &opts,
            srcs,
            dst,
            &src_ep,
            &dst_ep,
            &mut *dst_ctl,
            source_roots.get().expect("source roots registered"),
            small_entries,
            transport_budget
                .as_ref()
                .map(|budget| (budget.clone(), Arc::downgrade(&sched))),
            &progress,
            t0,
        )?;
        match outcome {
            SmallCopy::Done(code) => {
                src_ctl.detach();
                dst_ctl.detach();
                return Ok(code);
            }
            SmallCopy::Reconnect(directory) if args.receiver.restricted_grant.is_none() => {
                offered_directory = directory;
                let _setup = progress.clock.setup.begin();
                let session = copy_control(&dst_ep, &args)?;
                offered_session = Some(std::mem::replace(&mut dst_ctl, session));
            }
            // A restricted receiver's session is as it was before the
            // shortcut, so its copy goes on over its one control connection.
            SmallCopy::Declined | SmallCopy::Reconnect(_) => {
                dst_ctl.send_expecting_ok(transfer_hashing(&dst_ep, &args), "configure hashing")?;
            }
        }
    }
    // A successful control-connection copy has no workers or tuning decisions.
    // Start history only if the offer declined and the worker path will run.
    start_tuning_history(&progress, history_details);
    if let Some(history) = progress.tuning_history.get() {
        gate.set_history(history.clone());
    }
    let setup = progress.clock.setup.begin();
    // A nice copy has to know how fast its data arrives there.
    let destination_budget = match real_remote_spec(&dst_ep).filter(|_| session_nice.is_some()) {
        Some(_) => {
            let (rate, gently) = (u64::MAX, false);
            Some(dst_ctl.send_pending(Request::CreateSendBudget { rate, gently })?)
        }
        None => None,
    };
    // The listener requests share a round trip with the destination root
    // stat; their replies are read once the stat returns.
    if let Some(ports) = tcp_ports {
        for (source, ep, ctl) in [
            (true, &src_ep, &mut src_ctl),
            (false, &dst_ep, &mut dst_ctl),
        ] {
            if source && source_goes_ahead {
                continue;
            }
            if let Endpoint::Remote(spec) = ep {
                match spec.request_tcp_listener(
                    &mut **ctl,
                    args.no_tcp_encryption,
                    ports,
                    args.tcp_congestion.as_deref(),
                    spec.pacing.lock().unwrap().clone(),
                ) {
                    Ok(requested) => {
                        requested_tcp_listeners.push((source, spec.clone(), requested))
                    }
                    Err(error) => {
                        handle_tcp_setup_error(&args, spec, ports, error, &sched, &progress)?
                    }
                }
            }
        }
    }
    drop(setup);
    let planning = Some(progress.clock.planning.begin());
    // One spelling for the destination root: every derived key — claims,
    // delete roots, destination-walk paths, receiver-computed sidecar names —
    // flows from this, and the receiver rebuilds paths through `Path`, which
    // silently drops `.` components and duplicate slashes. Cleaning here
    // (lexically only; symlinks stay the self-copy guard's business) keeps
    // `dst`, `dst/`, `dst/.` and `dst//` from producing keys that disagree.
    let operator_dst_root = clean_root(&dst.path);
    // A final ".." always names a parent. Reject it in planning too, so
    // previews and copies that need no writes agree with exclusive mkdir.
    if args.native.placement == Placement::Into
        && args.native.target_existence == Existence::New
        && (operator_dst_root == b".." || operator_dst_root.ends_with(b"/.."))
    {
        return Err(new_target_exists(&display_plan_target(
            dst,
            &operator_dst_root,
            &args,
        )));
    }
    // Only exact placement onto bare `~` needs the receiver's canonical
    // spelling: it names HOME rather than a literal leaf. Other placements
    // keep the operator's spelling; registration handles their path policy.
    let expand_exact_home = args.native.interface != Interface::Rsync
        && args.native.placement == Placement::As
        && args.receiver.restricted_grant.is_none()
        && operator_dst_root == b"~";
    // Under `all`, before anything looks the destination up, the owned
    // directories on the way to it get the owner access reaching it and
    // creating its missing parents needs. The receiver keeps their modes
    // until the copy ends. A restricted receiver walks only from the
    // directory it was enrolled for down.
    let destination_path_prepared = widens_destination_container(&opts);
    if destination_path_prepared {
        match ok(
            dst_ctl.call(Request::PrepareDestinationPath {
                path: operator_dst_root.clone(),
                symlink_policy: opts.operator_symlink_policy,
                create_missing: !args.existing,
            })?,
            "prepare the destination path",
        )? {
            Response::Ok => {}
            other => bail!("unexpected response {other:?}"),
        }
    }
    // Whether the copy fills or goes into a destination that is missing,
    // rather than creating one file there.
    let missing_is_dir = match args.native.placement {
        Placement::Into => true,
        Placement::As => false,
        Placement::Rsync => {
            multiple_source_operands || dst.copies_contents() || args.files_from.is_some()
        }
    };
    // The directory `--into-new` names is created without replacing
    // anything: one another program creates there after it was found missing
    // is refused as an earlier one is.
    let root_create_condition = if args.native.target_existence == Existence::New
        && missing_is_dir
        && crate::checks::enabled(crate::checks::Check::ExistingFileConditions)
    {
        TargetCondition::Absent
    } else {
        TargetCondition::Any
    };
    // A directory target takes a contents source's metadata, which the
    // planner sends only once it has scanned the source root. When its
    // permissions or group are copied, create the root private until they
    // have landed; the value is the mode it would otherwise have been
    // created with. Otherwise `syq rsync` creates it as rsync creates any
    // new directory: with its source's mode and owner access, which it
    // loses at the end if its source has none, so an interrupted copy
    // leaves it as it ends. Native cp creates it as `mkdir` does.
    let contents_source = srcs.iter().position(Location::copies_contents).filter(|_| {
        missing_is_dir
            && !args.dry_run
            && !args.existing
            && args.files_from.is_none()
            && args.mapping.input.is_none()
    });
    let new_root_is_private =
        contents_source.is_some() && opts.flags & (flags::MODE | flags::GROUP) != 0;
    // Registering the source root read its mode, so this takes no lookup.
    let root_source_mode = contents_source
        .filter(|_| !new_root_is_private && opts.rsync_creation)
        .and_then(|index| {
            source_roots.get().expect("source roots registered")[index].directory_mode
        });
    let new_directory_mode = if new_root_is_private {
        0o700
    } else {
        root_source_mode.unwrap_or(NEW_DIRECTORY_MODE)
    };
    // The receiver of a copy to a remote destination looks the destination up
    // and prepares the directory the copy writes into in one round trip. It
    // also creates that directory if it is missing, unless something can still
    // stop the copy before then.
    let prepares_destination = args.receiver.restricted_grant.is_none()
        && dst.is_remote()
        && !srcs[0].is_remote()
        && !expand_exact_home
        && !args.existing;
    // A source directory is held open, so nothing can take its place. If there are
    // several files, the directory waits for the scan anyway.
    let one_named_file = !defer_destination_mutations
        && source_roots
            .get()
            .expect("source roots registered")
            .iter()
            .any(|root| root.expected_leaf.is_some());
    // Once a directory that must be new exists, the same command fails.
    // So confirm the source before creating it.
    let confirms_sources = one_named_file
        && args.native.placement == Placement::Into
        && args.native.target_existence == Existence::New;
    // Nor should another copy leave a new directory if its source has gone away. For
    // one on this machine, finding that out takes no round trip.
    let looks_for_source = one_named_file
        && prepares_destination
        && !args.dry_run
        && args.native.placement != Placement::Rsync;
    let mut confirmed = None;
    let mut created_destination = None;
    let mut prepared_destination = None;
    let sampled = std::cell::OnceCell::new();
    let local_estimate = || {
        *sampled.get_or_init(|| local_capacity.unwrap_or_else(crate::resources::Capacity::local))
    };
    let mut foreseen = None;
    let mut root_before = None;
    // Whether one of them could not be read any more.
    let lost_source = std::cell::Cell::new(false);
    // Where the sources go. For a file that `rsync` copies, that can depend on what
    // is at the destination. The receiver is told no names for a copy that will not
    // take place, or if a source itself may be left out.
    let foreseen_names = |src_ctl: &mut dyn Conn,
                          dst_ctl: &mut dyn Conn,
                          sends_ahead: bool,
                          last: Option<last_listing::Time>| {
        // Tests of what a copy does without it.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_NOTHING_FORESEEN").is_some() {
            return None;
        }
        let roots = source_roots.get()?;
        let several = srcs.len() > 1;
        let is_directory = |root: &RegisteredSourceRoot| root.directory_mode.is_some();
        // What one source holds has no name of its own.
        let is_unnamed = |it: &Location| it.copies_contents() || it.basename().is_empty();
        if several && srcs.iter().any(is_unnamed)
            || !opts.recursive && roots.iter().any(is_directory)
            || opts.may_leave_out_any(srcs)
            || opts.looks_up_in_steps()
            || check_native_sources(&args, srcs, roots).is_err()
            || args.copy_policy.prune_before
            || args.files_from.is_some()
            || args.mapping.input.is_some()
        {
            return None;
        }
        let exact = args.native.placement == Placement::As;
        let sources = srcs.iter().zip(roots).map(|(source, root)| {
            let target = if source.copies_contents() || exact {
                operator_dst_root.clone()
            } else {
                join(&operator_dst_root, &source.basename())
            };
            let root = (source.path.clone(), Some(root.selection.clone()));
            foreseen::Source { root, target }
        });
        let on_network = || (roots.iter()).any(|root| may_be_network(root.filesystem.as_ref()));
        // Whatever else the copy does with a file that is there already is for
        // the planner to decide.
        let mut told_rule = rule_but_for_conditions(&args, &opts);
        // As `Planner::in_place_allowed`.
        if let Some(rule) = &mut told_rule {
            let is_new_target = opts.new_target && exact && !is_directory(&roots[0]);
            rule.new_in_place &= !is_new_target;
        }
        // What a worker compares before it replaces it.
        let hashes = told_rule.is_some_and(|rule| !rule.keeps_all) && opts.reuses_blocks();
        let rule = replace_rule(&args, &opts);
        let hash_block = hashes.then(|| small_compare::patch_block(&opts));
        // Whether contents differ can only tell a receiver that may hash them. It need
        // not if it writes only where nothing is.
        let existence = args.native.target_existence;
        let is_new = existence == Existence::New;
        let is_free = is_new || opts.only_where_free();
        // Nor does it matter to a copy that refuses to replace anything.
        let refuses =
            opts.protects_existing_contents() && opts.expressions.update.is_none() && !opts.inplace;
        let sends_ahead = sends_ahead
            && (refuses
                || rule.is_some_and(|it| it.trusts_time || it.keeps_all || hashes || is_free))
            && !opts.inode_preservation.any()
            && !opts.sparse
            && !opts.snapshots.enabled()
            // Workers then connect in any case, and would find nothing to do.
            && !destination_path_prepared
            && args.transfer.tuning_options.is_none()
            && !progress.observations.enabled.load(Relaxed)
            && !on_network();
        // Tests of what comes after that, or of a lack of TCP that is to stop
        // the copy before it changes anything.
        #[cfg(debug_assertions)]
        let sends_ahead = sends_ahead
            && std::env::var_os("SYQ_TEST_NO_SENT_AHEAD").is_none()
            && std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_none();
        // Nothing is in a new directory, so this only serves to send something
        // along, and only if nothing but a new one can take it.
        let must_be_new = exact || root_create_condition == TargetCondition::Absent;
        if is_new && !(sends_ahead && must_be_new) {
            return None;
        }
        // The planner receives a scan in other batches if memory is short,
        // which it knows once it knows the destination
        // (`Sched::scan_batches`). Then this one reads less ahead.
        let short = automatic_scan && !on_network() && {
            let (estimate, room) = local_estimate();
            estimate.job_limit(false, room) < 2 * crate::scan::BATCH
        };
        src_ctl.set_scan_batches(if short {
            crate::scan::Batching::Remote
        } else {
            crate::scan::Batching::Normal
        });
        let offer = sends_ahead.then(|| ahead::Offer {
            opts: &opts,
            since: last,
            bytes: bytes_ahead(&opts, use_tcp, !is_new),
            most: transport_budget.as_ref().map_or(u64::MAX, |budget| {
                if session_nice.is_some() {
                    budget.start_gently();
                }
                // If that is in vain, it does not take long.
                budget.rate() / 10
            }),
            is_new,
            new_target: is_new && exact && is_directory(&roots[0]),
            prunes: opts.delete.then_some(match opts.delete_excluded {
                true => &[],
                false => &opts.ignore[..],
            }),
        });
        let (mut names, chosen) = foreseen::scan_ahead(
            src_ctl,
            dst_ctl,
            sources.collect(),
            &opts.ignore,
            &foreseen::Telling {
                or_root: args.native.placement == Placement::Rsync
                    && !several
                    && !is_directory(&roots[0]),
                links: opts.links,
                specials: opts.devices,
                compress: args.compress,
                rule: told_rule.unwrap_or_default(),
                hash_block,
                selects: &|source, entry| opts.selects(entry, &srcs[source].path).ok(),
                takes_size: &|size| opts.takes_size(size),
                hardlinks: opts.hardlinks,
                ahead: offer,
            },
        )?;
        let goes_on = |found| {
            let how = (multiple_source_operands, missing_is_dir);
            goes_into(&args, (dst, &operator_dst_root), found, how).is_ok()
        };
        let goes_on = crate::proto::GoesOn {
            missing: goes_on(None),
            directory: goes_on(Some(Kind::Dir)),
            other: goes_on(Some(Kind::File)),
        };
        let ahead = chosen.map(|chosen| chosen.read(src_ctl, roots, &opts, goes_on));
        let ahead = ahead.transpose().and_then(|ahead| {
            // Not all of them are read, and the same command could not be used again.
            if is_new {
                confirm_sources(src_ctl, srcs, roots, &args, false)?;
            }
            Ok(ahead.flatten())
        });
        let Ok(ahead) = ahead else {
            // Look at them again before the destination is created for them.
            lost_source.set(true);
            src_ctl.queue_scans(Vec::new(), (&[], false)).ok()?;
            return None;
        };
        if is_new && ahead.is_none() {
            return None;
        }
        names.strict_metadata = looks_up_strictly(&opts);
        names.preview = opts.dry_run;
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_FORESEEN_LOOKUPS",
            format_args!("told {}", names.directories.len() + names.others.len()),
        );
        Some((names, ahead))
    };
    // A restricted receiver finds the directory to inspect by itself, whatever
    // the lookup below says of the destination, so both take one round trip.
    let requested_filesystem = (args.receiver.restricted_grant.is_some() && !args.existing)
        .then(|| {
            dst_ctl.send_pending(Request::DestinationFilesystemInfo {
                check_empty: true,
                target: None,
            })
        })
        .transpose()?;
    let (dst_root, mut dst_root_entry) = if expand_exact_home {
        let (entry, canonical) = stat_and_canonicalize(&mut *dst_ctl, &operator_dst_root)?;
        (canonical.as_os_str().as_bytes().to_vec(), entry)
    } else {
        // Only a missing entry establishes a fresh destination. In particular,
        // permission denial must not bypass existing-file selection policies.
        let entry = if prepares_destination {
            if confirms_sources || looks_for_source {
                confirmed = Some(confirm_sources(
                    &mut *src_ctl,
                    srcs,
                    source_roots.get().expect("source roots registered"),
                    &args,
                    !confirms_sources,
                ));
            }
            // The receiver can still refuse these settings, in replies that
            // are read after this one.
            let settings_can_fail =
                args.tcp_congestion.is_some() || opts.inode_preservation.crtimes;
            let mut may_change = !args.dry_run
                && offered_directory.is_none()
                && !settings_can_fail
                && confirmed.as_ref().is_none_or(Result::is_ok)
                && check_native_sources(
                    &args,
                    srcs,
                    source_roots.get().expect("source roots registered"),
                )
                .is_ok();
            let within = match args.native.placement {
                Placement::Into => DestinationDirectory::Root,
                Placement::As => DestinationDirectory::Parent(parent_path(&operator_dst_root)),
                Placement::Rsync => DestinationDirectory::ByType {
                    parent: parent_path(&operator_dst_root),
                    create_root: missing_is_dir,
                },
            };
            hold_after_target_precondition_for_test(&args)?;
            let last = last_listing.as_ref().and_then(|last| last.latest_change());
            let (mut names, ahead) =
                foreseen_names(&mut *src_ctl, &mut *dst_ctl, may_change, last).unzip();
            let ahead = ahead.flatten();
            if lost_source.get() && confirmed.is_some() {
                let roots = source_roots.get().expect("source roots registered");
                let again = confirm_sources(&mut *src_ctl, srcs, roots, &args, !confirms_sources);
                may_change &= again.is_ok();
                confirmed = Some(again);
            }
            // No two of the sources have the same destination if these are known.
            let creates = may_change
                && (!defer_destination_mutations || names.is_some())
                && args.native.target_existence != Existence::Existing;
            let (ahead, files) = ahead.unzip();
            let told = ahead.as_ref().map(|ahead| ahead::Told {
                directories: ahead.directories.clone(),
                new_target: ahead.new_target,
                files: files.unwrap_or_default(),
            });
            // Only file data is paced, as in the workers' connections.
            let budget = transport_budget.as_ref();
            let budget = budget.filter(|_| ahead.as_ref().is_some_and(|it| !it.files.is_empty()));
            let paced = budget
                .map(|budget| dst_ctl.pace_outgoing(budget.clone(), Arc::downgrade(&sched)))
                .transpose()?;
            let prepared = prepare_destination(
                &mut *dst_ctl,
                &operator_dst_root,
                within,
                opts.operator_symlink_policy,
                opts.widen_dirs != WidenDirs::All,
                creates.then_some(NewDestinationDirectory {
                    mode: new_directory_mode,
                    require_absent: root_create_condition == TargetCondition::Absent,
                }),
                (names.clone(), ahead),
            );
            if let Some(paced) = paced {
                dst_ctl.end_outgoing_pacing(paced);
            }
            prepared.map(|mut prepared| {
                let selected = prepared.selected.as_mut();
                let done = selected.and_then(|selected| selected.ahead.take());
                let found = prepared.selected.as_mut().and_then(|s| s.found.take());
                let is_root = prepared.selected.as_ref().is_none_or(|s| s.is_root);
                if let Some(names) = &mut names {
                    names.settle(&operator_dst_root, is_root);
                }
                let created = match prepared.selected.as_ref().map(|s| &s.created) {
                    Some(Some(Ok(created))) if created.created => Some(&created.entry),
                    _ => None,
                };
                // An empty directory with an exact name is looked up in the one it is in.
                let filesystem = prepared.selected.as_ref().map(|s| s.filesystem.as_ref());
                let filesystem = filesystem.flatten().and_then(Option::as_ref);
                let is_empty = || filesystem.is_some_and(|it| it.empty == Some(true));
                if created.is_none() && done.is_some() && (found.is_none() || is_empty()) {
                    root_before.clone_from(&prepared.entry);
                }
                if let (Some(names), Some(told), Some(done), Some(sent)) =
                    (&names, told, done, dst_ctl.requests_sent())
                {
                    let (directory, there) = match is_root {
                        true => (operator_dst_root.clone(), prepared.entry.as_ref()),
                        false => (parent_path(&operator_dst_root), None),
                    };
                    let root = (&directory[..], created.is_some(), created.or(there));
                    let found = found.as_ref();
                    let directories =
                        crate::fsops::ahead::Directories::new(&names.directories, root, found);
                    if let Some(directories) = directories {
                        opts.done_ahead
                            .keep(names, directories, told, done, found, sent);
                    }
                }
                if let (Some(names), Some(mut found)) = (names, found) {
                    let hashes = std::mem::take(&mut found.hashes);
                    opts.hashed_ahead.keep(&names, hashes);
                    // As `Planner::other_requests` counts them.
                    let sent = if opts.dry_run {
                        Some(0)
                    } else {
                        dst_ctl.requests_sent()
                    };
                    foreseen = sent.and_then(|sent| early_lookups::Known::new(names, found, sent));
                }
                prepared_destination = prepared.selected;
                prepared.entry
            })
        } else {
            // A restricted receiver prepares the destination by itself. What the plan
            // asks first can go along with looking at that all the same.
            let looks_up =
                args.receiver.restricted_grant.is_some() && dst.is_remote() && !srcs[0].is_remote();
            let names = looks_up
                .then(|| foreseen_names(&mut *src_ctl, &mut *dst_ctl, false, None))
                .flatten();
            let lookup = names.and_then(|(names, _)| {
                let (directories, others) = (&names.directories, &names.others);
                let request = Request::plan_batch(directories, others, names.strict_metadata)?;
                let sent = dst_ctl.send_pending(request);
                Some(sent.map(|reply| (names, reply)))
            });
            let lookup = lookup.transpose()?;
            let entry = inspect_placement_target(&mut *dst_ctl, &operator_dst_root);
            if let (Some((names, reply)), Ok(entry)) = (lookup, &entry) {
                // If it fails, the planner asks again and reports that.
                let found = match dst_ctl.take_reply(reply)? {
                    Response::BatchPlan {
                        directories,
                        others,
                    } => Some(FoundEntries {
                        directories,
                        others,
                        hashes: Vec::new(),
                    }),
                    _ => None,
                };
                let is_directory = entry.as_ref().is_some_and(|it| it.kind == Kind::Dir);
                // If not, a file that `rsync` copies goes to the root itself.
                let is_right = is_directory || !names.or_root;
                let sent = match opts.dry_run {
                    true => Some(0),
                    false => dst_ctl.requests_sent(),
                };
                foreseen = (found.filter(|_| is_right).zip(sent))
                    .and_then(|(found, sent)| early_lookups::Known::new(names, found, sent));
            }
            entry
        }
        .map_err(|error| with_failure_hint(&opts, error))?;
        // Rsync retains its destination-directory compatibility rule. Native
        // container placement follows links only under the destination policy;
        // exact placement preserves the final directory entry. A restricted
        // receiver follows them itself, and shows the directory they lead to
        // at the signed destination.
        if args.native.interface == Interface::Rsync {
            follow_dir_symlink(&mut *dst_ctl, &operator_dst_root, entry)?
        } else if args.follows_native_destination_paths()
            && args.native.placement == Placement::Into
            && args.receiver.restricted_grant.is_none()
        {
            follow_container_symlink(
                &mut *dst_ctl,
                &operator_dst_root,
                entry,
                args.native.target_existence != Existence::Existing,
            )?
        } else {
            (operator_dst_root.clone(), entry)
        }
    };
    if debug() {
        crate::output::diagnostic!(
            "syq: destination stat complete at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    // Source registration and destination inspection have now consumed both
    // setup replies, including a replacement control after a declined offer.
    let endpoints = src_ctl.capacity().combine(dst_ctl.capacity());
    let mut round_trip = None;
    for (remote, control) in [
        (opts.src_remote, &mut src_ctl),
        (opts.dst_remote, &mut dst_ctl),
    ] {
        // A local receiver's reply says nothing about the link.
        if remote {
            let time = control.take_timed_round_trip();
            if let Some(time) = time {
                control.set_round_trip(time);
            }
            round_trip = round_trip.max(time);
        }
    }
    #[cfg(debug_assertions)]
    let round_trip = round_trip.map(|time| {
        std::env::var("SYQ_TEST_SSH_SETUP_MS")
            .ok()
            .and_then(|ms| ms.parse().ok())
            .map_or(time, std::time::Duration::from_millis)
    });
    if let Some(time) = round_trip {
        sched.worker_setups().set_round_trip(time);
        if autotune && opts.src_remote != opts.dst_remote {
            opts.ssh_channels
                .setup
                .set(time)
                .expect("one control setup");
        }
    }
    let mut pending_tcp_setups = Vec::new();
    if !requested_tcp_listeners.is_empty() {
        let _setup = progress.clock.setup.begin();
        for (source, spec, requested) in requested_tcp_listeners {
            let requested = requested.for_files(source);
            let ctl = if source { &mut src_ctl } else { &mut dst_ctl };
            match spec.begin_requested_tcp_setup(&mut **ctl, requested) {
                Ok(pending) => pending_tcp_setups.push((spec, pending)),
                Err(error) => handle_tcp_setup_error(
                    &args,
                    &spec,
                    tcp_ports.expect("a TCP listener request has a port range"),
                    error,
                    &sched,
                    &progress,
                )?,
            }
        }
        if debug() {
            crate::output::diagnostic!(
                "syq: TCP route probes started at {:.2}s",
                t0.elapsed().as_secs_f64()
            );
        }
    }
    if let Some(reply) = destination_budget {
        let budget = send_budget(dst_ctl.take_reply(reply)?)?;
        let spec = real_remote_spec(&dst_ep).expect("a remote destination");
        let mut pacing = spec.pacing.lock().unwrap();
        pacing.as_mut().expect("a nice copy's pacing").remote_budget = Some(budget);
    }
    if let Some(nice) = session_nice {
        for spec in [&src_ep, &dst_ep].into_iter().filter_map(real_remote_spec) {
            let pacing = spec.pacing.lock().unwrap().clone();
            let setups = sched.worker_setups().clone();
            if let Some(pacing) = pacing {
                crate::nice::give_way(spec, pacing, nice, bandwidth, setups);
            }
        }
    }
    let mut dst_initially_missing = dst_root_entry.is_none();
    let mut dst_existed = dst_root_entry.is_some();
    let mut dst_entry_is_dir = dst_root_entry
        .as_ref()
        .is_some_and(|entry| entry.kind == Kind::Dir);
    let found = dst_root_entry.as_ref().map(|entry| entry.kind);
    let dst_is_dir = goes_into(
        &args,
        (dst, &dst_root),
        found,
        (multiple_source_operands, missing_is_dir),
    )?;
    // Whether a source fills the destination directory itself, as a contents
    // copy does. If not, it is only the directory the copy goes into, as is
    // the parent of an `--as` target; only `all` widens that directory.
    let fills_root = expand_exact_home
        || args.files_from.is_some()
        || srcs.iter().any(Location::copies_contents);
    let outer_directory = if dst_is_dir && !fills_root {
        Some(dst_root.clone())
    } else if !dst_is_dir && !expand_exact_home {
        Some(parent_path(&dst_root))
    } else {
        None
    };
    if let Some(outer) = outer_directory {
        let _ = opts.outer_directory.set(outer);
    }
    // A missing --into target is created only after this, wherever that is.
    let roots = source_roots.get().expect("source roots registered");
    check_native_sources(&args, srcs, roots)?;
    match confirmed {
        Some(confirmed) => confirmed?,
        // The scan that was requested as it was registered looks at it too.
        None if confirms_sources && scan_at_once => src_ctl.await_registered_scan()?,
        None if confirms_sources => confirm_sources(&mut *src_ctl, srcs, roots, &args, false)?,
        None => {}
    }
    if !prepares_destination {
        hold_after_target_precondition_for_test(&args)?;
    }

    // Select and retain the receiver-side directory that gives the operator's
    // destination its meaning. Every connection later enters this exact inode
    // and receives only paths relative to it, so replacing the external
    // spelling after this check cannot redirect worker writes.
    // A signed receiver instead retains and verifies its root fd opened when the grant is redeemed
    // for every request; HostA is not authorized to manage this anchoring
    // state itself.
    let use_operator_anchor = args.receiver.restricted_grant.is_none();
    let operator_directory = if expand_exact_home {
        dst_root.clone()
    } else if dst_is_dir {
        operator_dst_root.clone()
    } else {
        // Exact placement always retains the parent of the command-line leaf.
        // Under destination following that walk may traverse parent symlinks,
        // but it never changes which final directory entry the command addresses.
        parent_path(&operator_dst_root)
    };
    let request_prefix = if expand_exact_home || dst_is_dir {
        dst_root.clone()
    } else {
        operator_directory.clone()
    };
    // A missing single-file destination can also have a missing parent. Keep
    // the nearest existing ancestor open so normal copies can create that
    // parent without giving an attacker a pathname-resolution window.
    let allow_missing = dst_root_entry.is_none();
    // For an existing remote container, the initial stat already gives the
    // identity anchoring must enforce. These receiver-local operations can run
    // in order without waiting for the client between them. Keep same-machine
    // copies on the path that performs ancestry checks before anchoring.
    // rsync enters its destination before widening anything. Both commands
    // do the same under `none` and `rsync`, which cannot widen it, and refuse
    // up front a destination they cannot search; `all` widens it instead.
    let require_search = opts.widen_dirs != WidenDirs::All;
    let prepare_existing = use_operator_anchor
        && dst.is_remote()
        && !srcs[0].is_remote()
        && dst_is_dir
        && dst_entry_is_dir
        && !args.existing;
    let mut prepared_anchor = None;
    // The destination directory itself, where the receiver holds the one it
    // has just created open: every request reaches that very directory. An
    // empty one that something went to ahead needs no other look, either.
    let mut new_root = root_before.filter(|entry| entry.kind == Kind::Dir);
    let mut prepared_filesystem = None;
    let mut directory_selection = if let Some(prepared) = prepared_destination
        .filter(|prepared| prepared.is_root == dst_is_dir && request_prefix == operator_directory)
    {
        created_destination = prepared.created;
        prepared_filesystem = prepared.filesystem;
        if let Some(ticket) = prepared.ticket {
            let selection = prepared
                .selection
                .as_ref()
                .context("the registered destination was not selected")?;
            prepared_anchor = Some(DestinationAnchor {
                destination: RegisteredDestinationRoot {
                    ticket,
                    request_prefix: request_prefix.clone(),
                },
                dev: selection.dev,
                ino: selection.ino,
            });
        }
        prepared.selection
    } else if prepare_existing {
        let (selection, filesystem, anchor) = prepare_existing_destination(
            &mut *dst_ctl,
            &operator_directory,
            opts.operator_symlink_policy,
            dst_root_entry.as_ref().expect("existing destination"),
            request_prefix.clone(),
            require_search,
        )
        .map_err(|error| with_failure_hint(&opts, error))?;
        prepared_anchor = Some(anchor);
        prepared_filesystem = Some(filesystem);
        selection
    } else if use_operator_anchor && allow_missing && dst.is_remote() && !args.existing {
        let (selection, filesystem) = check_missing_destination(
            &mut *dst_ctl,
            &operator_directory,
            opts.operator_symlink_policy,
            require_search,
        )
        .map_err(|error| with_failure_hint(&opts, error))?;
        prepared_filesystem = Some(filesystem);
        selection
    } else if use_operator_anchor {
        check_operator_directory(
            &mut *dst_ctl,
            &operator_directory,
            allow_missing,
            opts.operator_symlink_policy,
            require_search,
        )
        .map_err(|error| with_failure_hint(&opts, error))?
    } else {
        None
    };
    // What an offer began goes on in its directory, not in another that has
    // taken the name since.
    if offered_directory.is_some()
        && offered_directory
            != directory_selection
                .as_ref()
                .map(|selection| (selection.dev, selection.ino))
    {
        bail!(
            "destination directory {} changed while resolving it",
            display_plan_target(dst, &operator_directory, &args)
        );
    }
    if let Some(mut session) = offered_session {
        session.detach();
    }
    // `--into-new` found its directory missing. One that another program
    // created since is not adopted: the copy refuses it, as the check would
    // have, and later creates its own without replacing anything.
    if args.native.target_existence == Existence::New && dst_is_dir && directory_selection.is_some()
    {
        return Err(new_target_exists(&display_plan_target(
            dst, &dst_root, &args,
        )));
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: destination selection complete at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    // An existing directory named by `--as` is the destination rsync would
    // enter, so it must be searchable too unless `all` widens it. For a
    // directory the receiving user owns, its owner bits say whether it is.
    if require_search && !dst_is_dir && !expand_exact_home {
        if let Some(entry) = dst_root_entry
            .as_ref()
            .filter(|entry| entry.kind == Kind::Dir && entry.mode & 0o100 == 0)
        {
            if matches!(
                ok(dst_ctl.call(Request::ReceiverUser)?, "receiving account")?,
                Response::ReceiverUser(uid) if uid != 0 && uid == entry.uid
            ) {
                bail!(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "search destination directory {}: Permission denied (os error 13); \
                         an owned destination directory lacks the required owner permissions; {}",
                        display_plan_target(dst, &dst_root, &args),
                        opts.entering_hint().unwrap_or_default()
                    )
                ));
            }
        }
    }
    if use_operator_anchor && dst_is_dir {
        let planned_identity = dst_root_entry.as_ref().map(|entry| (entry.dev, entry.ino));
        let selected_identity = directory_selection
            .as_ref()
            .map(|selection| (selection.dev, selection.ino));
        if selected_identity != planned_identity {
            // Another ordinary copy may create the same missing destination
            // between the initial stat and the descriptor-retaining walk.
            // Accept only the exact directory inode that the secure walk has
            // already retained; later operations stay anchored to that fd.
            let appeared = if planned_identity.is_none() {
                stat_one(&mut *dst_ctl, &operator_dst_root, true)?
            } else {
                None
            };
            let appeared_matches_selection = appeared.as_ref().is_some_and(|entry| {
                entry.kind == Kind::Dir && Some((entry.dev, entry.ino)) == selected_identity
            });
            if !appeared_matches_selection {
                bail!(
                    "destination directory {} changed while resolving it",
                    display_plan_target(dst, &operator_dst_root, &args)
                );
            }
            dst_root_entry = appeared;
            dst_initially_missing = false;
            dst_existed = true;
            dst_entry_is_dir = true;
            // Inspected as missing; an existing directory is checked for
            // emptiness instead.
            prepared_filesystem = None;
        }
    }
    // A missing target, or an existing empty container, has no destination
    // payload whose replacement could release space during this copy. That
    // makes its selected source population a useful whole-copy capacity
    // sanity check. Inspect the retained selection before anchoring or
    // creating the target; if the endpoint cannot expose reliable counters or
    // emptiness, simply retain the normal allocation-time checks.
    let exact_capacity_target = if dst_entry_is_dir
        && !dst_is_dir
        && !expand_exact_home
        && operator_directory != operator_dst_root
    {
        let entry = dst_root_entry
            .as_ref()
            .expect("known existing exact directory has metadata");
        let relative_path = operator_dst_root
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default()
            .to_vec();
        (!matches!(relative_path.as_slice(), b"" | b"." | b"..")).then_some(
            DestinationFilesystemTarget {
                relative_path,
                dev: entry.dev,
                ino: entry.ino,
            },
        )
    } else {
        None
    };
    let can_inspect_existing_destination = dst_is_dir
        || expand_exact_home
        || operator_directory == operator_dst_root
        || exact_capacity_target.is_some();
    // An existing file is not looked at as a destination, but new files go beside it.
    let beside = match &prepared_filesystem {
        Some(info) => info.clone(),
        // To ask this machine takes no round trip.
        None if opts.src_remote
            && !opts.dst_remote
            && dst_root_entry.is_some()
            && !dst_entry_is_dir
            && directory_selection.is_some() =>
        {
            destination_filesystem_info(&mut *dst_ctl, false, None)?
        }
        None => None,
    };
    let takes_files_beside = beside
        .iter()
        .any(crate::proto::DestinationFilesystemInfo::takes_files_ahead);
    let initial_destination_filesystem = if use_operator_anchor
        && !args.existing
        && (dst_root_entry.is_none() || (dst_entry_is_dir && can_inspect_existing_destination))
    {
        let check_empty = dst_root_entry.is_some() && dst_entry_is_dir;
        match prepared_filesystem {
            Some(info) => info,
            None => destination_filesystem_info(
                &mut *dst_ctl,
                check_empty,
                exact_capacity_target.clone(),
            )?,
        }
    } else if let Some(requested) = requested_filesystem {
        filesystem_info_reply(dst_ctl.take_reply(requested)?)?
    } else {
        None
    };
    // A missing single-file target may still have a resumable sidecar. Bound
    // its initial SSH workers speculatively, then restore concurrency if the
    // worker discovers a basis with potentially disjoint changed ranges.
    let destination_empty = initial_destination_filesystem
        .as_ref()
        .and_then(|info| info.empty);
    let takes_files_ahead = initial_destination_filesystem
        .as_ref()
        .map_or(takes_files_beside, |info| info.takes_files_ahead());
    let last_listing = last_listing.filter(|_| opts.src_remote || takes_files_ahead);
    let mut fresh_destination =
        dst_root_entry.is_none() || (dst_entry_is_dir && destination_empty == Some(true));
    let destination_filesystem = initial_destination_filesystem
        .as_ref()
        .and_then(|info| info.filesystem.clone());
    let numbers = |it: &&FilesystemHint| crate::fsops::kind_numbers_files(&it.kind);
    if let Some(filesystem) = destination_filesystem.as_ref().filter(numbers) {
        let _ = opts.numbered_destination.set(filesystem.device);
    }
    // On btrfs a clone takes no longer than writing even the smallest file,
    // and its contents need not be read. On XFS a clone takes longer than
    // copying what is in the page cache.
    let on_btrfs = |it: Option<&FilesystemHint>| it.is_some_and(|it| it.kind == "btrfs");
    let clones_small = on_btrfs(destination_filesystem.as_ref())
        && (source_roots.get().into_iter().flatten())
            .all(|root| on_btrfs(root.filesystem.as_ref()));
    #[cfg(debug_assertions)]
    let clones_small = match std::env::var("SYQ_TEST_CLONE_SMALL_FILES").as_deref() {
        Ok("0") => false,
        Ok(_) => true,
        Err(_) => clones_small,
    };
    if clones_small {
        opts.clones_small_files.store(true, Relaxed);
    }
    if opts.moving && opts.same_host {
        let sources = source_roots.get().into_iter().flatten();
        let filesystems = sources
            .filter_map(|root| root.filesystem.as_ref())
            .chain(destination_filesystem.as_ref());
        // A network filesystem can show what is on another one here, and overlayfs
        // shows what is in the directories that it consists of.
        let local = filesystems.filter(|it| {
            !it.network && it.kind != "overlay" && crate::fsops::kind_numbers_files(&it.kind)
        });
        let devices = local.map(|filesystem| filesystem.device).collect();
        opts.local_devices
            .set(devices)
            .expect("devices of both ends set once");
    }
    #[cfg(debug_assertions)]
    let test_two_second_mtimes = std::env::var_os("SYQ_TEST_TWO_SECOND_MTIMES").is_some();
    #[cfg(not(debug_assertions))]
    let test_two_second_mtimes = false;
    if test_two_second_mtimes
        || destination_filesystem
            .as_ref()
            .is_some_and(|filesystem| crate::fsops::kind_has_two_second_mtimes(&filesystem.kind))
    {
        opts.two_second_mtimes.store(true, Relaxed);
    }
    #[cfg(debug_assertions)]
    let test_symlink_times_follow = std::env::var_os("SYQ_TEST_SYMLINK_TIMES_FOLLOW").is_some();
    #[cfg(not(debug_assertions))]
    let test_symlink_times_follow = false;
    if test_symlink_times_follow
        || destination_filesystem
            .as_ref()
            .is_some_and(|filesystem| !crate::fsops::kind_sets_symlink_times(&filesystem.kind))
    {
        opts.symlink_times.store(false, Relaxed);
    }
    if initial_destination_filesystem
        .as_ref()
        .is_some_and(|info| !info.link_counts_trusted)
    {
        opts.destination_link_counts_trusted.store(false, Relaxed);
    }
    // Not known when it was not looked up, as under --existing.
    let mut numbered_device = initial_destination_filesystem
        .as_ref()
        .filter(|info| info.inode_numbers_trusted)
        .map(|info| info.device);
    let network_destination = initial_destination_filesystem
        .as_ref()
        .is_some_and(|info| info.network);
    // Unknown when it was not looked up, as under --existing.
    let maybe_network_destination = initial_destination_filesystem
        .as_ref()
        .or(beside.as_ref())
        .is_none_or(|info| info.network);
    let fresh_capacity = initial_destination_filesystem.and_then(|info| {
        (fresh_destination && args.dry_run).then_some(FreshCapacityPlan {
            device: info.device,
            target: exact_capacity_target,
            root_existed: dst_root_entry.is_some(),
            logical_bytes: 0,
            objects: 0,
            overflowed: false,
            hardlink_inodes: Default::default(),
        })
    });
    // Native new/existing forms check their pathnames above. A new exact
    // target (`--as-new`) is then also published without replacing
    // anything, so that one another program creates at its name first is
    // kept and the copy fails; an existing one takes the ordinary engine's
    // conditions, with no identity precondition of its own. The directory
    // `--into-new` names is created as the copy's root before anything is
    // planned, so the planner must not require it to be missing again.
    let exact_condition = if args.native.target_existence == Existence::New && !dst_is_dir {
        TargetCondition::Absent
    } else {
        TargetCondition::Any
    };
    let mut mutation_root_condition = TargetCondition::Any;

    // A source can be beside a file the copy writes, and be named as its
    // partial. The names of sources given one by one are known, those of links
    // too. The check below finds directories that overlap. The planner looks at
    // every name, but can come to one only when others have been copied.
    if source_roots
        .get()
        .expect("source roots registered")
        .iter()
        .any(|root| is_partial_name(OsStr::from_bytes(split_name(root.selection.relative()).1)))
    {
        progress.partials_may_be_payload.store(true, Relaxed);
    }
    // Reject copying a directory into itself: if the effective destination is
    // (or is beneath) a source directory, the scanner would discover the
    // freshly-created destination and recurse. Compare the exact source and
    // retained destination descriptors; never re-resolve either operator
    // pathname for this decision. The descriptor handoff requires one kernel,
    // so attempt it only for local paths or matching SSH endpoints.
    let mut prune_overlap_unsearchable = false;
    let mut source_directories =
        (opts.delete && opts.same_machine).then(SourceDirectories::default);
    if opts.same_machine {
        let roots = source_roots.get().expect("source roots registered");
        let mut source_checks = Vec::new();
        let mut ancestry_checks = Vec::new();
        let may_prune = opts.delete
            && roots
                .iter()
                .any(|root| root.selection.relative().is_empty());
        let primary_suffix = if expand_exact_home || dst_is_dir {
            Vec::new()
        } else {
            operator_dst_root
                .rsplit(|byte| *byte == b'/')
                .next()
                .unwrap_or_default()
                .to_vec()
        };
        // Recursion checks include the destination container, but prune
        // overlap checks apply only to copied directory roots. The receiver
        // compares every selected source with every such root, so one
        // source's prune cannot remove another selected source.
        let mut prune_suffixes = Vec::new();
        if may_prune {
            let mut distinct = std::collections::HashSet::new();
            for (candidate, _) in srcs
                .iter()
                .zip(roots)
                .filter(|(_, root)| root.selection.relative().is_empty())
            {
                let suffix = if candidate.copies_contents()
                    || args.files_from.is_some()
                    || args.native.placement == Placement::As
                {
                    primary_suffix.clone()
                } else {
                    join(&primary_suffix, &candidate.basename())
                };
                if distinct.insert(suffix.clone()) {
                    prune_suffixes.push(suffix);
                }
            }
        }
        for (source_index, (source, root)) in srcs.iter().zip(roots).enumerate() {
            // Registration represents every selected directory as an empty
            // path beneath that directory descriptor. Exact files and
            // symlinks cannot recurse, but pruning another source's copied
            // directory must not remove an exact source selected beneath it.
            let source_is_directory = root.selection.relative().is_empty();
            if !source_is_directory && !may_prune {
                continue;
            }
            let mut suffixes = vec![primary_suffix.clone()];
            if dst_is_dir && !source.copies_contents() && args.files_from.is_none() {
                let basename = source.basename();
                if !basename.is_empty() {
                    suffixes.push(basename);
                }
            }
            source_checks.push((source_index, suffixes.len()));
            ancestry_checks.push(DirectoryAncestryCheck {
                source_root: root.ticket.clone(),
                source_is_directory,
                suffixes,
            });
        }

        let relations = if ancestry_checks.is_empty() {
            Vec::new()
        } else {
            // A live copy that may widen directories prepares search access
            // for this check too, but only `all` for the directory the copy
            // goes into, and `rsync` only when a source fills it. rsync's
            // destination already passed its search check.
            let selection_in_copy = opts.widen_dirs == WidenDirs::All
                || (dst_is_dir || expand_exact_home) && fills_root;
            match check_operator_directory_ancestry(
                &mut *dst_ctl,
                ancestry_checks,
                prune_suffixes,
                opts.may_widen_directory_permissions()
                    .then_some(selection_in_copy),
            ) {
                // A preview never widens a directory to check this. It writes
                // nothing, so it goes on to report what it cannot inspect,
                // and lists no deletions.
                Err(error) if opts.dry_run && os_kind_of(&error) == Some("permission_denied") => {
                    progress.error(&format!(
                        "syq: cannot check whether {} lies inside a source: {error:#}",
                        display(&dst.path)
                    ));
                    prune_overlap_unsearchable = true;
                    source_checks
                        .iter()
                        .map(|&(_, suffixes)| SourceDirectoryRelations {
                            relations: vec![DirectoryRelation::Separate; suffixes],
                            shared: DirectoryRelation::Separate,
                            directory: (0, 0),
                        })
                        .collect()
                }
                result => result?,
            }
        };
        if relations.len() != source_checks.len() {
            bail!(
                "destination returned {} ancestry results for {} directory sources",
                relations.len(),
                source_checks.len()
            );
        }
        for ((source_index, suffixes), relations) in source_checks.into_iter().zip(relations) {
            if relations.relations.len() != suffixes {
                bail!(
                    "destination returned {} ancestry results for {} effective paths",
                    relations.relations.len(),
                    suffixes
                );
            }
            let source = &srcs[source_index];
            if let Some(read) = &mut source_directories {
                read.insert(relations.directory);
            }
            // The source's own effective paths check recursion; its relation
            // to the copied directory roots together decides whether pruning
            // could remove it.
            // One directory copied under its own name is all that is written
            // to the container. -R writes and reads only the paths it keeps,
            // often from a base that everything is below.
            let written = usize::from(srcs.len() == 1 && suffixes > 1);
            let overlaps = |relation: &DirectoryRelation| match relation {
                DirectoryRelation::Separate => false,
                DirectoryRelation::Descendant if args.relative && !source.is_remote() => {
                    keeps_paths_inside(&source.path, &dst.path, &args.selection.files_from_lines)
                }
                _ => true,
            };
            if relations.relations[written..].iter().any(overlaps) {
                progress.partials_may_be_payload.store(true, Relaxed);
            }
            let relations = relations
                .relations
                .into_iter()
                .map(|relation| (relation, false))
                .chain([(relations.shared, true)]);
            for (relation, checks_prune) in relations {
                match relation {
                    DirectoryRelation::Separate => {}
                    DirectoryRelation::SourceUnsearchable => {
                        if checks_prune {
                            prune_overlap_unsearchable = true;
                            progress.error(&format!(
                                "syq: cannot check pruning overlap for source {}: a source ancestor cannot be searched",
                                display(&source.path)
                            ));
                        }
                    }
                    // -R copies only the paths it keeps: the question is
                    // whether any of their copies would land in one of them.
                    DirectoryRelation::Descendant | DirectoryRelation::Ancestor
                        if args.relative && !checks_prune =>
                    {
                        let inside = if source.is_remote() {
                            // Paths on another machine can't be compared here.
                            relation == DirectoryRelation::Descendant
                        } else {
                            relative_outputs_inside_kept_paths(
                                &source.path,
                                &dst.path,
                                &args.selection.files_from_lines,
                            )
                        };
                        if inside {
                            bail!(
                                "-R: a kept path would be copied to {:?} inside a kept source path — that would copy a directory into itself",
                                display(&dst.path)
                            );
                        }
                    }
                    DirectoryRelation::Ancestor if !checks_prune => {}
                    DirectoryRelation::Ancestor => bail!(CopyProblem::Conflict(format!(
                        "cannot prune destination {:?}: it contains source {:?}",
                        display(&dst.path), display(&source.path)
                    ))),
                    DirectoryRelation::Same => bail!(CopyProblem::Conflict(format!(
                        "source and destination are the same directory {:?}",
                        display(&source.path)
                    ))),
                    DirectoryRelation::Descendant => bail!(CopyProblem::Conflict(format!(
                        "destination {:?} maps inside source {:?} — that would copy the directory into itself",
                        display(&dst.path), display(&source.path)
                    ))),
                }
            }
        }
    }

    if debug() {
        crate::output::diagnostic!(
            "syq: source/destination ancestry checked at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }

    // Missing directories are created only when the copy may write at all:
    // never in a dry run, and never under --existing, which updates existing
    // files and creates nothing. With several sources, wait until the
    // complete scan has passed its final-destination conflict checks.
    let may_create_directories = !args.dry_run && !args.existing;
    let root_creatable = dst_root_entry.is_none() && dst_is_dir && !args.existing;
    let mut create_root = root_creatable && !args.dry_run;
    let dry_run_creates_root = root_creatable && args.dry_run;
    let mut private_root = (create_root && new_root_is_private).then_some(NEW_DIRECTORY_MODE);
    let defer_operator_directory_creation = use_operator_anchor
        && directory_selection.is_none()
        && may_create_directories
        && defer_destination_mutations
        && created_destination.is_none();
    // Selection already inspected the container. Carry its identity into
    // planning, so file-only copies can request access without another lookup
    // on the ordinary writable-directory path.
    let widen_container = widens_destination_container(&opts);
    // The copy only passes through the directory an existing `--as`
    // directory is in; elsewhere it creates or replaces entries in it.
    let container_bits = if !dst_is_dir && !expand_exact_home && dst_entry_is_dir {
        0o100
    } else {
        0o300
    };
    let mut container_access = if widen_container {
        if let Some(selection) = &directory_selection {
            selected_container_access(widen_container, &request_prefix, selection, container_bits)
        } else if !use_operator_anchor && !dst_is_dir && !expand_exact_home {
            // A restricted receiver lets the sender observe nothing outside
            // the copy, so it pins the directory an exact target is in.
            Some((parent_path(&dst_root), TargetCondition::Any, container_bits))
        } else {
            dst_root_entry
                .as_ref()
                .filter(|entry| entry.kind == Kind::Dir && entry.mode & 0o300 != 0o300)
                .map(|entry| (dst_root.clone(), target_identity(entry), 0o300))
        }
    } else {
        None
    };
    if use_operator_anchor {
        let create_operator_directory_now = directory_selection.is_none()
            && may_create_directories
            && !defer_operator_directory_creation;
        if create_operator_directory_now {
            let condition = if dst_is_dir {
                root_create_condition
            } else {
                TargetCondition::Any
            };
            let (selection, created, anchor, entry) = match created_destination.take() {
                Some(result) => created_directory(result, request_prefix.clone()),
                None => create_anchored_directory(
                    &mut *dst_ctl,
                    condition,
                    new_directory_mode,
                    request_prefix.clone(),
                ),
            }
            .map_err(|error| {
                new_root_refused(
                    error,
                    condition,
                    &display_plan_target(dst, &dst_root, &args),
                )
            })
            .map_err(|error| with_failure_hint(&opts, error))?;
            if dst_is_dir && !created {
                // Another process created the destination root after it was
                // found missing. It is an existing directory: it gets no new
                // root's metadata, what it holds is looked up before anything
                // is written, and it is widened for its owner as any existing
                // directory is.
                create_root = false;
                private_root = None;
                dst_initially_missing = false;
                fresh_destination = false;
                numbered_device = None;
                container_access = selected_container_access(
                    widen_container,
                    &request_prefix,
                    &selection,
                    container_bits,
                );
            }
            directory_selection = Some(selection);
            prepared_anchor = Some(anchor);
            new_root = Some(entry).filter(|_| dst_is_dir);
        }
        if let Some(selection) = directory_selection.take() {
            let anchor = match prepared_anchor.take() {
                Some(anchor) => anchor,
                None => {
                    activate_control_destination(&mut *dst_ctl, selection, request_prefix.clone())?
                }
            };
            if create_root {
                mutation_root_condition = TargetCondition::Matches {
                    dev: anchor.dev,
                    ino: anchor.ino,
                };
            }
            destination_anchor
                .set(anchor)
                .expect("destination anchor set once");
        }
    } else if create_root && !defer_destination_mutations {
        let shown = display_plan_target(dst, &dst_root, &args);
        let created = mkdir_root(
            &mut *dst_ctl,
            (&dst_root, &shown),
            root_create_condition,
            new_directory_mode,
        )
        .map_err(|error| new_root_refused(error, root_create_condition, &shown))?;
        mutation_root_condition = target_identity(&created);
    }
    if create_root && (!defer_destination_mutations || new_root.is_some()) {
        progress.container_created.store(true, Relaxed);
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: destination preflight complete at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    // List the new destination root before its contents, as rsync does.
    // Buffered copies wait for conflict checks in both live and dry runs.
    let itemize_new_root = opts.itemize
        && (create_root || dry_run_creates_root)
        && srcs.iter().any(Location::copies_contents)
        && args.files_from.is_none()
        && args.mapping.input.is_none();
    if itemize_new_root && !defer_destination_mutations {
        progress.println(&itemize::new_directory(b""));
    }

    let remote_root_initially_missing = dst.is_remote() && dst_initially_missing;
    // Buffered planning performs no destination mutations and starts no
    // workers. Let route probes overlap that scan, while preserving the early
    // worker startup used for initially missing destination trees.
    // Detached copies keep their readiness notification ahead of the scan.
    let routes_pending = detached_ready_file().is_none() && !pending_tcp_setups.is_empty();
    let defer_transport_setup =
        defer_destination_mutations && !remote_root_initially_missing && routes_pending;
    drop(planning);
    let history_context = std::cell::RefCell::new(None);
    let learned_start = std::cell::Cell::new(false);
    let pending_tcp_setups = std::cell::RefCell::new(pending_tcp_setups);
    // Preflight and hard links keep indices across the whole plan. A receiver
    // that reports failures can also retain file claims.
    let automatic = automatic_scan && !progress.receiver_lists_failures() && !network_destination;
    let limits_jobs = automatic
        && local_planning_filesystems(source_filesystem.as_ref(), destination_filesystem.as_ref());
    if limits_jobs && !opts.same_host {
        // The scan reads its limit as it starts, whatever the route.
        let (estimate, local_room) = local_estimate();
        sched.limit_jobs(estimate.job_limit(false, local_room));
    }
    let connections = std::cell::Cell::new(args.transfer.connections);
    let finish_transport_setup = || -> Result<_> {
        let _setup = progress.clock.setup.begin();
        for (spec, pending) in pending_tcp_setups.take() {
            let result = spec.finish_tcp_setup(pending);
            if let Some(span) = spec.diagnostics().tcp_probe_time {
                progress.clock.setup.record(span);
            }
            if let Err(error) = result {
                handle_tcp_setup_error(
                    &args,
                    &spec,
                    tcp_ports.expect("pending TCP setup has a port range"),
                    error,
                    &sched,
                    &progress,
                )?;
            }
            if debug() {
                crate::output::diagnostic!(
                    "syq: {}: tcp data port {:?}",
                    spec.label(),
                    spec.tcp
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|info| (info.addrs.clone(), info.port))
                );
            }
        }
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_some() {
            let remote_specs: Vec<_> = [&src_ep, &dst_ep]
                .into_iter()
                .filter_map(real_remote_spec)
                .collect();
            if remote_specs.is_empty()
                || remote_specs
                    .iter()
                    .any(|spec| spec.data_transport() == DataTransport::Ssh)
            {
                sched.abort();
                progress.stop();
                bail!("TCP data transport required by test");
            }
        }
        if debug() {
            crate::output::diagnostic!(
                "syq: data transport setup complete at {:.2}s",
                t0.elapsed().as_secs_f64()
            );
        }
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event("SYQ_TEST_SETUP_EVENTS", format_args!("transport_ready"))?;
        announce_detached_ready()?;
        let all_remote_endpoints_use_tcp = use_tcp
            && [&src_ep, &dst_ep]
                .into_iter()
                .all(|endpoint| match endpoint {
                    Endpoint::Local { .. } => true,
                    Endpoint::Remote(spec) => spec
                        .tcp
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|info| !info.failed),
                });
        if autotune {
            let mut capacity = local_descriptors
                .map(|budget| {
                    budget.source_workers(if src_ep.is_remote() { 0 } else { srcs.len() })
                })
                .unwrap_or(usize::MAX);
            // The machine that has the least room, if not this one, and its limit.
            let mut tightest = (None, local_descriptors.map_or(0, |budget| budget.limit));
            let receiver_roots = if opts.copy_policy(bwlimit.is_some()).allows_receiver_copy() {
                srcs.len()
            } else {
                0
            };
            for (endpoint, roots, receiver) in [
                (&src_ep, srcs.len(), false),
                (&dst_ep, receiver_roots, true),
            ] {
                if let Endpoint::Remote(spec) = endpoint {
                    // Every worker of a receiver runs in its process, SSH
                    // workers too. A sender's TCP workers share its control
                    // helper's process; its SSH workers each have their own
                    // process and descriptor limit.
                    let shared = receiver
                        || spec
                            .tcp
                            .lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|info| !info.failed);
                    if shared {
                        if let Some(budget) =
                            spec.diagnostics().peer.and_then(|peer| peer.descriptors)
                        {
                            let room = if receiver {
                                budget.receiver_workers(roots)
                            } else {
                                budget.source_workers(roots)
                            };
                            if room < capacity {
                                capacity = room;
                                tightest = (spec.machine(), budget.limit);
                            }
                        }
                    }
                }
            }
            let (estimate, local_room) = local_estimate();
            let resources = endpoints.combine(estimate);
            // Keep the delayed SSH scheduler fixtures independent of the
            // test runner's transient memory and task headroom.
            #[cfg(debug_assertions)]
            let resources = if std::env::var_os("SYQ_TEST_FULL_SSH_CAPACITY").is_some() {
                crate::resources::Capacity::default()
            } else {
                resources
            };
            let mut workers = resources.workers();
            if !opts.block_explicit && opts.tuning == Default::default() {
                let _ = opts.capacity.set(resources);
                if limits_jobs && opts.same_host {
                    sched.limit_jobs(
                        resources.job_limit(
                            destination_filesystem
                                .as_ref()
                                .is_some_and(|fs| fs.kind == "tmpfs"),
                            local_room,
                        ),
                    );
                }
                if automatic
                    && opts.same_host
                    && !opts.inplace
                    && !opts.sparse
                    && !opts.checksum
                    && !opts.reuses_blocks()
                    && !opts.protects_existing_contents()
                    && !opts.snapshots.enabled()
                    && opts.copy_policy(bwlimit.is_some()).prefer_whole_files()
                {
                    let direct = resources.direct_workers(local_room);
                    let source = source_filesystem.as_ref();
                    let destination = destination_filesystem.as_ref();
                    if local_direct_workers(source, destination)
                        || (direct > workers
                            && workers < capacity.min(maximum_workers)
                            && direct_nfs_reads(source, destination, || {
                                mounted_nfs_directory(
                                    &src_ep,
                                    source_roots.get().expect("source roots registered"),
                                )
                            }))
                    {
                        opts.local_range_workers
                            .set(workers)
                            .expect("one local copy plan");
                        workers = direct;
                    }
                }
            }
            // The start can be selected before the scan has found even
            // one file. Keep the existing descriptor notice, but do not
            // report an estimated memory ceiling as actual demand.
            if workers < capacity.min(maximum_workers) {
                gate.limit_resources(workers);
            } else if capacity < maximum_workers {
                let progress = progress.clone();
                let quiet = opts.quiet;
                gate.limit_descriptors(capacity, move || {
                    if !quiet {
                        let (machine, limit) = &tightest;
                        progress.eprintln(&crate::open_files::few_workers(
                            machine.as_deref(),
                            *limit,
                            capacity,
                        ));
                    }
                });
            }
            if all_remote_endpoints_use_tcp && (src_ep.is_remote() || dst_ep.is_remote()) {
                connections.set(tune::START_TCP.min(maximum_workers));
            }
        }
        let transport_activity = transport_budget.is_some() && bandwidth.is_some();
        progress.tuning_transport.store(transport_activity, Relaxed);
        let mut selected_history = None;
        if let Some(history) = progress.tuning_history.get() {
            let key = tune::history::endpoint_context_key(
                history,
                &src_ep,
                &dst_ep,
                source_filesystem.as_ref().map(|fs| fs.identity.as_str()),
                destination_filesystem
                    .as_ref()
                    .map(|fs| fs.identity.as_str()),
                tune::history::activity_mode(format!(
                    // In-place copies of new files only are a workload of
                    // their own, apart from the earlier in-place updates.
                    "inplace={};compress={};bandwidth={};checksum={};hash={:?};integrity={};transfer_hash={:?}{}{}",
                    match (opts.inplace, opts.inplace_update) {
                        (_, true) => "update",
                        (true, false) => "new",
                        (false, false) => "false",
                    }, args.compress, args.transfer.bwlimit_bytes, args.checksum,
                    args.hashing.algorithm, args.hashing.transfer_integrity, args.hashing.transfer_hash_type,
                    opts.transfer_strategy.history_suffix(opts.same_host),
                    // Others decide how fast it is.
                    if nice.is_some() { ";nice" } else { "" },
                ), transport_activity),
            );
            history.context(&key);
            history.event(
                "context",
                serde_json::json!({"key":key,
                "source_type":source_filesystem.as_ref().map(|fs|&fs.kind),
                "destination_type":destination_filesystem.as_ref().map(|fs|&fs.kind)}),
            );
            let profile = transport_profile(all_remote_endpoints_use_tcp);
            let default_start = profile.default_start();
            let hint = (autotune && args.transfer.tuning_options.is_none())
                .then(|| {
                    history.starting_count(
                        &key,
                        src_ep.is_remote() || dst_ep.is_remote(),
                        default_start,
                        profile,
                    )
                })
                .flatten();
            if let Some(hint) = &hint {
                learned_start.set(true);
                remembered.get_or_init(|| hint.clone());
                connections.set(hint.workers.min(maximum_workers));
            }
            gate.set_active(connections.get());
            connections.set(gate.active());
            history.event("starting_count", serde_json::json!({"workers":connections.get(),
                "reason":if hint.is_some() {"history"} else if autotune {"default"} else {"explicit"},
                "hint":hint, "network_destination":network_destination}));
            selected_history = hint;
            *history_context.borrow_mut() = Some(key);
        }
        if let Some(history) = progress.tuning_history.get() {
            for (role, endpoint) in [("source", &src_ep), ("destination", &dst_ep)] {
                if let Some(spec) = real_remote_spec(endpoint) {
                    if let Some(probe) = spec.diagnostics().tcp_probe {
                        history.tcp_probe(role, &spec.label(), &probe);
                    }
                }
            }
        }
        gate.set_active(connections.get());
        connections.set(gate.active());
        print_transport_diagnostics(&args, connections.get(), &src_ep, &dst_ep);
        if args.verbose >= 2 {
            if let Some(hint) = &selected_history {
                crate::output::diagnostic!(
                    "syq: auto-tuning: starting with {} connections from transfer {} ({} match)",
                    connections.get(),
                    hint.run,
                    hint.matched
                );
            }
        }
        Ok((
            all_remote_endpoints_use_tcp,
            selected_history
                .as_ref()
                .filter(|hint| hint.refine)
                .map(|hint| hint.workers),
        ))
    };
    // A small copy needs no connection besides its control connection.
    let may_copy_on_control = autotune
        && opts.src_remote != opts.dst_remote
        && !opts.restricted_source
        // A restricted receiver checks these one file at a time
        // (`Worker::verifies_in_batch`), which several workers overlap.
        && (!opts.restricted_receiver || opts.mapping_expected_hashes.is_empty())
        && !opts.dry_run
        && !opts.snapshots.enabled()
        && !opts.tuning.force_ranges()
        && args.transfer.tuning_options.is_none()
        // Nothing measures how full the line is for a nice copy that sends over this
        // connection only. And a remote source paces only what goes to workers.
        && (!is_paced || nice.is_none() && opts.dst_remote)
        // The control restores the directories on the way at the end.
        && !destination_path_prepared
        && !maybe_network_destination
        && !source_roots
            .get()
            .expect("source roots registered")
            .iter()
            .any(|root| may_be_network(root.filesystem.as_ref()));
    #[cfg(debug_assertions)]
    let may_copy_on_control =
        may_copy_on_control && std::env::var_os("SYQ_TEST_DISABLE_SMALL_COPY").is_none();
    // Nor does it need to know the route for data. An address that does not
    // answer, as behind a firewall that admits only SSH, would hold it up for
    // much longer than the whole copy takes. Planning goes on without the
    // route, unless that is known by now, for as long as the plan would go
    // over the control connection on the one that is likely.
    // -vv waits, since it reports the route.
    let small_before_route = may_copy_on_control
        && routes_pending
        && args.verbose < 2
        && pending_tcp_setups
            .borrow()
            .iter()
            .any(|(_, pending)| !pending.is_settled());
    // A test of an answer that comes while planning goes on takes one that came before.
    #[cfg(debug_assertions)]
    let small_before_route = std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_none()
        && (small_before_route || std::env::var_os("SYQ_TEST_ROUTE_ANSWERS_EARLY").is_some());
    // Whether data goes over TCP, and a remembered count to refine.
    let transport_setup = std::cell::Cell::new(None::<(bool, Option<usize>)>);
    if !defer_transport_setup && !small_before_route {
        transport_setup.set(Some(finish_transport_setup()?));
    }
    let uses_tcp = || transport_setup.get().is_some_and(|(tcp, _)| tcp);
    let is_far = round_trip.is_some_and(|time| time >= crate::conn::LONG_ROUND_TRIP);
    let is_in_loop = [&src_ep, &dst_ep]
        .into_iter()
        .filter_map(real_remote_spec)
        .any(RemoteSpec::is_in_loop);
    // The route for data if the server's data port answers, and by what is known now.
    let route_with_answer = match round_trip {
        _ if is_in_loop => DataRoute::Loop,
        Some(_) if !is_far => DataRoute::Near,
        _ => DataRoute::Far,
    };
    let likely_route = || {
        let pending = pending_tcp_setups.borrow();
        let is_settled = || pending.iter().all(|it| it.1.is_settled());
        // Tests of an answer that comes while planning goes on.
        #[cfg(debug_assertions)]
        while std::env::var_os("SYQ_TEST_ROUTE_ANSWERS_EARLY").is_some() && !is_settled() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        match transport_setup.get() {
            Some((false, _)) => DataRoute::Ssh,
            // If the plan is too large for this one, it takes no time to look.
            None if is_settled() => route_with_answer,
            None if pending.iter().any(|it| it.1.is_blocked()) => DataRoute::Ssh,
            None if !pending.iter().all(|it| it.1.may_answer()) => DataRoute::Unknown,
            _ => route_with_answer,
        }
    };
    let control_limits_on = |route| {
        let limits = ControlLimits::new(&opts, route, round_trip);
        limits.within(bandwidth.unwrap_or(u64::MAX))
    };
    let control_limits = || control_limits_on(likely_route());
    let refined_start = || transport_setup.get().and_then(|(_, refine)| refine);
    let planning = std::cell::RefCell::new(Some(progress.clock.planning.begin()));
    let workers_started = std::cell::Cell::new(false);
    // While planning can still turn out that small, workers wait for it a
    // little: connecting takes longer than the rest of most small plans.
    let hold_early_connections = || {
        let limits = control_limits();
        let (files, bytes) = sched.jobs.lock().unwrap().planned_size();
        if let (true, Some(files), Some(new), Some(replacing)) = (
            may_copy_on_control,
            limits.files.checked_sub(files),
            limits.new_bytes.checked_sub(bytes),
            limits.replacing_bytes.checked_sub(bytes),
        ) {
            sched.hold_early_connections(limits.patience, files, (new, replacing));
        }
    };
    hold_early_connections();
    // Settle the route while planning waits.
    let settle_route = || -> Result<()> {
        drop(planning.take());
        transport_setup.set(Some(finish_transport_setup()?));
        if !uses_tcp() && !workers_started.get() {
            // More goes over the control connection then.
            hold_early_connections();
        }
        *planning.borrow_mut() = Some(progress.clock.planning.begin());
        Ok(())
    };
    // Start the workers that connect while planning goes on, once the route
    // is known.
    let start_early_workers = || {
        if uses_tcp()
            && remote_root_initially_missing
            && !opts.dry_run
            && !opts.inplace
            && (!destination_anchor_required || destination_anchor.get().is_some())
        {
            // The planner signals as soon as a source batch contains regular files,
            // before remote sidecar resolution and directory creation. Empty trees
            // therefore open no data connections, while fresh file trees cover TCP
            // authentication with work the control connection must do anyway.
            connect_after_file_plan.store(true, Relaxed);
            spawn_workers(connections.get(), refined_start(), transport_profile(true));
            workers_started.set(true);
        } else if (fresh_destination
            || (src_ep.first_worker_needs_no_login() && dst_ep.first_worker_needs_no_login()))
            && (src_ep.is_remote() || dst_ep.is_remote())
            && transport_setup.get().is_some()
            && !defer_destination_mutations
            && !opts.same_host
            && !opts.dry_run
            && !opts.inplace
            && (!destination_anchor_required || destination_anchor.get().is_some())
        {
            // One worker connects while planning finishes; the usual startup
            // decision still chooses how many more to start. Every selected
            // regular file is work for a fresh destination, so the worker
            // connects once planning sees one, while the control connection
            // creates directories. An existing destination may already hold the
            // file, so there the worker connects only once planning queues a file
            // to send, and starts early only when it needs no new login. A copy
            // with nothing to send then opens no data connection.
            connect_after_file_plan.store(true, Relaxed);
            gate.set_active(1);
            for id in gate.begin_warming(1) {
                spawn_worker(id);
            }
        }
    };
    start_early_workers();

    let ticker = progress.spawn_ticker();

    // Small trees keep the scan-complete startup decision (including the
    // single-file receiver offload). Larger trees can overlap all three stages.
    let streaming_ready =
        || !defer_destination_mutations && !opts.dry_run && transport_setup.get().is_some();
    // Automatic local copies whose small files can get more workers when
    // the first reads turn out slow.
    let local_batches = autotune
        && opts.same_host
        && !network_destination
        && opts.trusts_size_and_time()
        && !opts.reuses_blocks()
        && !opts.protects_existing_contents()
        && !opts.snapshots.enabled()
        && bwlimit.is_none()
        && args.transfer.tuning_options.is_none();
    // Why the route could not be settled during planning.
    let route_error = std::cell::RefCell::new(None);
    let streaming_worker_hint = std::cell::Cell::new(0);
    let start_rule = |workers: usize| StartRule {
        workers,
        automatic: autotune,
        network_destination,
        batch_files: opts.tuning.batch_files,
        batch_bytes: opts.tuning.batch_bytes(),
    };
    // Whether every file queued so far fits a small-file batch, checking each
    // queued job once as planning proceeds.
    let streaming_batch_limit = fast_file_size_limit(&opts, bwlimit.as_deref());
    // Bytes that are paced as they go out need no smaller batches.
    let control_batch_limit = fast_file_size_limit(
        &opts,
        bwlimit.as_deref().filter(|_| transport_budget.is_none()),
    );
    if local_batches {
        sched.set_small_file_limit(streaming_batch_limit);
    }
    // A remote receiver's workers wait for the link too, which its turns do
    // not show, and files written in place take none.
    let source_on_disk = source_filesystem.as_ref().is_some_and(|fs| !fs.network);
    if network_destination && opts.same_host && !opts.inplace {
        sched.spread_over_directories(streaming_batch_limit, source_on_disk);
    }
    let mut roots = source_roots.get().into_iter().flatten();
    // On macOS only the hint tells.
    let hint = destination_filesystem.as_ref();
    let slow_destination = maybe_network_destination || hint.is_some_and(|fs| fs.network);
    let between_mounts =
        slow_destination && roots.any(|root| may_be_network(root.filesystem.as_ref()));
    sched.between_mounts.store(between_mounts, Relaxed);
    if source_on_disk {
        sched.read_by_inode();
        if opts.same_host {
            // Copying each of them takes about as long, and each fits a batch.
            let limit = streaming_batch_limit.min(LOCAL_FAST_FILE_BYTES);
            sched.keep_small_files_in_order(limit);
        }
    }
    let retired_mixed = std::cell::Cell::new(false);
    let earlier_in_retired = std::cell::Cell::new(0usize);
    let next_job_check = std::cell::Cell::new(0);
    let streaming_checked_jobs = std::cell::Cell::new(0);
    let streaming_all_batched = std::cell::Cell::new(true);
    let streaming_replacement = std::cell::Cell::new(false);
    // Fresh SSH trees can use a running size estimate. For updates,
    // wait for the full plan before sharing beyond small-file batches.
    let ssh_sharing_possible = !opts.dry_run
        && !opts.tuning.force_ranges()
        && (bwlimit.is_none() || transport_budget.is_some());
    let share_ssh_logins = |share: bool| {
        for spec in [&src_ep, &dst_ep]
            .into_iter()
            .filter_map(real_remote_spec)
            .filter(|spec| spec.data_transport() == DataTransport::Ssh)
        {
            spec.set_ssh_multiplexing(share);
        }
    };
    // While scanning, the queued bytes are a lower bound. Workers already
    // using the shared login can move to an independent one between items.
    let automatic_ssh = autotune
        && ssh_sharing_possible
        && !opts.same_host
        && !opts.restricted_source
        && !opts.restricted_receiver
        && !opts.inplace
        && !opts.sparse
        && !opts.block_explicit
        && opts.tuning == Default::default()
        && opts.src_remote != opts.dst_remote;
    let fresh_ssh = automatic_ssh && fresh_destination;
    let plan_channels = |initial, files, bytes, eligible: bool| {
        // A single new file has a login plan of its own (`plan_upload`).
        if eligible && (files > 1 || !fresh_destination) {
            opts.ssh_channels
                .plan(initial, files, bytes, || endpoints.ssh_login_step());
            true
        } else {
            false
        }
    };
    let streaming_checked_sharing = std::cell::Cell::new(0);
    let streaming_all_shareable = std::cell::Cell::new(ssh_sharing_possible);
    // Files were queued while their batch's directories were still being
    // created (`Planner::create_directories`).
    let streaming_during_creation = std::cell::Cell::new(false);
    // When planning had queued files and the route was known, as nobody can connect
    // before that.
    let waiting_since = std::cell::Cell::new(None);
    let start_streaming = |anticipated: Option<directory_stream::Anticipated>| {
        // Whether the control connection will not carry this plan, or that has taken so
        // long that others had better connect meanwhile.
        let outgrows_control = || {
            let limits = control_limits();
            let more = anticipated.as_ref();
            let files = progress.files_total.load(Relaxed) as usize;
            let bytes = progress.bytes_total.load(Relaxed);
            if files != 0 && transport_setup.get().is_some() && waiting_since.get().is_none() {
                waiting_since.set(Some(std::time::Instant::now()));
            }
            let since = waiting_since.get();
            since.is_some_and(|since| since.elapsed() > limits.patience)
                || files + more.map_or(0, |more| more.files) > limits.files
                || bytes.saturating_add(more.map_or(0, |more| more.bytes)) > limits.new_bytes
                || more.is_some_and(|more| more.largest > control_batch_limit)
                || !limits.suit(&sched.jobs.lock().unwrap(), control_batch_limit, &opts)
        };
        let may_fit = || may_copy_on_control && !sched.outgrew_control();
        if small_before_route
            && transport_setup.get().is_none()
            && !sched.is_aborted()
            && (!may_fit() || outgrows_control())
        {
            match settle_route() {
                Ok(()) => {
                    if uses_tcp() {
                        sched.open_early_connections();
                    }
                    start_early_workers();
                }
                Err(error) => {
                    *route_error.borrow_mut() = Some(error);
                    sched.abort();
                }
            }
        }
        if may_fit() && outgrows_control() {
            sched.open_early_connections();
        }
        let streaming_connections = connections.get();
        let streaming_profile = transport_profile(uses_tcp());
        if let Some(anticipated) = anticipated {
            streaming_during_creation.set(true);
            // An explicit count starts its workers once every file of a small
            // tree is queued, and splits that queue as before: sized for a
            // trickle, its batches split directories between workers, which
            // then wait on each other's (4 x 4 x 8 files on SSHFS at 20 ms
            // took 10% longer with 4 workers).
            sched.trickling_files(
                (autotune && anticipated.trickling)
                    .then(|| start_rule(streaming_connections).files_per_worker(true)),
            );
        }
        if !streaming_ready()
            || sched.is_aborted()
            || (destination_anchor_required && destination_anchor.get().is_none())
        {
            return;
        }
        // The files queued so far, and those the batch will queue once the
        // directories still being created exist.
        let anticipated = anticipated.unwrap_or_default();
        let queued = progress.files_total.load(Relaxed) as usize;
        let files = queued + anticipated.files;
        let bytes = progress
            .bytes_total
            .load(Relaxed)
            .saturating_add(anticipated.bytes);
        if (local_batches || (autotune && network_destination)) && streaming_all_batched.get() {
            let jobs = sched.jobs.lock().unwrap();
            let checked = streaming_checked_jobs.get();
            if local_batches && !streaming_replacement.get() {
                streaming_replacement.set(has_batch_replacement(&jobs, checked));
            }
            // Only the jobs queued since: every directory request can call this.
            streaming_all_batched.set(
                (checked..jobs.len()).all(|idx| jobs[idx].entry.size <= streaming_batch_limit),
            );
            streaming_checked_jobs.set(jobs.len());
            if local_batches && !streaming_all_batched.get() {
                sched.set_mixed_small_limit(streaming_batch_limit);
            }
            sched.read_in_portions(
                local_batches
                    && (maximum_workers.min(gate.resource_limit()) > 1
                        || (streaming_all_batched.get() && !streaming_replacement.get())),
            );
        }
        let all_batched =
            streaming_all_batched.get() && anticipated.largest <= streaming_batch_limit;
        // On a network destination, small files queued while their
        // directories are still being created start workers at once, with
        // the count their batch calls for: waiting for the scan would keep
        // them idle until every directory exists.
        let early =
            streaming_during_creation.get() && autotune && network_destination && all_batched;
        // An explicit count above the files queued so far waits for the
        // complete count, which can limit a small-file tree to a worker per file.
        let start = sched.streaming_start_files(STREAMING_START_FILES);
        // So does one that may still go over the control connection.
        if queued != 0
            && (files >= start && !may_fit() || early)
            && (autotune || streaming_connections <= files)
        {
            let batch_update = streaming_replacement.get() && all_batched;
            let initial = if batch_update && learned_start.get() {
                start_rule(streaming_connections).learned_local_start(files, bytes)
            } else if autotune {
                start_rule(streaming_connections).streaming(files, bytes, all_batched)
            } else {
                streaming_connections
            };
            if plan_channels(
                initial,
                files,
                bytes,
                fresh_ssh && !matches!(streaming_profile, tune::TransportProfile::Tcp),
            ) {
                if streaming_all_shareable.replace(false) {
                    share_ssh_logins(false);
                }
            } else if streaming_all_shareable.get() {
                let jobs = sched.jobs.lock().unwrap();
                let shareable = (streaming_checked_sharing.get()..jobs.len())
                    .all(|idx| shares_ssh_login(&opts, &jobs, idx));
                streaming_checked_sharing.set(jobs.len());
                drop(jobs);
                if !shareable {
                    streaming_all_shareable.set(false);
                    share_ssh_logins(false);
                }
            }
            if !workers_started.get() {
                if streaming_all_shareable.get() {
                    share_ssh_logins(true);
                }
                if local_batches && all_batched {
                    sched.set_batch_start(streaming_connections);
                }
                // They may connect at once, so the control stays here.
                sched.open_early_connections();
                spawn_workers(initial, refined_start(), streaming_profile);
                workers_started.set(true);
            } else if autotune && initial > streaming_worker_hint.get() {
                sched.request_worker_count(initial);
            }
            streaming_worker_hint.set(initial);
            sched.release_preflighted_work();
        }
        // Progress counts shrink when workers find matches. Once the queue
        // is live, retire by the records retained, even for an empty batch.
        if !opts.same_host
            && sched.extend_remote_scan(
                &next_job_check,
                crate::resources::Capacity::extra_remote_jobs,
            )
        {
            return;
        }
        if let Some(mixed) = sched.retire_jobs(source_filesystem.as_ref().map(|fs| fs.device)) {
            retired_mixed.set(retired_mixed.get() || mixed);
            // The notice deduplicates retries by job index. Count the
            // settled names before assigning those indices to new files.
            let mut earlier = progress
                .earlier_partials
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            earlier_in_retired.set(earlier_in_retired.get() + earlier.len());
            earlier.clear();
            streaming_checked_jobs.set(0);
            streaming_checked_sharing.set(0);
        }
    };

    let mut src_ctl = PlannerControl(&mut Some(src_ctl));
    let mut dst_ctl = Some(dst_ctl);
    let mut st = Planner {
        dst: PlannerControl(&mut dst_ctl),
        sched: &sched,
        progress: &progress,
        opts: &opts,
        selected_file_ignore: None,
        destination_supports_confined_socket_nodes,
        destination_metadata_platform,
        // Existing-file policies (-u, --checksum, --ignore-existing,
        // --existing, --inplace, --copy-if) need no per-entry lookup: each
        // makes the default decision for an absent destination.
        destination_children_known_missing: fresh_destination,
        numbered_device,
        destination_root_known_missing: dst_initially_missing,
        // A single local descriptor scan maps unique relative names under a
        // fixed prefix, and local `--files-from` maps unique relative names
        // deduplicated in `scan_files_from` (and cannot combine with --delete).
        // A remote source supplies its own names, and manifests and overlapping
        // roots need not have that property. Pruning also uses these exact
        // byte spellings to protect source counterparts.
        track_claims: opts.delete
            || multiple_distinct_sources
            || opts.src_remote
            || args.mapping.input.is_some(),
        dst_seen: DestinationClaims::new(
            automatic_scan && opts.src_remote && !opts.delete && args.mapping.input.is_none(),
        ),
        lookalikes: (opts.moving && !opts.dry_run)
            .then(|| lookalikes::Lookalikes::new(!multiple_distinct_sources)),
        all_directories_new: true,
        missing_dirs: std::collections::HashSet::new(),
        blocked_directory_paths: std::collections::HashSet::new(),
        start_streaming: &start_streaming,
        // Only where files can go to workers during planning; buffered
        // copies decide before their replay.
        stream_directories: network_destination && streaming_ready(),
        directory_pacing: Default::default(),
        unselected_dirs: Default::default(),
        directory_expression_sources: Default::default(),
        source_partials: 0,
        latest_change: last_listing::LatestChange::new(if opts.src_remote {
            crate::scan::FIRST_BATCH
        } else {
            foreseen::ENTRIES
        }),
        collision: false,
        deferred: Vec::new(),
        scan_warned: false,
        max_delete_hit: false,
        delete_walk_failed: false,
        dst_root: dst_root.clone(),
        shown_dst_root: display_plan_target(dst, &dst_root, &args),
        selected_root_metadata: false,
        exact_condition,
        mutation_root_condition,
        root_is_held: dst_is_dir && new_root.is_some(),
        new_root,
        buffer: if defer_destination_mutations {
            Some(Vec::new())
        } else {
            None
        },
        fresh_capacity,
        src_overrides: std::collections::HashMap::new(),
        implicit_dirs: std::collections::HashSet::new(),
        directory_restorations: Default::default(),
        receiver_uid: None,
        parent_groups: Default::default(),
        leaf_parents: Vec::new(),
        new_file_owner: None,
        // The destination directory itself when its owner lacks write or
        // search permission. Whatever the placement, an existing directory
        // at the destination path belongs to the copy.
        root_access_check: dst_root_entry
            .clone()
            .filter(|entry| entry.kind == Kind::Dir && entry.mode & 0o300 != 0o300),
        access_reported: Default::default(),
        restorations_attempted: false,
        container_access,
        widen_container,
        // Deferred root creation must succeed before mapped entries are applied.
        created_dirs: if create_root {
            std::collections::HashSet::from([dst_root.clone()])
        } else {
            std::collections::HashSet::new()
        },
        private_root,
        root_source_mode,
        mapping_mode: false,
        create_root: if defer_operator_directory_creation {
            Some((
                request_prefix.clone(),
                if dst_is_dir {
                    root_create_condition
                } else {
                    TargetCondition::Any
                },
                dst_is_dir,
            ))
        } else if !use_operator_anchor && create_root && defer_destination_mutations {
            Some((dst_root.clone(), root_create_condition, true))
        } else {
            None
        },
        itemize_new_root: itemize_new_root && defer_destination_mutations,
        destination_anchor: &destination_anchor,
        use_operator_anchor,
        keep_dirs: args.files_from.is_some() || args.mapping.input.is_some(),
        delete_roots: Vec::new(),
        source_directories,
        snapshot_directories,
        deletes: Deletes::default(),
        dry_run_changes: {
            let mut changes = DryRunChanges::default();
            if dry_run_creates_root {
                changes.directories.insert(dst_root.clone());
            }
            changes
        },
        active_source: None,
        hardlinks: Default::default(),
        job_roots: Default::default(),
        early_lookups: early_lookups::EarlyLookups::new(foreseen),
        behind_removals: None,
        behind_creations: Default::default(),
    };

    let mut scan_err = None;
    let mut fresh_capacity_assessment = None;
    let mut dry_run_mappings = Vec::with_capacity(srcs.len());
    // With a single fixed port, teardown must wait for the helper. An
    // error must not leave it waiting on a later root's filesystem.
    let read_ahead = opts.can_queue_scans() && !helpers_hold_the_only_tcp_port(tcp_ports);
    if let Some(mapping_entries) = mapping_entries {
        let src = &srcs[0];
        st.active_source = Some(
            source_roots.get().expect("source roots registered")[0]
                .selection
                .clone(),
        );
        match st.scan_mapping(&mut *src_ctl, &src.path, &dst_root, mapping_entries) {
            Ok(()) => dry_run_mappings.push(DryRunMapping {
                target: dst_root.clone(),
                semantics: "entries selected by --mapping",
            }),
            Err(e) => scan_err = Some(e),
        }
    } else if args.files_from.is_some() {
        let src = &srcs[0];
        st.active_source = Some(
            source_roots.get().expect("source roots registered")[0]
                .selection
                .clone(),
        );
        st.note_partial_names(args.selection.files_from_lines.iter().map(Vec::as_slice));
        match st.scan_files_from(
            &mut *src_ctl,
            &src.path,
            &dst_root,
            (
                &args.selection.files_from_lines,
                &args.selection.relative_directories,
            ),
            // -R walks the directories it keeps whenever -r is in effect,
            // as rsync does; --files-from only with an explicit -r.
            args.selection.recursive_explicit || (args.relative && args.recursive),
            read_ahead,
        ) {
            Ok(()) => dry_run_mappings.push(DryRunMapping {
                target: dst_root.clone(),
                semantics: if args.relative {
                    "paths kept by -R"
                } else {
                    "paths selected by --files-from"
                },
            }),
            Err(e) => scan_err = Some(e),
        }
    }
    let roots = source_roots.get().expect("source roots registered");
    let scans_sources = args.files_from.is_none() && args.mapping.input.is_none();
    let named = scans_sources
        && srcs.len() > 1
        && !scan_at_once
        && srcs.iter().all(|src| {
            !src.is_remote()
                || read_ahead
                && src.is_ssh_server()
                && !src.follows_root(args.follows_native_source_paths())
                && !src.copies_contents()
                // A bare ~ expands to the parent of other relative names.
                && src.path != b"~"
                && !matches!(src.basename().as_slice(), b"" | b"." | b".." | b"/")
        });
    if named {
        // Look at them all afresh here: native validation was before
        // destination setup and its observations can already be stale.
        // Nothing in a source that the rules leave out is to be read.
        let sources = srcs.iter().zip(roots).filter(|(src, root)| {
            let directory = registered_kind(root) == Kind::Dir;
            !opts.filter_excludes(&src.path, src.copies_contents(), directory)
        });
        let sources = sources.map(|(src, root)| (src.path.clone(), Some(root.selection.clone())));
        st.set_scan_batches(&mut *src_ctl);
        let queued = src_ctl.queue_scans(sources.collect(), (&opts.ignore, false));
        scan_err = queued.err();
    }
    let scans_sources = scans_sources && scan_err.is_none();
    for (source_index, src) in srcs.iter().filter(|_| scans_sources).enumerate() {
        st.active_source = Some(roots[source_index].selection.clone());
        let src_root = src.path.clone();
        if let Some(results) = progress.results_writer() {
            // A move removes a link that led to this source, and not the source.
            let link = roots[source_index].followed_link;
            results.emit_sources(link.into_iter().map(|(dev, ino)| {
                let identity = (dev, ino, crate::sys::MODE_SYMLINK);
                crate::native_rm::source_key(&src_root, b"", identity, Default::default())
            }));
        }
        let contents = src.copies_contents();
        let follow_root = src.follows_root(args.follows_native_source_paths());
        // A bare directory source goes to dest/basename even when dest doesn't
        // exist yet; a non-directory source only does so when dest is a directory
        // (decided once the root entry is seen).
        let sub = if contents || args.native.placement == Placement::As {
            Vec::new()
        } else {
            src.basename()
        };
        match st.scan_source(
            &mut *src_ctl,
            &src_root,
            SourceMapping {
                kind: registered_kind(&roots[source_index]),
                follow_root,
                contents,
                selection: src.selection,
                sub: &sub,
            },
            DestinationRoot {
                path: &dst_root,
                existed: dst_existed,
                is_container: dst_is_dir,
                entry_is_dir: dst_entry_is_dir,
                exact: args.native.placement == Placement::As,
            },
        ) {
            Ok(mapping) => dry_run_mappings.push(mapping),
            Err(e) => {
                scan_err = Some(e);
                break;
            }
        }
    }
    if scan_err.is_none() && !st.collision {
        if let Err(e) = st.finish_planning() {
            scan_err = Some(e);
        }
    }
    #[cfg(debug_assertions)]
    crate::fsops::record_test_event("SYQ_TEST_SETUP_EVENTS", format_args!("scan_complete"))?;
    if let Some(error) = route_error.take() {
        scan_err.get_or_insert(error);
    }
    let suits_control = |st: &Planner<'_>, route| {
        let jobs = sched.jobs.lock().unwrap();
        jobs.is_empty()
            || control_limits_on(route).suit(&jobs, control_batch_limit, &opts)
                && st.can_lend_small_copy_control()
    };
    // A copy that failed sends nothing. One that goes over the control
    // connection does so even if an answer arrives now.
    let needs_no_route = |st: &Planner<'_>, scan_err: &Option<anyhow::Error>| {
        if scan_err.is_some() || st.collision {
            return true;
        }
        let suits = |route| suits_control(st, route);
        let route = likely_route();
        if route == DataRoute::Unknown && !suits(route_with_answer) && suits(route) {
            // An answer that comes soon is worth waiting for.
            let pending = pending_tcp_setups.borrow();
            pending.iter().for_each(|it| it.1.await_soon());
        }
        suits(likely_route())
    };
    // What a buffered plan sends shows only once it is replayed.
    let may_need_none = || defer_destination_mutations || needs_no_route(&st, &scan_err);
    if transport_setup.get().is_none() && !(small_before_route && may_need_none()) {
        settle_route()?;
        if uses_tcp() && !workers_started.get() && !suits_control(&st, likely_route()) {
            sched.open_early_connections();
            start_early_workers();
        }
    }
    let slow_first_copy = connections.get().min(SLOW_FIRST_COPY_WORKERS);
    // The most workers to start for a complete plan.
    let planned_start = |files, bytes| {
        let workers = connections.get();
        if learned_start.get() && opts.same_host {
            start_rule(workers).learned_for_small_plan(files, bytes, sched.min_split)
        } else {
            workers
        }
    };
    if scan_err.is_none() && !st.collision {
        match st.assess_fresh_capacity() {
            Ok(assessment) => fresh_capacity_assessment = assessment,
            Err(error) => scan_err = Some(error),
        }
    }
    let mut deleted = 0u64;
    let mut delete_plan = if opts.delete {
        DeletePlan::Skipped("the copy plan did not complete")
    } else {
        DeletePlan::Disabled
    };
    if scan_err.is_none() && !st.collision {
        // Multiple sources still settle final-path conflicts before writing.
        // Once settled, overlap replay with copying just as for a single scan.
        // Hardlink aliases must all be validated before copying their payloads.
        let local_start = if opts.same_host
            && !opts.hardlinks
            && fresh_destination
            && !workers_started.get()
            && !opts.dry_run
        {
            let (files, bytes, all_small) =
                st.buffered_file_population(fast_file_size_limit(&opts, bwlimit.as_deref()));
            (files > 1).then(|| {
                if all_small && !opts.tuning.force_ranges() && bwlimit.is_none() {
                    if local_batches {
                        sched.set_batch_start(slow_first_copy);
                        sched.read_in_portions(true);
                    }
                    start_rule(connections.get()).batched(files, bytes)
                } else {
                    planned_start(files, bytes)
                }
            })
        } else {
            None
        };
        // Workers start before replay only with a local start: otherwise they
        // wait for it to end, and small directory requests would gain nothing.
        st.stream_directories = network_destination && local_start.is_some();
        if let Err(error) = st.replay_buffered(
            args.copy_policy.prune_before,
            |planner| {
                if args.copy_policy.prune_before {
                    (deleted, delete_plan) = planner.prune(prune_overlap_unsearchable, true)?;
                }
                Ok(())
            },
            || {
                // Replay has created a deferred root by now. Without one (for
                // example --existing against a missing destination) there is
                // nothing for workers to anchor to and nothing for them to do.
                let anchored = !destination_anchor_required || destination_anchor.get().is_some();
                if let (Some(initial), true) = (local_start, anchored) {
                    spawn_workers(initial, refined_start(), transport_profile(uses_tcp()));
                    workers_started.set(true);
                    sched.release_preflighted_work();
                }
            },
        ) {
            scan_err = Some(error);
        }
        if scan_err.is_none() && !st.collision && opts.hardlinks && !opts.dry_run {
            if let Err(error) = st
                .check_kept_representatives()
                .and_then(|()| st.recheck_kept_representatives(&mut *src_ctl))
            {
                scan_err = Some(error);
            }
        }
    }
    // The replay can have widened directories, which are restored at the end.
    if let Some(error) = route_error.take() {
        scan_err.get_or_insert(error);
    }
    if transport_setup.get().is_none() && !needs_no_route(&st, &scan_err) {
        if let Err(error) = settle_route() {
            scan_err.get_or_insert(error);
        }
    }
    let (all_remote_endpoints_use_tcp, refine_start) = (uses_tcp(), refined_start());
    if debug() {
        crate::output::diagnostic!(
            "syq: payload planning complete at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    if st.source_partials > 0 && !args.quiet && scan_err.is_none() && !st.collision {
        let count = st.source_partials;
        progress.warning(
            &format!(
                "source contains {count} recognizable SYQ partial path{}; {}",
                if count == 1 { "" } else { "s" },
                if count == 1 {
                    "it is copied as an ordinary file, but this or a later copy may remove it as a leftover partial file"
                } else {
                    "they are copied as ordinary files, but this or a later copy may remove them as leftover partial files"
                }
            ),
        );
    }
    if let (Some(history), Some(key)) = (
        progress.tuning_history.get(),
        history_context.borrow_mut().as_mut(),
    ) {
        let source_mixed = retired_mixed.get()
            || source_filesystem.as_ref().is_some_and(|fs| {
                sched
                    .jobs
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|job| job.entry.dev != fs.device)
            });
        let destination_mixed = destination_filesystem.as_ref().is_some_and(|fs| {
            progress
                .tuning_destination_devices
                .lock()
                .unwrap()
                .iter()
                .any(|device| *device != fs.device)
        });
        if source_mixed {
            key.source_filesystem = None;
        }
        if destination_mixed {
            key.destination_filesystem = None;
        }
        if source_mixed || destination_mixed {
            history.context(key);
            history.event("context_revised",serde_json::json!({"reason":"mixed_filesystems","source_mixed":source_mixed,"destination_mixed":destination_mixed,"key":key}));
        }
    }
    if let Some(history) = progress.tuning_history.get() {
        history.event(
            "planned",
            serde_json::json!({
                "files": progress.files_total.load(Relaxed),
                "bytes": progress.bytes_total.load(Relaxed),
                "completed_files": progress.files_done.load(Relaxed),
                "completed_bytes": progress.bytes_done.load(Relaxed),
                "scan_failed": scan_err.is_some()
            }),
        );
    }
    let collision = st.collision;
    progress.scan_done.store(true, Relaxed);
    if let Some(e) = &scan_err {
        let (class, os_kind) = copy_error_details(e);
        progress.error_classified(
            &format!("syq: {}", copy_error_message(e, opts.failure_hint())),
            class,
            os_kind,
        );
        sched.abort();
    } else if collision {
        sched.abort();
    } else {
        let has_file_work = !sched.jobs.lock().unwrap().is_empty();
        if has_file_work {
            if use_operator_anchor && destination_anchor.get().is_none() {
                progress.error("syq: destination root is missing and cannot be anchored");
                sched.abort();
            } else {
                let (multiplex_small_files, suits_control, file_jobs, file_bytes) = {
                    let jobs = sched.jobs.lock().unwrap();
                    // Releasing an earlier batch must not make an unsuitable
                    // tree share one login just because the tail is small.
                    let share = streaming_all_shareable.get()
                        && (0..jobs.len()).all(|idx| shares_ssh_login(&opts, &jobs, idx));
                    let all_small_jobs = local_batches
                        && streaming_all_batched.get()
                        && (streaming_checked_jobs.get()..jobs.len())
                            .all(|idx| jobs[idx].entry.size <= streaming_batch_limit);
                    if local_batches && !all_small_jobs {
                        sched.set_mixed_small_limit(streaming_batch_limit);
                    }
                    sched.read_in_portions(
                        local_batches && (share || maximum_workers.min(gate.resource_limit()) > 1),
                    );
                    if local_batches && share {
                        // Only new files, none too large for a batch.
                        sched.set_batch_start(slow_first_copy);
                    } else if local_batches
                        // Without streaming only new files get more workers.
                        // Something can still have appeared to be replaced.
                        && (!streaming_ready()
                            || !all_small_jobs
                            || (!streaming_replacement.get()
                                && !has_batch_replacement(&jobs, streaming_checked_jobs.get())))
                    {
                        sched.set_batch_start(0);
                    }
                    let (files, bytes) = jobs.planned_size();
                    let suits_control = control_limits().suit(&jobs, control_batch_limit, &opts);
                    (share, suits_control, files, bytes)
                };
                let lent = may_copy_on_control
                    && suits_control
                    && st.lend_small_copy_control(
                        &mut src_ctl,
                        transport_budget.as_ref(),
                        &sched,
                        is_far,
                    );
                if lent {
                    // Workers waiting to connect end, and a tuner that has
                    // started for them adds no more.
                    gate.limit_resources(1);
                    if args.verbose >= 2 && !args.quiet {
                        crate::output::diagnostic!(
                            "syq: small copy: one worker sends the files on the control connection"
                        );
                    }
                    for id in gate.begin_warming(1) {
                        spawn_worker(id);
                    }
                } else if workers_started.get() {
                    let planned = plan_channels(
                        streaming_worker_hint.get(),
                        file_jobs,
                        file_bytes,
                        fresh_ssh && !all_remote_endpoints_use_tcp,
                    );
                    share_ssh_logins(multiplex_small_files && !planned);
                } else {
                    // A same-machine file normally completes wholly inside one
                    // small-file or receiver-side copy request (copy_file_range,
                    // or an eligible sequential userspace fallback). Starting
                    // 32 loopback connections cannot help that request. If a larger file
                    // instead discovers a partial or an unsupported offload,
                    // the first worker wakes the tuner to restore the ordinary
                    // local starting count immediately.
                    let single_direct_candidate =
                        autotune && opts.copy_policy(bwlimit.is_some()).allows_receiver_copy() && {
                            let jobs = sched.jobs.lock().unwrap();
                            jobs.len() == 1
                        };
                    let most = planned_start(file_jobs, file_bytes);
                    let mut initial = if multiplex_small_files {
                        start_rule(connections.get()).batched(file_jobs, file_bytes)
                    } else {
                        most
                    };
                    if autotune
                        && fresh_destination
                        && !multiplex_small_files
                        && !all_remote_endpoints_use_tcp
                        && (src_ep.is_remote() || dst_ep.is_remote())
                    {
                        // A worker which cannot get a file or steal a range
                        // still costs an SSH login, and joining its setup can
                        // delay success after every byte has been copied.
                        let jobs = sched.jobs.lock().unwrap();
                        initial = initial_range_workers(
                            initial,
                            jobs.iter().map(|job| job.entry.size),
                            sched.min_split,
                        );
                        let upload = opts.capacity.get().copied().filter(|_| {
                            fresh_ssh
                                && opts.dst_remote
                                && opts.reuses_blocks()
                                && bwlimit.is_none()
                                && dst_ep.private_ssh_login().is_some()
                        });
                        let shared = upload.and_then(|capacity| {
                            if !may_lend_control
                                || destination_results
                                || destination_path_prepared
                                || file_jobs != jobs.len()
                            {
                                return None;
                            }
                            let available = connections.get().min(gate.resource_limit());
                            st.lend_upload_control(&jobs, file_bytes, available, capacity)
                        });
                        let mut fallback = connections.get();
                        if let Some(idx) = shared {
                            let size = jobs[idx].entry.size;
                            // Prepare may find a partial beside a missing
                            // target. Only restore as many workers as the
                            // ordinary comparison ranges can use.
                            fallback = initial_range_workers(initial, [size], sched.min_split);
                            // Give the ordinary channel first claim on the
                            // server's last session before the optional third.
                            initial = SHARED_UPLOAD_WORKERS - 1;
                            sched.plan_shared_upload(idx);
                            opts.reserve_ssh_ranges(&sched, SHARED_UPLOAD_WORKERS, size);
                        } else if jobs.len() == 1 {
                            if let Some(capacity) = upload {
                                opts.ssh_channels.plan_upload(initial, capacity);
                            }
                            opts.reserve_ssh_ranges(&sched, initial, jobs[0].entry.size);
                        }
                        if initial < fallback {
                            sched.arm_direct_fallback(fallback);
                        }
                        if args.verbose >= 2 && initial < connections.get() {
                            crate::output::diagnostic!(
                                "syq: SSH startup limited to {initial} workers by available files and ranges"
                            );
                        }
                    }
                    let automatic_ssh_update = automatic_ssh
                        && !fresh_destination
                        && !all_remote_endpoints_use_tcp
                        && bwlimit.is_none()
                        && opts.reuses_blocks()
                        && opts.trusts_size_and_time()
                        && !opts.protects_existing_contents()
                        && !opts.snapshots.enabled()
                        && !opts.hash_policy.transfer_integrity;
                    if automatic_ssh_update && file_jobs == 1 {
                        let jobs = sched.jobs.lock().unwrap();
                        let job = &jobs[0];
                        if job.target_condition == TargetCondition::Any
                            && !job.compare_per_file
                            && !opts.has_expected_for(job)
                            && (!opts.hardlinks || job.entry.nlink <= 1)
                        {
                            let may_resume_upload = may_lend_control
                                && dst_entry_is_dir
                                && destination_empty == Some(false)
                                && !destination_results
                                && !destination_path_prepared
                                && opts.source_removals.is_none()
                                && jobs.destination(0).is_none()
                                && !job.inplace
                                && !job.compared
                                && dst_ep.private_ssh_login().is_some();
                            let (workers, reserved) = opts.ssh_update_workers(
                                &sched,
                                initial,
                                file_bytes,
                                may_resume_upload,
                            );
                            initial = workers;
                            reserved_ssh_update.set(reserved);
                        }
                    }
                    // Whatever the options, a small update ends before
                    // separate logins could help, often before they have
                    // authenticated.
                    let small_update = ssh_sharing_possible
                        && !fresh_destination
                        && (src_ep.is_remote() || dst_ep.is_remote())
                        && !all_remote_endpoints_use_tcp
                        && !multiplex_small_files
                        && initial > 1
                        && file_bytes <= sched.min_split.min(SMALL_UPDATE_BYTES)
                        && opts.ssh_channels.can_share_update(
                            file_jobs,
                            if opts.src_remote { srcs.len() } else { 0 },
                            opts.inode_preservation,
                        );
                    let share_update = small_update
                        && src_ep.first_worker_needs_no_login()
                        && dst_ep.first_worker_needs_no_login();
                    if small_update {
                        initial = opts.ssh_channels.small_update_workers(
                            initial,
                            file_jobs,
                            share_update,
                            autotune,
                        );
                    }
                    // So does a larger one on a local network. One that only
                    // adds small files shares the login already.
                    let nearby_update = automatic_ssh
                        && !fresh_destination
                        && !all_remote_endpoints_use_tcp
                        && !multiplex_small_files
                        && opts.ssh_channels.nearby()
                        && file_bytes < NEARBY_UPDATE_BYTES;
                    let planned = plan_channels(
                        initial,
                        file_jobs,
                        file_bytes,
                        (fresh_ssh && !all_remote_endpoints_use_tcp)
                            || share_update
                            || nearby_update,
                    );
                    share_ssh_logins(multiplex_small_files && !planned);
                    if single_direct_candidate {
                        sched.arm_direct_fallback(most);
                        initial = 1;
                    }
                    spawn_workers(
                        initial,
                        refine_start,
                        transport_profile(all_remote_endpoints_use_tcp),
                    );
                }
            }
        }
        // All jobs have now been supplied. Workers released during buffered
        // replay can finish instead of waiting for another planning batch.
        sched.scan_done();
    }

    drop(planning.take());
    // Join workers; the tuner may add more while we do, until it exits.
    let mut tuner = tuner.lock().unwrap().take();
    let mut tuned = None;
    loop {
        let batch: Vec<_> = std::mem::take(&mut *workers.lock().unwrap());
        if batch.is_empty() {
            let Some(thread) = tuner.as_ref() else {
                break;
            };
            if thread.is_finished() || sched.finished() || sched.is_aborted() {
                // Once work ends, join the tuner directly: flushing its final
                // history must not add a polling interval to a short copy.
                tuned = match tuner.take().unwrap().join() {
                    Ok(policy) => Some(policy),
                    Err(_) => {
                        progress.error("syq: auto-tuning thread panicked");
                        sched.abort();
                        None
                    }
                };
                // Drain any workers the tuner added before it observed the end.
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        for w in batch {
            match w.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    progress.error(&format!("syq: worker: {e:#}"));
                    sched.abort();
                }
                Err(_) => {
                    progress.error("syq: worker thread panicked");
                    sched.abort();
                }
            }
        }
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: file workers complete at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }

    st.recover_control(&mut src_ctl);
    progress.finish_transfer();
    let finalization = progress.clock.finalization.begin();
    #[cfg(debug_assertions)]
    crate::fsops::test_race_barrier(
        "SYQ_TEST_FINALIZATION_READY_FILE",
        "SYQ_TEST_FINALIZATION_CONTINUE_FILE",
        "copy finalization",
    )?;
    let aborted = sched.is_aborted();
    if aborted {
        let lost = [&src_ep, &dst_ep]
            .into_iter()
            .find_map(Endpoint::lost_server);
        lost.map(|server| progress.lost_server.set(server));
    }
    if opts.dry_run {
        st.flush_dry_directory_traces();
    }
    // Without the source's (`LentControl::may_be_lost`), there is nothing to do.
    if !aborted && scan_err.is_none() && !collision && src_ctl.0.is_some() {
        if let Err(error) = st.complete_hardlinks(&mut *src_ctl) {
            progress.note_lost_server(&error);
            progress.error(&format!("syq: hardlink preservation: {error:#}"));
        }
        if opts.moving {
            if let Err(error) = opts
                .tell_of_doubtful_files(&progress, &mut *src_ctl, &mut *st.dst)
                .and_then(|()| st.refuse_lookalikes())
            {
                progress.note_lost_server(&error);
                progress.error(&format!("syq: look at the moved files again: {error:#}"));
            }
        }
    }
    sched.clear_finished_work();
    if !args.copy_policy.prune_before && !aborted && opts.delete && scan_err.is_none() && !collision
    {
        (deleted, delete_plan) = st.prune(prune_overlap_unsearchable, false)?;
    }
    if !opts.dry_run {
        if let Err(error) = st.apply_deferred(aborted) {
            if !aborted {
                return Err(error);
            }
            // Cleanup must not replace the interrupted/aborted terminal result.
            progress.error(&format!("syq: restore directory permissions: {error:#}"));
        }
    }
    // Only a copy that ran to its end removes sources, and only those whose
    // copies it settled; one that stopped on an error removes none.
    if !aborted {
        opts.remove_settled_sources(&progress);
    }
    if debug() {
        crate::output::diagnostic!(
            "syq: deferred metadata complete at {:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }
    let max_delete_hit = st.max_delete_hit;
    let mut dry_run_changes = std::mem::take(&mut st.dry_run_changes);
    if opts.dry_run {
        dry_run_changes.regular_files =
            progress.files_done.load(Relaxed) - dry_run_changes.linked_files;
        for changes in dry_run_changes.metadata_directories.values() {
            changes.preview(&opts).count(&progress);
        }
    }
    // A container is created separately from the entries it holds. With
    // --as the destination is itself a selected entry, even for an empty tree.
    if args.native.placement != Placement::As && dry_run_changes.directories.remove(&dst_root) {
        dry_run_changes.new_root = Some(opts.display_directory(&dst_root));
    }
    let latest_change = st.latest_change.found();
    drop(st);
    for (_, pending) in pending_tcp_setups.take() {
        pending.remember();
    }
    args.transfer.connections = connections.get();
    if let Some(dst_ctl) = &mut dst_ctl {
        // Every change is settled: end the destination's results, which also
        // ends its grant.
        if destination_results {
            let finished = dst_ctl
                .call(Request::FinishDestinationResults)
                .and_then(|response| ok(response, "end the destination's results"));
            if let Err(error) = finished {
                progress.note_lost_server(&error);
                progress.error(&format!("syq: destination results: {error:#}"));
            }
        }

        if opts.snapshots.enabled() && !opts.dry_run && !args.quiet {
            report_snapshot_notices(&mut **dst_ctl, &progress);
        }

        // The destination's own directories are restored; its ancestors last.
        if destination_path_prepared {
            let restored = dst_ctl
                .call(Request::RestoreDestinationPath)
                .and_then(|response| ok(response, "restore destination ancestors"));
            if let Err(error) = restored {
                progress.note_lost_server(&error);
                progress.error(&format!("syq: restore directory permissions: {error:#}"));
            }
        }
    }
    progress.stop();
    if let Some(t) = ticker {
        let _ = t.join();
    }
    progress.clear();

    let errors = progress.errors.load(Relaxed);
    // One derivation for both, so status and exit code cannot disagree:
    // aborts trump entry errors, which trump a blocked deletion pass (its
    // fact survives in deletions_blocked).
    let (status, exit_code) = if aborted {
        (crate::results::Status::Aborted, 1)
    } else if errors > 0 {
        (crate::results::Status::Partial, 23)
    } else if max_delete_hit {
        (crate::results::Status::Refused, 25)
    } else {
        (crate::results::Status::Success, 0)
    };
    drop(finalization);
    // What failed is asked for in the usual way next time.
    if let (Some(last), Some(latest), false) = (last_listing, latest_change, aborted) {
        last.note(latest);
    }
    progress.finish(exit_code == 0);
    // Hard v1 rule: the human summary below renders from this same struct,
    // so the numbers a person reads and a machine parses cannot disagree.
    let mut terminal = progress.result_record(
        status,
        exit_code,
        opts.dry_run,
        opts.delete,
        opts.inplace_update,
    );
    if args.native.placement == crate::cli::Placement::Into {
        terminal.container_created = Some(if opts.dry_run {
            dry_run_changes.new_root.is_some()
        } else {
            progress.container_created.load(Relaxed)
        });
    }
    // Live counters only move when mutations run; a dry run reports the
    // planned work it traced instead.
    if opts.dry_run {
        terminal.directories_created = dry_run_changes.directories.len() as u64;
        terminal.symlinks_created = dry_run_changes.symlinks;
        terminal.specials_created = dry_run_changes.specials;
    }

    if let (Some(history), Some(initial)) = (
        progress.tuning_history.get(),
        history_context.borrow().as_ref(),
    ) {
        history.finish_learning(
            initial,
            &tune::endpoint_info(&src_ep),
            &tune::endpoint_info(&dst_ep),
            // A count constrained by this file's ranges must not become
            // the starting count for other copies on the same route.
            autotune
                && args.transfer.tuning_options.is_none()
                && !reserved_ssh_update.get()
                && opts.ssh_channels.lent_control.get().is_none(),
        );
    }

    let elapsed = progress.display_elapsed().as_secs_f64();
    if !args.quiet && !aborted && !args.output.suppress_summary {
        if opts.dry_run {
            if args.verbose > 0 && dry_run_creates_root && !opts.itemize {
                crate::output::human_stdout!(
                    "create directory {} (destination missing)",
                    opts.display_directory(&dst_root)
                );
            }
            print_dry_run_summary(
                srcs,
                dst,
                &dry_run_mappings,
                &src_ep,
                &dst_ep,
                &args,
                &opts,
                &progress,
                delete_plan,
                &dry_run_changes,
                fresh_capacity_assessment,
            );
        } else {
            print_transfer_summary(
                &terminal,
                Some(summary::Details {
                    progress: &progress,
                    opts: &opts,
                    container: progress
                        .container_created
                        .load(Relaxed)
                        .then(|| display_plan_target(dst, &dst_root, &args)),
                    target: display_plan_target(
                        dst,
                        match dry_run_mappings.as_slice() {
                            [mapping] => &mapping.target,
                            _ => &dst_root,
                        },
                        &args,
                    ),
                }),
                elapsed,
                &match delete_plan {
                    DeletePlan::Planned(0) if summary::compact(&opts) => String::new(),
                    _ => deletion_summary(
                        delete_plan,
                        deleted,
                        opts.max_delete,
                        opts.max_delete_from_approver,
                    ),
                },
                &received_at(&args, dst, dst_is_dir),
            );
        }
    }
    if !args.quiet && !aborted && !opts.dry_run {
        let earlier = earlier_in_retired.get()
            + progress
                .earlier_partials
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len();
        if earlier > 0 {
            progress.eprintln(&earlier_partials_notice(
                earlier,
                progress.partials_may_be_payload.load(Relaxed),
                &dst_ep,
                args.receiver.restricted_grant.is_some(),
                &if dst_is_dir {
                    dst_root.clone()
                } else {
                    parent_path(&dst_root)
                },
            ));
        }
    }
    print_timings(&args, &progress);
    print_benchmark_observations(&opts);
    if args.stats && !args.quiet && !aborted {
        let lent = opts.ssh_channels.worker_control(0);
        let was_lost = lent.is_some_and(|lent| lent.was_lost.load(Relaxed));
        let on_control = lent.is_some() && !was_lost;
        let connections = match &tuned {
            _ if on_control => COPIED_ON_CONTROL.to_owned(),
            // Its worker is the only one, and has opened another one.
            _ if was_lost => "1 (instead of the control connection)".to_owned(),
            None if transport_setup.get().is_none() => "none (no files to send)".to_owned(),
            Some(p) => format!(
                "auto: settled at {} (path {}, peak {})",
                p.settled(),
                p.history
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(" -> "),
                p.peak
            ),
            None => connections.get().to_string(),
        };
        let has_ssh_data = was_lost || [&src_ep, &dst_ep].into_iter().any(|endpoint| {
            matches!(endpoint, Endpoint::Remote(spec) if !spec.local_process && spec.data_transport() == DataTransport::Ssh)
        });
        let tcp_stats = if on_control {
            NO_DATA_CONNECTION.to_owned()
        } else if transport_setup.get().is_none() && !was_lost {
            "\n  tcp statistics: unavailable (no data was sent)".to_owned()
        } else if !args.route.file_paths.is_empty() {
            "\n  tcp statistics: unavailable (explicit data path)".to_owned()
        } else {
            format_connection_stats(&transport_stats.lock().unwrap(), has_ssh_data)
        };
        print_statistics(&opts, &progress, &connections, &tcp_stats);
    }
    if opts.dry_run && !args.quiet && !aborted && !args.output.suppress_summary {
        if terminal.errors > 0 {
            crate::output::human_stdout!(
                "syq: Preview incomplete · {}",
                count_label(terminal.errors, "error", "errors")
            );
        } else if let Some(blocked) = terminal.deletions_blocked.filter(|n| *n > 0) {
            crate::output::human_stdout!(
                "syq: Preview refused · {} blocked",
                count_label(blocked, "deletion", "deletions")
            );
        }
    }
    // The live display leaves its final counts on screen, and a copy that
    // stopped on an error prints no summary after them. Say that it failed,
    // so the error is not left above a line that reads like a finished copy.
    if aborted && progress.enabled {
        progress.eprintln(stopped_copy_footer(errors));
    }
    if let Some(results) = progress.results_writer() {
        results.emit_result(&terminal);
    }
    if !helpers_hold_the_only_tcp_port(tcp_ports) {
        if let Some(src_ctl) = &mut *src_ctl.0 {
            src_ctl.detach();
        }
        if let Some(mut dst_ctl) = dst_ctl {
            dst_ctl.detach();
        }
    }
    Ok(exit_code)
}

/// For `-R` on one machine: whether a kept path's copy,
/// `destination/KEPT`, is or lies inside a kept source path, `base/KEPT`, so
/// that the copy would read or replace its own output. The deepest existing
/// part of each copy's path and its ancestors are compared with the kept
/// paths by device and inode, so another spelling of a kept path, through a
/// symlink or in other letter case on a case-insensitive filesystem, is
/// still found. A kept file's own copy may already be that file, or a hard
/// link of it. Anything it cannot tell counts as inside.
fn relative_outputs_inside_kept_paths(base: &[u8], destination: &[u8], kept: &[PathBytes]) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    let base = crate::fsops::resolve(base);
    // Each kept path's identity, and whether it is a directory.
    let mut sources = std::collections::HashMap::new();
    let mut identities = Vec::with_capacity(kept.len());
    for kept in kept {
        match std::fs::symlink_metadata(base.join(OsStr::from_bytes(kept))) {
            Ok(metadata) => {
                let identity = (metadata.dev(), metadata.ino());
                sources.insert(identity, metadata.is_dir());
                identities.push(Some(identity));
            }
            // The copy reports a missing kept path; nothing lands inside it.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => identities.push(None),
            Err(_) => return true,
        }
    }
    let destination = crate::fsops::resolve(destination);
    kept.iter().zip(identities).any(|(kept, own)| {
        let output = destination.join(OsStr::from_bytes(kept));
        let mut existing = output.as_path();
        let resolved = loop {
            let spelled = if existing.as_os_str().is_empty() {
                Path::new(".")
            } else {
                existing
            };
            match std::fs::canonicalize(spelled) {
                Ok(resolved) => break resolved,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // Only plain names may be missing.
                    match (existing.file_name(), existing.parent()) {
                        (Some(_), Some(parent)) => existing = parent,
                        _ => return true,
                    }
                }
                Err(_) => return true,
            }
        };
        // A kept directory, or another kept path's file. A kept file's copy
        // onto that file itself or a hard link of it writes nothing.
        resolved
            .ancestors()
            .any(|ancestor| match std::fs::metadata(ancestor) {
                Ok(metadata) => {
                    let identity = (metadata.dev(), metadata.ino());
                    sources
                        .get(&identity)
                        .is_some_and(|is_dir| *is_dir || Some(identity) != own)
                }
                Err(_) => true,
            })
    })
}

/// For `-R` on one machine: whether a kept source path, `base/KEPT`, is inside
/// `destination`. Anything it cannot tell counts as inside.
fn keeps_paths_inside(base: &[u8], destination: &[u8], kept: &[PathBytes]) -> bool {
    use std::os::unix::fs::MetadataExt;
    let identity =
        |path: &std::path::Path| std::fs::metadata(path).map(|found| (found.dev(), found.ino()));
    let base = crate::fsops::resolve(base);
    let destination = match identity(&crate::fsops::resolve(destination)) {
        Ok(destination) => destination,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    kept.iter().any(
        |kept| match std::fs::canonicalize(base.join(OsStr::from_bytes(kept))) {
            Ok(source) => source
                .ancestors()
                .any(|ancestor| identity(ancestor).map_or(true, |found| found == destination)),
            // The copy reports a missing path.
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        },
    )
}

/// The last line of a copy that stopped on an error while the progress
/// display was shown.
fn stopped_copy_footer(errors: u64) -> &'static str {
    match errors {
        0 => "syq: copy failed",
        1 => "syq: copy failed; see the error above",
        _ => "syq: copy failed; see the errors above",
    }
}

/// The message a panic was raised with, when it has one.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message")
}

/// A finished connection need not wait for its helper to exit, except where
/// the helper listens on the only TCP port the next copy may use. Port 0 asks
/// the kernel for a free port, so it never holds one the next copy needs.
fn helpers_hold_the_only_tcp_port(tcp_ports: Option<(u16, u16)>) -> bool {
    matches!(tcp_ports, Some((lo, hi)) if lo == hi && lo != 0)
}

/// lstat (or stat, with `follow`) each path on `conn`.
fn stat_many(
    conn: &mut dyn Conn,
    paths: Vec<PathBytes>,
    follow: bool,
) -> Result<Vec<Option<Entry>>> {
    stat_many_registered(conn, paths, None, follow)
}

#[derive(Debug)]
struct RangeReplyMismatch;

impl std::fmt::Display for RangeReplyMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("transfer reply violates the protocol")
    }
}

impl std::error::Error for RangeReplyMismatch {}

fn validate_range_reply(expected_off: u64, expected_len: u64, off: u64, len: usize) -> Result<()> {
    if off != expected_off || len as u64 != expected_len || off.checked_add(len as u64).is_none() {
        return Err(anyhow::Error::new(RangeReplyMismatch).context(format!(
            "source block range ({off}, {len}) does not match requested range ({expected_off}, {expected_len})"
        )));
    }
    Ok(())
}

fn validate_sparse_reply(
    expected_off: u64,
    expected_len: u64,
    off: u64,
    len: u32,
    extents: &[crate::proto::SparseExtent],
) -> Result<()> {
    validate_range_reply(expected_off, expected_len, off, len as usize)?;
    crate::proto::validate_sparse_extents(len, extents)
        .map_err(|error| anyhow::Error::new(RangeReplyMismatch).context(error.to_string()))
}

fn stat_many_registered(
    conn: &mut dyn Conn,
    mut paths: Vec<PathBytes>,
    mut sources: Option<Vec<RegisteredPath>>,
    follow: bool,
) -> Result<Vec<Option<Entry>>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(sources) = &sources {
        if sources.len() != paths.len() {
            bail!("source stat capability count does not match path count");
        }
    }
    let path_bytes = paths.iter().enumerate().fold(0usize, |bytes, (i, path)| {
        bytes.saturating_add(source_request_bytes(
            path,
            sources.as_ref().map(|sources| &sources[i]),
        ))
    });
    if paths.len() > 1 && path_bytes > SOURCE_BATCH_PATH_BYTES {
        let middle = paths.len() / 2;
        let tail_paths = paths.split_off(middle);
        let tail_sources = sources.as_mut().map(|sources| sources.split_off(middle));
        let mut entries = stat_many_registered(conn, paths, sources, follow)?;
        entries.extend(stat_many_registered(
            conn,
            tail_paths,
            tail_sources,
            follow,
        )?);
        return Ok(entries);
    }
    stat_reply(conn.call(Request::StatMany {
        paths,
        sources,
        follow,
    })?)
}

fn stat_reply(response: Response) -> Result<Vec<Option<Entry>>> {
    match ok(response, "stat")? {
        Response::Stats(v) => Ok(v),
        other => bail!("unexpected response {other:?}"),
    }
}

/// Look up destination paths, keeping a denied lookup an error rather than an
/// absent entry. Batches follow the ordinary path budget.
fn inspect_destination_paths(
    conn: &mut dyn Conn,
    mut paths: Vec<PathBytes>,
    context: &'static str,
) -> Result<Vec<Option<Entry>>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = paths.iter().fold(0usize, |sum, path| {
        sum.saturating_add(source_request_bytes(path, None))
    });
    if paths.len() > 1 && bytes > SOURCE_BATCH_PATH_BYTES {
        let tail = paths.split_off(paths.len() / 2);
        let mut entries = inspect_destination_paths(conn, paths, context)?;
        entries.extend(inspect_destination_paths(conn, tail, context)?);
        return Ok(entries);
    }
    let count = paths.len();
    match ok(conn.call(Request::PruneLookup { paths })?, context)? {
        Response::Stats(entries) if entries.len() == count => Ok(entries),
        other => bail!("unexpected destination inspection response {other:?}"),
    }
}

fn target_identity(entry: &impl ScannedFile) -> TargetCondition {
    let (dev, ino, ..) = entry.identity();
    TargetCondition::Matches { dev, ino }
}

/// Tests pause a copy whose placement requires a new or existing target
/// here, between checking that target and selecting its directory.
#[cfg(debug_assertions)]
fn hold_after_target_precondition_for_test(args: &Args) -> Result<()> {
    if args.native.target_existence == Existence::Any {
        return Ok(());
    }
    crate::fsops::test_race_barrier(
        "SYQ_TEST_TARGET_PRECONDITION_READY_FILE",
        "SYQ_TEST_TARGET_PRECONDITION_CONTINUE_FILE",
        "target precondition",
    )
}

#[cfg(not(debug_assertions))]
fn hold_after_target_precondition_for_test(_args: &Args) -> Result<()> {
    Ok(())
}

/// A destination that must be new but already exists. `target` is shown as
/// `display_plan_target` shows it.
fn new_target_exists(target: &str) -> anyhow::Error {
    CopyProblem::Conflict(format!(
        "target {target} already exists, but the selected placement requires a new path"
    ))
    .into()
}

/// Creating a destination root under `condition` failed with `error`. One
/// that must be new and was found already there when the receiver created
/// it, after the pathname check found it missing, is reported as that check
/// reports one: the receiver created nothing in its place.
fn new_root_refused(
    error: anyhow::Error,
    condition: TargetCondition,
    target: &str,
) -> anyhow::Error {
    let exists = crate::conn::wire_error_of(&error)
        .is_some_and(|error| error.io_kind == Some(WireIoKind::AlreadyExists));
    if condition == TargetCondition::Absent && exists {
        new_target_exists(target)
    } else {
        error
    }
}

/// Create the destination root `dst_root`, shown in errors as `shown`.
fn mkdir_root(
    conn: &mut dyn Conn,
    (dst_root, shown): (&[u8], &str),
    condition: TargetCondition,
    mode: u32,
) -> Result<Entry> {
    let ops = vec![Op::Mkdir {
        path: dst_root.to_vec(),
        mode,
        condition,
    }];
    // The receiver looks at the directory right after it made it. The replies
    // are taken in that order, so that each failure is told as what it is.
    let made = conn.send_pending(Request::Apply { ops })?;
    let found = conn.send_pending(Request::StatMany {
        paths: vec![dst_root.to_vec()],
        sources: None,
        follow: false,
    });
    match ok(conn.take_reply(made)?, "mkdir")? {
        Response::Applied(errs) => mkdir_apply_result(errs)?,
        other => bail!("unexpected response {other:?}"),
    }
    stat_reply(conn.take_reply(found?)?)?
        .pop()
        .flatten()
        .filter(|entry| entry.kind == Kind::Dir)
        .with_context(|| format!("created target {shown} is not a directory"))
}

fn mkdir_apply_result(results: Vec<ApplyResult>) -> Result<()> {
    if let Some(error) = results.into_iter().find_map(Result::err) {
        return Err(endpoint_error(error)).context("mkdir");
    }
    Ok(())
}

/// Lexically canonical spelling of a root path: `.` components and duplicate
/// or trailing slashes dropped (`dst/.` -> `dst`, `dst//x` -> `dst/x`), the
/// leading `/` or `~` kept, a path that is nothing but dots left as `.`.
/// A `~` that only dropping a leading `.` would bring to the front keeps a
/// `./` before it (`./~/x` -> `./~/x`), so it still names a directory called
/// `~` rather than the home directory.
/// Trailing-slash semantics are read off the Location before this runs.
pub(crate) fn clean_root(p: &[u8]) -> PathBytes {
    let names_home = |path: &[u8]| path == b"~" || path.starts_with(b"~/");
    let absolute = p.starts_with(b"/");
    let mut out: PathBytes = if absolute { b"/".to_vec() } else { Vec::new() };
    for comp in p.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if !out.is_empty() && !out.ends_with(b"/") {
            out.push(b'/');
        }
        out.extend_from_slice(comp);
    }
    if out.is_empty() {
        out.extend_from_slice(if absolute { b"/" } else { b"." });
    }
    if names_home(&out) && !names_home(p) {
        out.splice(0..0, *b"./");
    }
    out
}

fn source_changed(before: &impl ScannedFile, now: Option<&Entry>) -> bool {
    now.is_none_or(|entry| {
        entry.kind != Kind::File
            || entry.size != before.size()
            || (entry.mtime, entry.mtime_nsec) != before.mtime()
            || (before.inode_metadata().is_some()
                && (entry.dev, entry.ino, entry.ctime, entry.ctime_nsec) != before.identity())
    })
}

fn stat_one(conn: &mut dyn Conn, path: &[u8], follow: bool) -> Result<Option<Entry>> {
    Ok(stat_many(conn, vec![path.to_vec()], follow)?
        .pop()
        .flatten())
}

/// Placement conditions and fresh-tree planning need a real absence: a denied
/// lookup must not let --as-new or --if-exists=keep replace an existing entry.
fn inspect_placement_target(conn: &mut dyn Conn, path: &[u8]) -> Result<Option<Entry>> {
    Ok(
        inspect_destination_paths(conn, vec![path.to_vec()], "inspect placement target")?
            .pop()
            .flatten(),
    )
}

/// The type of the source that registration selected and holds: a directory,
/// or the exact entry it names.
fn registered_kind(root: &RegisteredSourceRoot) -> Kind {
    root.expected_leaf
        .as_ref()
        .map_or(Kind::Dir, |leaf| crate::fsops::entry_kind(leaf.file_type))
}

/// Native selectors are structural: validate every selected root before a
/// missing --into target can be created. The registered selection is
/// authoritative here, so its operator path is not resolved again. Named
/// symlinks are reported together, as a glob can name several.
fn check_native_sources(
    args: &Args,
    sources: &[Location],
    roots: &[RegisteredSourceRoot],
) -> Result<()> {
    if args.native.interface == Interface::Rsync {
        return Ok(());
    }
    let mut links = Vec::new();
    for (source, root) in sources.iter().zip(roots) {
        let kind = registered_kind(root);
        if refuses_named_symlink(source.selection, kind) {
            links.push(source.path.as_slice());
        } else {
            validate_native_source_type(&source.path, source.selection, kind)?;
        }
    }
    if links.is_empty() {
        Ok(())
    } else {
        Err(named_symlink_sources_error(&links, sources.len()))
    }
}

/// Whether the copy goes into the directory `dst_root`, rather than to that name,
/// with this `found` there. An error if it is refused then. All such refusals are
/// here, so that a receiver can be told of them in advance (`GoesOn`).
fn goes_into(
    args: &Args,
    (dst, dst_root): (&Location, &[u8]),
    found: Option<Kind>,
    (multiple_source_operands, missing_is_dir): (bool, bool),
) -> Result<bool> {
    let shown = || display_plan_target(dst, dst_root, args);
    match args.native.target_existence {
        Existence::New if found.is_some() => return Err(new_target_exists(&shown())),
        Existence::Existing if found.is_none() => bail!(CopyProblem::Conflict(format!(
            "target {} does not exist, but the selected placement requires an existing path",
            shown()
        ))),
        Existence::Any | Existence::New | Existence::Existing => {}
    }
    let native = args.native.interface != Interface::Rsync;
    let follows = args.follows_native_destination_paths();
    let restricted = args.receiver.restricted_grant.is_some();
    let into = match (args.native.placement, found) {
        // A restricted receiver that follows a destination symlink shows the
        // directory it leads to; one that does not, as a receiving machine,
        // shows the link.
        (Placement::Into, Some(Kind::Symlink)) if native && follows && restricted => {
            bail!(CopyProblem::Conflict(format!(
                "--into destination {} is a symlink, and this receiver does not follow destination symlinks; name the directory the link points to",
                shown()
            )))
        }
        (Placement::Into, Some(Kind::Symlink)) if native && !follows => {
            bail!(CopyProblem::Conflict(format!(
                "--into destination {} is a symlink; pass --follow-dst (or --follow) to resolve destination symlinks",
                shown()
            )))
        }
        (Placement::Into, Some(kind)) if kind != Kind::Dir => {
            bail!(CopyProblem::Conflict(format!(
                "--into target {} exists but is not a directory",
                shown()
            )))
        }
        (Placement::Into, _) | (Placement::Rsync, Some(Kind::Dir)) => true,
        (Placement::Rsync, Some(_)) if multiple_source_operands => {
            bail!("destination must be a directory when copying multiple sources")
        }
        (Placement::Rsync, None) => missing_is_dir,
        (Placement::Rsync, Some(_)) | (Placement::As, _) => false,
    };
    if let Some(kind) = found.filter(|kind| *kind != Kind::Dir && args.files_from.is_some()) {
        bail!(
            "{} needs a directory destination; {} is a {kind:?}",
            if args.relative { "-R" } else { "--files-from" },
            shown(),
        );
    }
    Ok(into)
}

/// Check that every source still exists. With `only_that`, leave whatever else is
/// wrong with one to the copy, which says more about it.
fn confirm_sources(
    conn: &mut dyn Conn,
    sources: &[Location],
    roots: &[RegisteredSourceRoot],
    args: &Args,
    only_that: bool,
) -> Result<()> {
    stat_registered_sources(conn, sources, roots, args, |source, entry| {
        if only_that && matches!(&entry, Err(error) if os_kind_of(error) != Some("not_found")) {
            return Ok(());
        }
        entry?.with_context(|| format!("source {} does not exist", display(&source.path)))?;
        Ok(())
    })
}

/// Pipeline a bounded number of lookups, one request per argument. Each
/// argument keeps its own follow policy and endpoint error. Apply results in
/// argument order and drain the issued lookups if validation stops early.
fn stat_registered_sources<'a>(
    conn: &mut dyn Conn,
    sources: &'a [Location],
    roots: &[RegisteredSourceRoot],
    args: &Args,
    mut visit: impl FnMut(&'a Location, Result<Option<Entry>>) -> Result<()>,
) -> Result<()> {
    let depth = if conn.supports_request_pipelining() {
        conn.reply_queue()
            .unwrap_or(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH)
            .clamp(1, crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH)
    } else {
        1
    };
    for (sources, roots) in sources.chunks(depth).zip(roots.chunks(depth)) {
        let sent: Vec<_> = sources
            .iter()
            .zip(roots)
            .map(|(source, root)| {
                conn.send(Request::StatMany {
                    paths: vec![source.path.clone()],
                    sources: Some(vec![root.selection.clone()]),
                    follow: source.follows_root(args.follows_native_source_paths()),
                })
            })
            .collect();
        let mut result = Ok(());
        for (source, sent) in sources.iter().zip(sent) {
            let entry = sent
                .and_then(|()| conn.recv())
                .and_then(stat_reply)
                .and_then(|mut entries| {
                    anyhow::ensure!(
                        entries.len() == 1,
                        "stat reply count {} does not match request count 1",
                        entries.len()
                    );
                    Ok(entries.pop().flatten())
                });
            if result.is_ok() {
                result = visit(source, entry);
            }
        }
        result?;
    }
    Ok(())
}

/// A copy that cannot widen its destination requires search permission on
/// the selection, as rsync, which enters its destination first, does.
fn operator_directory_request(
    path: &[u8],
    allow_missing: bool,
    symlink_policy: OperatorSymlinkPolicy,
    require_search: bool,
) -> Request {
    Request::CheckOperatorDirectory {
        path: path.to_vec(),
        allow_missing,
        symlink_policy,
        require_search,
    }
}

fn check_operator_directory(
    conn: &mut dyn Conn,
    path: &[u8],
    allow_missing: bool,
    symlink_policy: OperatorSymlinkPolicy,
    require_search: bool,
) -> Result<Option<DirectoryAnchor>> {
    match ok(
        conn.call(operator_directory_request(
            path,
            allow_missing,
            symlink_policy,
            require_search,
        ))?,
        &format!("check {}", display(path)),
    )? {
        Response::DirectorySelection(selection) => Ok(selection),
        other => bail!("unexpected response {other:?}"),
    }
}

/// With `access`, owned directories the check must enter may briefly gain
/// search permission; the value says whether the selected directory itself
/// belongs to the copy. `pruned_sources` is the number of named sources when
/// the copy prunes.
fn check_operator_directory_ancestry(
    conn: &mut dyn Conn,
    checks: Vec<DirectoryAncestryCheck>,
    shared_suffixes: Vec<PathBytes>,
    access: Option<bool>,
) -> Result<Vec<SourceDirectoryRelations>> {
    let request = Request::CheckOperatorDirectoryAncestry {
        checks,
        shared_suffixes,
        access,
    };
    match ok(conn.call(request)?, "destination ancestry")? {
        Response::DirectoryRelations(relations) => Ok(relations),
        other => bail!("unexpected response {other:?}"),
    }
}

/// The same source selection drives ordinary registration and laptop approval.
pub(crate) fn source_registration(
    sources: &[Location],
    args: &Args,
) -> (
    SourceRootBase,
    Vec<SourceRootSelection>,
    OperatorSymlinkPolicy,
) {
    let base = if let Some(path) = &args.native.source_root {
        SourceRootBase {
            path: Some(path.clone()),
            confined: true,
        }
    } else {
        SourceRootBase {
            path: args.native.source_cwd.clone(),
            confined: false,
        }
    };
    let selections = sources
        .iter()
        .map(|source| SourceRootSelection {
            path: source.path.clone(),
            // --files-from has always required its source operand to resolve
            // to a directory. Descendant-link policy remains unchanged and is
            // deliberately not encoded by this selected-root flag.
            follow_root: args.files_from.is_some()
                || source.follows_root(args.follows_native_source_paths()),
        })
        .collect();
    (
        base,
        selections,
        source_operator_symlink_policy(args, !sources.iter().any(Location::is_remote)),
    )
}

/// The invoking machine knows the source endpoint. Only the helper knows
/// which of the selected paths failed.
pub(crate) fn source_context(source: &Location, args: &Args) -> String {
    if let Some(host) = &source.host {
        let endpoint = crate::cli::endpoint_label(source.user.as_deref(), host, source.port);
        format!("source on {endpoint}")
    } else if let Some(host) = &args.output.plan_source_host {
        format!("source on {}", crate::output::display_name(host.as_bytes()))
    } else if args.route.delegated {
        "source on the coordinating server".into()
    } else {
        "local source".into()
    }
}

/// Register the sources of a copy.
pub(crate) fn register_source_roots(
    conn: &mut dyn Conn,
    sources: &[Location],
    args: &Args,
    shared_workers: usize,
    independent_handoff_workers: usize,
) -> Result<Vec<RegisteredSourceRoot>> {
    let registration = request_source_roots(
        conn,
        sources,
        args,
        shared_workers,
        independent_handoff_workers,
    )?;
    take_source_roots(conn, registration, sources, args)
}

/// `register_source_roots`, up to its reply, for `take_source_roots`.
fn request_source_roots(
    conn: &mut dyn Conn,
    sources: &[Location],
    args: &Args,
    shared_workers: usize,
    independent_handoff_workers: usize,
) -> Result<crate::conn::PendingReply> {
    let (base, selections, symlink_policy) = source_registration(sources, args);
    conn.send_pending(Request::RegisterSourceRoots {
        base,
        selections,
        symlink_policy,
        shared_workers,
        independent_handoff_workers,
    })
}

fn send_budget(reply: Response) -> Result<crate::descriptor_broker::DescriptorTicket> {
    match reply {
        Response::SendBudget(ticket) => Ok(ticket),
        Response::Err(error) => bail!("configure bandwidth: {error}"),
        _ => bail!("unexpected bandwidth reply"),
    }
}

fn take_source_roots(
    conn: &mut dyn Conn,
    registration: crate::conn::PendingReply,
    sources: &[Location],
    args: &Args,
) -> Result<Vec<RegisteredSourceRoot>> {
    match conn.take_reply(registration)? {
        Response::SourceRootsRegistered(roots) if roots.len() == sources.len() => Ok(roots),
        Response::SourceRootsRegistered(roots) => bail!(
            "source endpoint registered {} roots for {} selections",
            roots.len(),
            sources.len()
        ),
        other => {
            let context = sources
                .first()
                .filter(|_| !debug())
                .map(|source| source_context(source, args));
            let other = ok(other, context.as_deref().unwrap_or("register source roots"))?;
            bail!("unexpected response {other:?}")
        }
    }
}

/// The mode a new destination directory is created with when no source
/// mode applies: as `mkdir` and rsync create one, limited by the umask of
/// the process that creates it.
const NEW_DIRECTORY_MODE: u32 = 0o777;

/// Whether the directory a copy goes into (an `--into` target, or the parent
/// of an `--as` target) is widened for its owner when it lacks owner access:
/// the one rule for one found existing, one another process created before
/// syq's mkdir, and one found when the planner creates it after the scan.
/// Only `all` widens it. Under `rsync` planning widens the directories the
/// copy includes, a contents copy's destination among them, as rsync does.
/// Dry runs never widen.
fn widens_destination_container(opts: &Opts) -> bool {
    opts.widen_dirs == WidenDirs::All && opts.may_widen_directory_permissions()
}

/// The access to request for the operator directory `selection`, known by
/// `request_prefix`: the owner permission `access`, when `widen` allows it
/// and the directory lacks some owner access.
fn selected_container_access(
    widen: bool,
    request_prefix: &[u8],
    selection: &DirectoryAnchor,
    access: u32,
) -> Option<(PathBytes, TargetCondition, u32)> {
    (widen && selection.needs_owner_access).then(|| {
        (
            request_prefix.to_vec(),
            TargetCondition::Matches {
                dev: selection.dev,
                ino: selection.ino,
            },
            access,
        )
    })
}

fn destination_filesystem_info(
    conn: &mut dyn Conn,
    check_empty: bool,
    target: Option<DestinationFilesystemTarget>,
) -> Result<Option<DestinationFilesystemInfo>> {
    filesystem_info_reply(conn.call(Request::DestinationFilesystemInfo {
        check_empty,
        target,
    })?)
}

fn filesystem_info_reply(response: Response) -> Result<Option<DestinationFilesystemInfo>> {
    match response {
        Response::DestinationFilesystemInfo(info) => Ok(Some(info)),
        // Not every filesystem or receiver topology can expose meaningful
        // capacity. Absence of the optimization must not block the copy.
        Response::EndpointError(_) | Response::Err(_) => Ok(None),
        other => bail!("unexpected response {other:?}"),
    }
}

/// Look the destination up and prepare the directory it is written into, if
/// the lookup settles which one that is (`Request::PrepareDestination`).
fn prepare_destination(
    conn: &mut dyn Conn,
    root: &[u8],
    within: DestinationDirectory,
    symlink_policy: OperatorSymlinkPolicy,
    require_search: bool,
    create: Option<NewDestinationDirectory>,
    (names, ahead): (Option<PlannedNames>, Option<SentAhead>),
) -> Result<PreparedDestination> {
    match ok(
        conn.call(Request::PrepareDestination {
            root: root.to_vec(),
            within,
            symlink_policy,
            require_search,
            create,
            names,
            ahead,
        })?,
        "inspect placement target",
    )? {
        Response::DestinationPrepared(prepared) => Ok(*prepared),
        other => bail!("unexpected destination inspection response {other:?}"),
    }
}

/// Create the checked operator directory, `activate_control_destination` for
/// it and look at it, all in one round trip. The receiver anchors the directory
/// it created, which it still holds open. The flag says whether it did create
/// it, rather than finding a directory at its name.
fn create_anchored_directory(
    conn: &mut dyn Conn,
    condition: TargetCondition,
    mode: u32,
    request_prefix: PathBytes,
) -> Result<(DirectoryAnchor, bool, DestinationAnchor, Entry)> {
    conn.send(Request::CreateOperatorDirectory {
        mode,
        require_absent: condition == TargetCondition::Absent,
    })?;
    conn.send(Request::AnchorDestination {
        expected: None,
        request_prefix: request_prefix.clone(),
    })?;
    conn.send(Request::PruneLookup {
        paths: vec![request_prefix.clone()],
    })?;
    // Drain all replies even when creation fails, as
    // `prepare_existing_destination` does.
    let created = conn.recv();
    let registered = conn.recv();
    let entry = conn.recv();
    let (anchor, created) = match ok(created?, "create destination directory")? {
        Response::OperatorDirectoryCreated { anchor, created } => (anchor, created),
        other => bail!("unexpected response {other:?}"),
    };
    let ticket = match ok(registered?, "anchor destination root")? {
        Response::DestinationRegistered(ticket) => ticket,
        other => bail!("unexpected response {other:?}"),
    };
    let entry = match ok(entry?, "inspect destination root")? {
        Response::Stats(mut entries) if entries.len() == 1 => entries.pop().flatten(),
        other => bail!("unexpected destination inspection response {other:?}"),
    }
    .context("the new destination directory is missing")?;
    let destination = DestinationAnchor {
        destination: RegisteredDestinationRoot {
            ticket,
            request_prefix,
        },
        dev: anchor.dev,
        ino: anchor.ino,
    };
    Ok((anchor, created, destination, entry))
}

/// What `create_anchored_directory` returns, where `prepare_destination` had
/// the receiver create the directory.
fn created_directory(
    result: std::result::Result<CreatedDestination, WireError>,
    request_prefix: PathBytes,
) -> Result<(DirectoryAnchor, bool, DestinationAnchor, Entry)> {
    let created = result
        .map_err(endpoint_error)
        .context("create destination directory")?;
    let destination = DestinationAnchor {
        destination: RegisteredDestinationRoot {
            ticket: created.ticket,
            request_prefix,
        },
        dev: created.anchor.dev,
        ino: created.anchor.ino,
    };
    Ok((created.anchor, created.created, destination, created.entry))
}

fn activate_control_destination(
    conn: &mut dyn Conn,
    selection: DirectoryAnchor,
    request_prefix: PathBytes,
) -> Result<DestinationAnchor> {
    match ok(
        conn.call(Request::AnchorDestination {
            expected: Some((selection.dev, selection.ino)),
            request_prefix: request_prefix.clone(),
        })?,
        "anchor destination root",
    )? {
        Response::DestinationRegistered(ticket) => Ok(DestinationAnchor {
            destination: RegisteredDestinationRoot {
                ticket,
                request_prefix,
            },
            dev: selection.dev,
            ino: selection.ino,
        }),
        other => bail!("unexpected response {other:?}"),
    }
}

/// These requests can be pipelined because selection and capacity inspection
/// are read-only and anchoring registers a descriptor without changing files.
/// The receiver checks the observed inode before issuing the worker ticket.
fn prepare_existing_destination(
    conn: &mut dyn Conn,
    path: &[u8],
    symlink_policy: OperatorSymlinkPolicy,
    expected: &Entry,
    request_prefix: PathBytes,
    require_search: bool,
) -> Result<(
    Option<DirectoryAnchor>,
    Option<DestinationFilesystemInfo>,
    DestinationAnchor,
)> {
    conn.send(operator_directory_request(
        path,
        false,
        symlink_policy,
        require_search,
    ))?;
    conn.send(Request::DestinationFilesystemInfo {
        check_empty: true,
        target: None,
    })?;
    conn.send(Request::AnchorDestination {
        expected: Some((expected.dev, expected.ino)),
        request_prefix: request_prefix.clone(),
    })?;
    // Drain all replies even when a receiver check fails: pooled control
    // sessions must never keep an unread response from a preceding copy.
    let selection = conn.recv();
    let filesystem = conn.recv();
    let anchor = conn.recv();
    let selection = match ok(selection?, "check the destination directory")? {
        Response::DirectorySelection(selection) => selection,
        other => bail!("unexpected response {other:?}"),
    };
    let filesystem = match filesystem? {
        Response::DestinationFilesystemInfo(info) => Some(info),
        Response::EndpointError(_) | Response::Err(_) => None,
        other => bail!("unexpected response {other:?}"),
    };
    let anchor = match ok(anchor?, "anchor destination root")? {
        Response::DestinationRegistered(ticket) => DestinationAnchor {
            destination: RegisteredDestinationRoot {
                ticket,
                request_prefix,
            },
            dev: expected.dev,
            ino: expected.ino,
        },
        other => bail!("unexpected response {other:?}"),
    };
    Ok((selection, filesystem, anchor))
}

/// Select a missing remote destination's directory and inspect its
/// filesystem in one network turn. Both are read-only, and the receiver
/// inspects the directory the selection retained.
fn check_missing_destination(
    conn: &mut dyn Conn,
    path: &[u8],
    symlink_policy: OperatorSymlinkPolicy,
    require_search: bool,
) -> Result<(Option<DirectoryAnchor>, Option<DestinationFilesystemInfo>)> {
    conn.send(operator_directory_request(
        path,
        true,
        symlink_policy,
        require_search,
    ))?;
    conn.send(Request::DestinationFilesystemInfo {
        check_empty: false,
        target: None,
    })?;
    // Drain both replies even when the selection fails: pooled control
    // sessions must never keep an unread response from a preceding copy.
    let selection = conn.recv();
    let filesystem = conn.recv();
    let selection = match ok(selection?, "check the destination directory")? {
        Response::DirectorySelection(selection) => selection,
        other => bail!("unexpected response {other:?}"),
    };
    let filesystem = match filesystem? {
        Response::DestinationFilesystemInfo(info) => Some(info),
        Response::EndpointError(_) | Response::Err(_) => None,
        other => bail!("unexpected response {other:?}"),
    };
    Ok((selection, filesystem))
}

fn ancestor_prefixes(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter_map(|(index, byte)| (*byte == b'/').then_some(&path[..index]))
}

/// Say which fallbacks cost this snapshot copy disk space: linking or
/// sharing extents that could not be done copies the whole file instead.
fn report_snapshot_notices(dst: &mut dyn Conn, progress: &Progress) {
    use crate::fsops::snapshots::{
        NOTICE_DEDUPE_UNSUPPORTED, NOTICE_LINKS_UNAVAILABLE, NOTICE_LINK_LIMIT,
        NOTICE_OTHER_FILESYSTEM,
    };
    let notices = match dst
        .call(Request::SnapshotNotices)
        .and_then(|response| ok(response, "snapshot notices"))
    {
        Ok(Response::SnapshotNotices(notices)) => notices,
        _ => return,
    };
    for (bit, message) in [
        (
            NOTICE_OTHER_FILESYSTEM,
            "syq: a --link-dest directory is on another filesystem than the destination, so its files were copied rather than linked",
        ),
        (
            NOTICE_LINKS_UNAVAILABLE,
            "syq: --link-dest files could not be hard linked into the destination, so they were copied rather than linked",
        ),
        (
            NOTICE_LINK_LIMIT,
            "syq: some --link-dest files had reached their filesystem's hard link limit, so they were copied rather than linked",
        ),
        (
            NOTICE_DEDUPE_UNSUPPORTED,
            "syq: the destination filesystem cannot share extents, so --dedupe saved no space",
        ),
    ] {
        if notices & bit != 0 {
            progress.eprintln(message);
        }
    }
}

/// Tell the user that partial files an earlier copy left beside `files`
/// copied files remain, and how to remove them from `directory` at the
/// destination, or to list them where they `may_be_payload`. A
/// command-restricted receiver does not remove files, so there the command is
/// only named.
fn earlier_partials_notice(
    files: usize,
    may_be_payload: bool,
    destination: &Endpoint,
    restricted: bool,
    directory: &[u8],
) -> String {
    let clean = if may_be_payload {
        "syq clean-partials -nv"
    } else {
        "syq clean-partials"
    };
    let suggestion = || {
        let on = match destination {
            Endpoint::Remote(spec) if !spec.local_process => {
                if restricted {
                    return None;
                }
                format!(" --on {}", shell_word(spec.label().as_bytes())?)
            }
            _ => String::new(),
        };
        let end_options = if directory.starts_with(b"-") {
            " --"
        } else {
            ""
        };
        Some(format!(
            " with: {clean}{on}{end_options} {}",
            shell_word(directory)?
        ))
    };
    let command = suggestion().unwrap_or_else(|| format!(" with {clean}"));
    let (files, partials, them) = if files == 1 {
        ("1 file".to_owned(), "a partial file", "it")
    } else {
        (format!("{files} files"), "partial files", "them")
    };
    if may_be_payload {
        return format!(
            "syq: {files} had {partials} from an earlier copy, left in place in case this copy read or wrote {them} as an ordinary file, or another is writing {them}; list leftover partials{command}"
        );
    }
    format!(
        "syq: {files} had {partials} from an earlier copy, left in place in case another copy is writing {them}; once none is, remove leftover partials{command}"
    )
}

/// The directory of `path`, with its slash, and its last component.
fn split_name(path: &[u8]) -> (&[u8], &[u8]) {
    let name = path.iter().rposition(|byte| *byte == b'/');
    path.split_at(name.map_or(0, |separator| separator + 1))
}

fn parent_path(path: &[u8]) -> PathBytes {
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(0) => b"/".to_vec(),
        Some(index) => path[..index].to_vec(),
        None => b".".to_vec(),
    }
}

/// Fetch the destination root's entry and canonical spelling in one network
/// turn. They are independent read-only queries; sending both before waiting
/// avoids an extra RTT when expanding a remote bare-home destination.
fn stat_and_canonicalize(
    conn: &mut dyn Conn,
    path: &[u8],
) -> Result<(Option<Entry>, std::path::PathBuf)> {
    conn.send(Request::StatMany {
        paths: vec![path.to_vec()],
        sources: None,
        follow: false,
    })?;
    conn.send(Request::Canonicalize {
        path: path.to_vec(),
    })?;
    // Consume both replies before interpreting either endpoint error so the
    // reusable control stream cannot be left one response behind.
    let stat_response = conn.recv();
    let canonical_response = conn.recv();
    let entry = match ok(stat_response?, "stat")? {
        Response::Stats(mut entries) if entries.len() == 1 => entries.pop().flatten(),
        other => bail!("unexpected response {other:?}"),
    };
    let canonical = match ok(canonical_response?, "canonicalize")? {
        Response::Path(path) => crate::fsops::resolve(&path),
        other => bail!("unexpected response {other:?}"),
    };
    Ok((entry, canonical))
}

/// What a source scan gives the planner (`scan_into_planner`).
enum Scanned<'a> {
    /// Apply any earlier work before reporting a scan diagnostic.
    BeforeWarning,
    /// The next batch to plan. `shown` when it was `Upcoming` before.
    Batch { entries: Vec<Entry>, shown: bool },
    /// A batch the scan has complete while earlier ones are still to be
    /// planned (`Conn::scan_ahead`). It comes as a `Batch` in its turn.
    Upcoming(&'a [Entry]),
}

/// Run a source scan whose batches feed the planner, and remember whether it
/// reported any problem — `scan_warned` is what gates --delete, so every
/// source walk must go through here. With `ahead`, `f` is also shown the
/// batches to come, when the planner looks destinations up early
/// (`Planner::looks_up_early`).
fn scan_into_planner(
    pl: &mut Planner<'_>,
    src: &mut dyn Conn,
    root: &[u8],
    source: Option<&RegisteredPath>,
    (follow_root, ahead): (bool, bool),
    ignore: &[String],
    f: impl FnMut(&mut Planner<'_>, Scanned<'_>) -> Result<()>,
) -> Result<()> {
    let progress = pl.progress;
    let quiet = pl.opts.quiet;
    let warned = std::cell::Cell::new(false);
    pl.set_scan_batches(src);
    let ahead = ahead && pl.looks_up_early();
    // The planner, callback, number of shown batches and any error from
    // draining earlier work. The warning callback itself cannot return it.
    let state = std::cell::RefCell::new((pl, f, 0usize, None));
    let mut warn = |w: crate::proto::ScanWarning| {
        let (pl, f, _, error) = &mut *state.borrow_mut();
        if error.is_some() {
            return;
        }
        if let Err(e) = f(pl, Scanned::BeforeWarning) {
            *error = Some(e);
            return;
        }
        // "skipping …" is a notice (nothing the copy owes is missing);
        // anything else from the scanner means an entry was lost.
        if w.message.starts_with("skipping ") {
            if !quiet {
                progress.eprintln(&format!("syq: {w}"));
            }
        } else {
            warned.set(true);
            crate::open_files::explain_wire(&w.error);
            progress.error_classified(&format!("syq: {w}"), Some("io"), wire_os_kind(&w.error));
        }
    };
    let mut sink = |entries: Vec<Entry>| {
        let (pl, f, shown, error) = &mut *state.borrow_mut();
        if let Some(error) = error.take() {
            return Err(error);
        }
        let was_shown = *shown > 0;
        *shown -= usize::from(was_shown);
        f(
            pl,
            Scanned::Batch {
                entries,
                shown: was_shown,
            },
        )
    };
    let mut upcoming = |entries: &[Entry]| {
        let (pl, f, shown, error) = &mut *state.borrow_mut();
        // Only a hint: the batch's own turn reports what goes wrong.
        if error.is_none() && f(pl, Scanned::Upcoming(entries)).is_ok() {
            *shown += 1;
        }
    };
    let res = src.scan_ahead(
        root,
        source,
        follow_root,
        ignore,
        false,
        &mut sink,
        ahead.then_some(&mut upcoming as crate::scan::Upcoming<'_>),
        &mut |_| Ok(()),
        &mut warn,
    );
    let (pl, _, _, error) = state.into_inner();
    // Batches shown but never planned leave their lookups unanswered.
    pl.drop_early_lookups();
    if warned.get() {
        pl.scan_warned = true;
    }
    if let Some(error) = error {
        return Err(error);
    }
    progress.paths_ignored.fetch_add(res?, Relaxed);
    Ok(())
}

/// If `entry` is a symlink whose (possibly chained) target is a directory,
/// return the target path and entry; otherwise return the original pair.
fn follow_dir_symlink(
    conn: &mut dyn Conn,
    path: &[u8],
    entry: Option<Entry>,
) -> Result<(PathBytes, Option<Entry>)> {
    let Some(first) = entry.as_ref().filter(|e| e.kind == Kind::Symlink) else {
        return Ok((path.to_vec(), entry));
    };
    let mut cur_path = path.to_vec();
    let mut cur = first.clone();
    for _ in 0..16 {
        let Some(target) = cur.link.clone() else {
            break;
        };
        let next_path = if target.starts_with(b"/") {
            target
        } else {
            let parent = cur_path
                .iter()
                .rposition(|&c| c == b'/')
                .map(|i| cur_path[..i].to_vec())
                .unwrap_or_default();
            join(&parent, &target)
        };
        match stat_one(conn, &next_path, false)? {
            Some(e) if e.kind == Kind::Dir => return Ok((next_path, Some(e))),
            Some(e) if e.kind == Kind::Symlink => {
                cur = e;
                cur_path = next_path;
            }
            _ => break,
        }
    }
    Ok((path.to_vec(), entry))
}

/// Resolve a symlink used as a directly supplied native container. Explicit
/// Destination following selects the referent regardless of its type; the caller then
/// requires the result to be a directory. Placement forms that allow a
/// missing target may create the referent of a dangling chain.
fn follow_container_symlink(
    conn: &mut dyn Conn,
    path: &[u8],
    entry: Option<Entry>,
    allow_missing: bool,
) -> Result<(PathBytes, Option<Entry>)> {
    let Some(mut current) = entry else {
        return Ok((path.to_vec(), None));
    };
    let mut current_path = path.to_vec();
    for _ in 0..40 {
        if current.kind != Kind::Symlink {
            return Ok((current_path, Some(current)));
        }
        let target = current
            .link
            .as_deref()
            .context("symlink entry did not include its target")?;
        current_path = if target.starts_with(b"/") {
            target.to_vec()
        } else {
            join(&parent_path(&current_path), target)
        };
        match stat_one(conn, &current_path, false)? {
            Some(entry) => current = entry,
            None if allow_missing => return Ok((current_path, None)),
            None => {
                bail!(
                    "{} goes through a symlink whose target is missing",
                    display(path)
                )
            }
        }
    }
    bail!("too many symlink levels in {}", display(path))
}

fn display(p: &[u8]) -> String {
    crate::output::display_name(p).into_owned()
}

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Dir => "directory",
        Kind::File => "regular file",
        Kind::Symlink => "symlink",
        Kind::Fifo => "FIFO",
        Kind::Socket => "socket",
        Kind::CharDev => "character device",
        Kind::BlockDev => "block device",
        Kind::Other => "unsupported entry",
    }
}

fn special_creation_supported(destination_supports_sockets: bool, kind: Kind) -> bool {
    kind != Kind::Socket || destination_supports_sockets
}

/// `two_second` compares modification times as on FAT (see
/// `Opts::mtime_matches`).
fn metadata_differs(source: &Meta, destination: &Meta, flags: u8, two_second: bool) -> bool {
    (source.inode_metadata.is_some() && source.inode_metadata != destination.inode_metadata)
        || (flags & flags::MODE != 0 && source.mode & 0o7777 != destination.mode & 0o7777)
        || (flags & flags::OWNER != 0 && source.uid != destination.uid)
        || (flags & flags::GROUP != 0 && source.gid != destination.gid)
        || (flags & flags::TIMES != 0 && metadata_mtime_differs(source, destination, two_second))
}

fn metadata_mtime_differs(source: &Meta, destination: &Meta, two_second: bool) -> bool {
    if two_second {
        !two_second_mtime_matches(source.mtime, destination.mtime)
    } else {
        source.mtime != destination.mtime
            || !destination_fraction_matches(source.mtime_nsec, destination.mtime_nsec)
    }
}

/// FAT stores an even number of seconds: Linux and macOS round a written
/// time down to one, other systems may round it up. Either way it stays
/// within a second of the time written.
fn two_second_mtime_matches(source: i64, destination: i64) -> bool {
    source.abs_diff(destination) <= 1
}

fn publication_metadata_flags(requested: u8) -> u8 {
    if requested & flags::MODE != 0 {
        requested
    } else {
        requested | flags::RECEIVER_MODE
    }
}

fn display_at(host: Option<&str>, path: &[u8]) -> String {
    let path = crate::output::display_name(path);
    match host {
        Some(host) => format!("{host}:{path}"),
        None => path.into_owned(),
    }
}

fn location_host(loc: &Location) -> Option<String> {
    loc.host
        .as_deref()
        .map(|host| crate::cli::endpoint_label(loc.user.as_deref(), host, loc.port))
}

fn display_location(loc: &Location, path: &[u8]) -> String {
    display_at(location_host(loc).as_deref(), path)
}

fn plan_host(loc: &Location, args: &Args) -> Option<String> {
    location_host(loc).or_else(|| args.output.plan_source_host.clone())
}

fn display_plan_source(loc: &Location, args: &Args) -> String {
    let base = args
        .native
        .source_root
        .as_deref()
        .or(args.native.source_cwd.as_deref());
    display_source_at(plan_host(loc, args).as_deref(), base, &loc.path)
}

fn display_source_at(host: Option<&str>, base: Option<&[u8]>, path: &[u8]) -> String {
    // Absolute paths and home-relative paths bypass -C on the source host.
    let joined;
    let path = match base {
        Some(base) if !path.starts_with(b"/") && path != b"~" && !path.starts_with(b"~/") => {
            // The mapping worker joins paths to its implicit "." root.
            // Avoid adding that extra component to an explicit -C base.
            joined = join(base, path.strip_prefix(b"./").unwrap_or(path));
            &joined
        }
        _ => path,
    };
    display_at(host, path)
}

fn display_plan_target(loc: &Location, path: &[u8], args: &Args) -> String {
    display_at(plan_host(loc, args).as_deref(), path)
}

fn remote_data_transport(spec: &RemoteSpec) -> &'static str {
    if spec.file_path.is_some() {
        return "explicit data path";
    }
    match spec.data_transport() {
        DataTransport::EncryptedTcp => "encrypted TCP",
        DataTransport::UnencryptedTcp => "unencrypted TCP",
        DataTransport::Udp => "encrypted UDP",
        DataTransport::Ssh => "ssh",
    }
}

fn real_remote_spec(endpoint: &Endpoint) -> Option<&RemoteSpec> {
    match endpoint {
        Endpoint::Remote(spec) if !spec.local_process => Some(spec),
        Endpoint::Local { .. } | Endpoint::Remote(_) => None,
    }
}

fn selected_route(src: &Endpoint, dst: &Endpoint, args: &Args) -> String {
    let route = match (real_remote_spec(src), real_remote_spec(dst)) {
        (None, None) => args.output.plan_source_host.as_ref().map_or_else(
            || "local filesystem".to_string(),
            |host| format!("local filesystem on {host}"),
        ),
        (None, Some(spec)) => match &args.output.plan_source_host {
            Some(source) => format!(
                "{} from {source} to {}",
                remote_data_transport(spec),
                spec.label()
            ),
            None => format!("{} to {}", remote_data_transport(spec), spec.label()),
        },
        (Some(spec), None) => {
            format!("{} from {}", remote_data_transport(spec), spec.label())
        }
        (Some(source), Some(target)) => format!(
            "{} from {} through this machine, {} to {}",
            remote_data_transport(source),
            source.label(),
            remote_data_transport(target),
            target.label()
        ),
    };
    let remote = src.is_remote() || dst.is_remote();
    let unit = |n: usize| match (remote, n) {
        (true, 1) => "connection",
        (true, _) => "connections",
        (false, 1) => "worker",
        (false, _) => "workers",
    };
    let concurrency = if args.transfer.connections_default {
        format!(
            "{} initial {} (auto-tuned)",
            args.transfer.connections,
            unit(args.transfer.connections)
        )
    } else {
        format!(
            "{} {} (fixed)",
            args.transfer.connections,
            unit(args.transfer.connections)
        )
    };
    format!("{route}; {concurrency}")
}

#[derive(Clone)]
struct FreshCapacityPlan {
    root_existed: bool,
    device: u64,
    target: Option<DestinationFilesystemTarget>,
    logical_bytes: u64,
    objects: u64,
    overflowed: bool,
    hardlink_inodes: std::collections::HashSet<(u64, u64)>,
}

#[cfg(test)]
mod tests;
