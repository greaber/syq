//! Raw byte copies through caller-owned descriptors. The named counterpart is
//! one regular file or one exact S3 key; no file-tree or recovery state is made.
pub(crate) mod batch;
pub(crate) mod check;
pub(crate) mod controls;
pub(crate) mod fd;
mod file;
pub(crate) mod metadata;
pub(crate) mod parallel;
pub(crate) mod report;
pub(crate) mod session;
pub(crate) use controls::validate_controls;
use controls::Controls;

use crate::cli::{Args, Location};
use crate::process::signals;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicBool, Ordering::Relaxed},
    Arc,
};

// Active payloads and idle reusable buffers each have a session-wide bound.
const BUFFER_BYTES: usize = 128 << 20;
const GRANULE: usize = 1024;
const CHUNK: usize = 4 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Settings {
    request_size: usize,
    algorithm: crate::hashing::HashAlgorithm,
    verify: bool,
    open_noatime: bool,
    sparse: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            request_size: CHUNK,
            algorithm: Default::default(),
            verify: false,
            open_noatime: false,
            sparse: false,
        }
    }
}

impl Settings {
    fn hash(self, data: &[u8]) -> [u8; 32] {
        if self.verify {
            self.algorithm.hash(data)
        } else {
            [0; 32]
        }
    }
    fn matches(self, data: &[u8], hash: [u8; 32]) -> bool {
        !self.verify || self.algorithm.hash(data) == hash
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub source: Option<fd::Source>,
    pub as_fd: Option<i32>,
    pub commit_fd: Option<i32>,
    pub location: Option<Location>,
    pub key: Option<String>,
    pub follow: bool,
    pub root: Option<Vec<u8>>,
    pub placement: StreamPlacement,
}

/// The destination operand remains separate from the source basename so that
/// existence conditions apply to the container for --into-* placement.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct StreamPlacement {
    pub name: Option<Vec<u8>>,
    pub existence: crate::cli::Existence,
    /// The path is relative to the mapping's checked destination directory.
    pub in_mapping: bool,
    /// A callback already selected this file's parent on the control session.
    pub(crate) admission: Option<u64>,
}

impl StreamPlacement {
    /// Whether the file itself must be new, and not the directory it goes to.
    fn is_new_file(&self) -> bool {
        let exact = self.name.is_none() && !self.in_mapping;
        exact && self.existence == crate::cli::Existence::New
    }
}

// Carried by the trailing DescriptorCopy request, behind the exact-build
// handshake. Only unrestricted control sessions may use this protocol;
// it never interprets grants or existing recovery records.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Operation {
    Open {
        entry: u64,
        dry_run: bool,
        only_new: bool,
        only_existing: bool,
        path: Vec<u8>,
        write: bool,
        follow: bool,
        root: Option<Vec<u8>>,
        placement: StreamPlacement,
        settings: Settings,
        metadata: metadata::Policy,
        source_meta: Option<crate::proto::Meta>,
    },
    Finish {
        entry: u64,
        size: u64,
    },
    Abort(Vec<u64>),
    Batch {
        /// Release reservations from failed producers before admitting more.
        abort: Vec<u64>,
        items: Vec<batch::Item>,
    },
}
pub(crate) use file::{
    resolve_source, write_local_stream, FileWorker, Session, StagePlace, StreamWrite,
};

pub(crate) fn run(mut args: Args) -> Result<i32> {
    crate::process::signals::mark_operation_cancels_on_signals();
    let report = report::Report::start(&args)?;
    if let Err(error) = crate::data_path::prepare(&mut args) {
        Controls::new(&args, report).finish(Some(&error));
        return Err(error);
    }
    let plan = args.streams.plan.take().unwrap();
    let controls = Arc::new(Controls::new(&args, report));
    if args.storage.options.is_some() {
        let ticker = controls.progress.spawn_ticker();
        let result = crate::s3::stream::run(
            &args,
            plan.key.unwrap(),
            plan.source,
            plan.as_fd,
            plan.commit_fd,
            plan.placement,
            &controls,
        );
        controls.progress.stop();
        if let Some(ticker) = ticker {
            let _ = ticker.join();
        }
        controls.finish(result.as_ref().err());
        return result;
    }
    let ticker = controls.progress.spawn_ticker();
    let cancelled = Arc::new(AtomicBool::new(false));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    // They belong to this copy until it has cleaned up. When a terminal is
    // closed, two signals can come, and the second would end the process first.
    let (mut signals, mut hang_up) = {
        let _entered = runtime.enter();
        let signals = signals::interrupt_and_terminate()?;
        (signals, signals::hang_up()?)
    };
    signals::mark_operation_ends_its_login();
    let is_remote = (plan.location.as_ref()).is_some_and(|location| location.host.is_some());
    // Parts of it can block, for instance while a connection closes. A signal
    // has to get through nevertheless. The copy has a thread that is not one of
    // the runtime's: there, a short copy would start more of its workers.
    let copy = parallel::run(args, plan, controls.clone(), cancelled.clone());
    let (copy, stop) = futures_util::future::abortable(copy);
    let on = runtime.handle().clone();
    let mut copy = runtime.spawn_blocking(move || on.block_on(copy));
    let ended = runtime.block_on(async {
        let (sigint, term) = &mut *signals;
        tokio::select! {
            ended = &mut copy => Some(ended),
            _ = sigint.recv() => None,
            _ = term.recv() => None,
            _ = hang_up.recv() => None,
        }
    });
    cancelled.store(true, Relaxed);
    let limit = std::time::Duration::from_millis(200);
    let ended = ended.or_else(|| {
        stop.abort();
        runtime.block_on(async {
            // Its end removes a partial file here, however long the disk takes.
            // Only a closed terminal does not wait for that.
            if !is_remote && !signals::operation_was_hung_up() {
                tokio::select! {
                    ended = &mut copy => return Some(ended),
                    _ = hang_up.recv() => {}
                }
            }
            tokio::time::timeout(limit, copy).await.ok()
        })
    });
    let result = match ended {
        // What failed may have noticed the signal first.
        Some(Ok(Ok(result))) if result.is_ok() || !signals::operation_is_cancelled() => result,
        Some(Err(error)) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        _ if signals::operation_is_complete() => Ok(()),
        _ => Err(anyhow::anyhow!("descriptor copy cancelled")),
    };
    // A caller-owned quiet pipe cannot be interrupted by changing its shared
    // flags, so after a signal, workers can still be waiting here. They would
    // panic without the runtime's timer, and they keep the session, whose end
    // would remove its private directories. The process ends soon after this.
    std::mem::forget(runtime);
    crate::private_broker::clean_up(std::time::Instant::now() + limit);
    // What follows can wait for someone to read it. Another signal ends that.
    drop((signals, hang_up));
    if signals::operation_was_hung_up() {
        // As without a listener.
        let _ = signal_hook::low_level::emulate_default_handler(libc::SIGHUP);
    }
    controls.progress.stop();
    if let Some(ticker) = ticker {
        let _ = ticker.join();
    }
    controls.finish(result.as_ref().err());
    result.map(|()| 0)
}
