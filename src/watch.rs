//! Watchers only decide *when* to run cp. Every batch reconciles the whole
//! directory, including after a lost notification or an unsuccessful copy.
use crate::process::group::ProcessGroup;
use crate::proto::OperatorSymlinkPolicy;
use crate::rooted::{
    OperatorFinalComponent, OperatorResolver, OperatorSymlinkRefused, PinnedMissing, PinnedPath,
    RelativePath, Root, RootMetadata,
};
use anyhow::{bail, ensure, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) const ABOUT: &str = "Keep a local directory in sync as its source changes";
const DEFAULT_POLL: Duration = Duration::from_secs(1);
/// How often the watcher checks that the source path still names the
/// directory it watches. Linux reports nothing when an empty directory that
/// syq holds open is removed.
const SOURCE_CHECK: Duration = Duration::from_secs(1);
/// The wait before retrying a failed copy, doubling after each further
/// failure up to the longest.
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_LONGEST: Duration = Duration::from_secs(60);

#[derive(Parser)]
#[command(name = "syq watch", about = ABOUT)]
struct Options {
    /// Local directory whose contents to watch
    source: PathBuf,
    /// Separate local directory to update, created if needed
    destination: PathBuf,
    /// Wait this long after the last change (ms, s or m)
    #[arg(long, default_value = "250ms", value_parser = duration)]
    debounce: Duration,
    /// Start a cycle by this time after the first change (ms, s or m)
    #[arg(long, default_value = "2s", value_parser = duration)]
    max_wait: Duration,
    /// Poll metadata at this interval instead of watching directories (ms, s or m)
    #[arg(long, value_parser = interval)]
    poll_interval: Option<Duration>,
    /// Copy on startup (default)
    #[arg(long, conflicts_with = "no_initial")]
    initial: bool,
    /// Wait for a source change before the first copy
    #[arg(long)]
    no_initial: bool,
    /// Remove destination-only entries after each successful copy
    #[arg(long)]
    prune: bool,
    /// Hash existing source and destination files instead of trusting size and modification time
    #[arg(long)]
    hash: bool,
    /// Exit after the first successful change batch following startup
    #[arg(long)]
    once: bool,
    /// Exit after N copy attempts, counting the initial copy and retries
    #[arg(long, value_name = "N")]
    max_cycles: Option<NonZeroU64>,
    /// Write one JSON event per line to stdout
    #[arg(long)]
    json: bool,
}

fn duration(value: &str) -> Result<Duration, String> {
    let (number, scale) = if let Some(n) = value.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = value.strip_suffix('s') {
        (n, 1000)
    } else if let Some(n) = value.strip_suffix('m') {
        (n, 60_000)
    } else {
        (value, 1)
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .map(Duration::from_millis)
        .ok_or_else(|| "expected a whole number of milliseconds, seconds (s) or minutes (m)".into())
}

fn interval(value: &str) -> Result<Duration, String> {
    let interval = duration(value)?;
    if interval.is_zero() {
        return Err("the interval must be longer than zero".into());
    }
    Ok(interval)
}

pub(crate) fn command_for_help() -> clap::Command {
    crate::help::configure(Options::command())
}

/// A failure that retrying cannot fix, which stops the watcher.
#[derive(Debug)]
struct Fatal(String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Fatal {}

fn fatal(message: impl Into<String>) -> anyhow::Error {
    Fatal(message.into()).into()
}

fn is_fatal(error: &anyhow::Error) -> bool {
    error.is::<Fatal>()
}

/// Watch has no options to follow symlinks in the paths it is given.
fn refuse_symlink(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<OperatorSymlinkRefused>() {
        Some(refused) => fatal(format!(
            "refusing to follow symlink {:?} in a path you gave; give the path without \
             symlinks, as `realpath` prints it",
            String::from_utf8_lossy(&refused.component)
        )),
        None => error,
    }
}

fn source_root(path: &Path) -> Result<Root> {
    match OperatorResolver::resolve_process(
        path.as_os_str().as_bytes(),
        OperatorSymlinkPolicy::Refuse,
        OperatorFinalComponent::Directory,
        false,
        &mut Vec::new(),
    )? {
        PinnedPath::Directory(dir) => Root::from_directory(dir.into_parts().0),
        _ => bail!("source must be an existing directory"),
    }
}

/// Stop the watcher once the source path no longer names the directory it
/// watches, as after the source was moved, removed or replaced: copying
/// another directory, or none, cannot be what was asked.
fn check_source(path: &Path, root: &Root) -> Result<()> {
    let replaced = match source_root(path) {
        Ok(current) => current.identity() != root.identity(),
        Err(error) if vanished(&error) || error.is::<OperatorSymlinkRefused>() => true,
        Err(error) => return Err(error.context("reopen the watched source")),
    };
    if replaced {
        return Err(fatal(
            "the watched source directory was moved, removed or replaced",
        ));
    }
    Ok(())
}

/// A directory's device and inode. Unlike its path, this is the same however
/// it is reached, including through a bind mount.
type Identity = (u64, u64);

fn identity(directory: &File) -> Result<Identity> {
    let metadata = directory.metadata().context("inspect a directory")?;
    Ok((metadata.dev(), metadata.ino()))
}

/// The identity of `directory`, then of each parent up to the root, as far
/// as they can be opened. Through a mount, `..` leads to the directory
/// mounted on.
fn ancestry(mut directory: File) -> Result<Vec<Identity>> {
    let mut chain = vec![identity(&directory)?];
    while let Ok(parent) = crate::rooted::open_operator_directory_at(&directory, b"..") {
        let found = identity(&parent)?;
        if chain.last() == Some(&found) {
            break;
        }
        chain.push(found);
        directory = parent;
    }
    Ok(chain)
}

/// Existing ancestors of the directories cp would create or write into.
struct Destination {
    existing: Option<Identity>,
    ancestors: HashSet<Identity>,
}

impl Destination {
    fn resolve(path: &Path) -> Result<Self> {
        let selected = OperatorResolver::resolve_process(
            path.as_os_str().as_bytes(),
            OperatorSymlinkPolicy::Refuse,
            OperatorFinalComponent::Directory,
            true,
            &mut Vec::new(),
        )
        .map_err(refuse_symlink)?;
        let mut ancestors = HashSet::new();
        let (directory, exists) = match selected {
            PinnedPath::Directory(directory) => (directory.into_parts().0, true),
            PinnedPath::Missing(missing) => Self::resolve_missing(missing, &mut ancestors)?,
            _ => bail!("destination path is not a directory"),
        };
        let chain = ancestry(directory)?;
        let existing = exists.then_some(chain[0]);
        ancestors.extend(chain);
        Ok(Self {
            existing,
            ancestors,
        })
    }

    fn resolve_missing(
        missing: PinnedMissing,
        ancestors: &mut HashSet<Identity>,
    ) -> Result<(File, bool)> {
        let (mut directory, components) = missing.into_parts();
        // The resolver already found the first component missing. Model the
        // directories cp would create until `..` reaches an existing one.
        let mut missing_depth = 1;
        for name in components.into_iter().skip(1) {
            if name == b"." {
                continue;
            }
            if missing_depth > 0 {
                if name == b".." {
                    missing_depth -= 1;
                    if missing_depth == 0 {
                        // cp still creates the directory it later backs out of.
                        ancestors.extend(ancestry(directory.try_clone()?)?);
                    }
                } else {
                    missing_depth += 1;
                }
                continue;
            }
            let resolver =
                OperatorResolver::beneath(&directory, false, OperatorSymlinkPolicy::Refuse)?;
            match resolver
                .resolve(
                    &name,
                    OperatorFinalComponent::Directory,
                    true,
                    &mut Vec::new(),
                )
                .map_err(refuse_symlink)?
            {
                PinnedPath::Directory(child) => directory = child.into_parts().0,
                PinnedPath::Missing(_) => missing_depth = 1,
                _ => bail!("destination path is not a directory"),
            }
        }
        Ok((directory, missing_depth == 0))
    }

    fn overlaps(&self, source: &[Identity], detector: &Detector) -> bool {
        self.ancestors.contains(&source[0])
            || self
                .existing
                .is_some_and(|directory| source.contains(&directory))
            || match detector {
                #[cfg(target_os = "linux")]
                Detector::Native(native) => !native.directories.is_disjoint(&self.ancestors),
                Detector::Poll { baseline, .. } => baseline
                    .values()
                    .any(|meta| meta.is_dir() && self.ancestors.contains(&(meta.dev, meta.ino))),
            }
    }
}

// One open directory at a time. Root resolves each pending path beneath its
// descriptor without following symlinks, including during concurrent renames.
fn walk(
    root: &Root,
    mut directory: impl FnMut(&File) -> Result<()>,
    mut entry: impl FnMut(&[u8], RootMetadata),
) -> Result<()> {
    let mut pending = vec![Vec::new()];
    while let Some(path) = pending.pop() {
        let fd = match root.open_directory(&RelativePath::new(&path)?) {
            Err(e) if !path.is_empty() && vanished(&e) => continue,
            result => result?,
        };
        directory(&fd)?;
        for name in root.read_open_directory(&fd)? {
            let meta = match root.metadata_in_directory(&fd, &name) {
                Err(e) if vanished(&e) => continue,
                result => result?,
            };
            let child = crate::fsops::join(&path, &name);
            entry(&child, meta);
            if meta.is_dir() {
                pending.push(child);
            }
        }
    }
    Ok(())
}

fn vanished(error: &anyhow::Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|e| {
        matches!(
            e.raw_os_error(),
            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
        )
    })
}

type Snapshot = HashMap<Vec<u8>, RootMetadata>;

fn snapshot(root: &Root) -> Result<Snapshot> {
    let mut result = HashMap::new();
    walk(
        root,
        |_| Ok(()),
        |path, mut meta| {
            // Reading the source during a copy can itself update atime.
            meta.atime = Default::default();
            result.insert(path.to_vec(), meta);
        },
    )?;
    Ok(result)
}

#[derive(Default)]
struct Batch {
    changed: bool,
    rebuild: bool,
    overflow: bool,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::FromRawFd;

    pub(super) struct Native {
        events: File,
        /// Every watched directory.
        pub(super) directories: HashSet<Identity>,
    }

    impl Native {
        pub(super) fn new(root: &Root) -> Result<Self> {
            let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EMFILE) {
                    bail!(
                        "the limit on inotify instances (sysctl fs.inotify.max_user_instances) \
                         or on open files is reached"
                    );
                }
                return Err(error.into());
            }
            let events = unsafe { File::from_raw_fd(raw) };
            let mut directories = HashSet::new();
            walk(
                root,
                |directory| {
                    let metadata = directory.metadata()?;
                    let dev = metadata.dev();
                    if dev != root.identity().dev
                        && crate::fsops::on_network_file_system(directory, dev)
                    {
                        bail!("a watched directory is on a network filesystem");
                    }
                    // Follow only the kernel link to the already confined directory.
                    let path = CString::new(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
                    let mask = libc::IN_ONLYDIR
                        | libc::IN_CREATE
                        | libc::IN_DELETE
                        | libc::IN_MODIFY
                        | libc::IN_ATTRIB
                        | libc::IN_MOVED_FROM
                        | libc::IN_MOVED_TO
                        | libc::IN_CLOSE_WRITE
                        | libc::IN_MOVE_SELF
                        | libc::IN_DELETE_SELF;
                    if unsafe { libc::inotify_add_watch(raw, path.as_ptr(), mask) } < 0 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() == Some(libc::ENOSPC) {
                            bail!(
                                "the limit on inotify watches (sysctl \
                                 fs.inotify.max_user_watches) is reached"
                            );
                        }
                        return Err(error).context("add directory watch");
                    }
                    directories.insert((dev, metadata.ino()));
                    Ok(())
                },
                |_, _| {},
            )?;
            Ok(Self {
                events,
                directories,
            })
        }

        pub(super) fn observe(&mut self) -> Result<Batch> {
            let mut buffer = [0u8; 16 * 1024];
            let length = match self.events.read(&mut buffer) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(Batch::default())
                }
                Err(e) => return Err(e.into()),
            };
            let mut events = &buffer[..length];
            let mut batch = Batch::default();
            while !events.is_empty() {
                // An inotify read returns complete records. The name following
                // the fixed header is padded; neither its encoding nor its wd
                // matters for a whole-tree copy.
                let header = size_of::<libc::inotify_event>();
                ensure!(events.len() >= header, "truncated inotify header");
                let event = unsafe {
                    events
                        .as_ptr()
                        .cast::<libc::inotify_event>()
                        .read_unaligned()
                };
                record(&mut batch, event.mask);
                events = events
                    .get(header + event.len as usize..)
                    .context("truncated inotify event")?;
            }
            Ok(batch)
        }

        pub(super) fn wait(&self, timeout: Duration) -> Result<()> {
            let mut fd = libc::pollfd {
                fd: self.events.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = timeout.as_nanos().div_ceil(1_000_000) as i32;
            if unsafe { libc::poll(&mut fd, 1, millis) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error.into());
                }
            }
            Ok(())
        }
    }

    pub(super) fn record(batch: &mut Batch, mask: u32) {
        batch.changed = true;
        batch.overflow |= mask & libc::IN_Q_OVERFLOW != 0;
        batch.rebuild |= batch.overflow
            || mask
                & (libc::IN_IGNORED | libc::IN_UNMOUNT | libc::IN_MOVE_SELF | libc::IN_DELETE_SELF)
                != 0
            || (mask & libc::IN_ISDIR != 0
                && mask
                    & (libc::IN_CREATE
                        | libc::IN_DELETE
                        | libc::IN_MOVED_FROM
                        | libc::IN_MOVED_TO)
                    != 0);
    }
}

enum Detector {
    #[cfg(target_os = "linux")]
    Native(linux::Native),
    Poll {
        baseline: Snapshot,
        interval: Duration,
        scanned: Instant,
    },
}

impl Detector {
    fn new(root: &Root, interval: Option<Duration>) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if interval.is_none() && !root.on_network_file_system() {
            match linux::Native::new(root) {
                Ok(native) => return Ok(Self::Native(native)),
                Err(error) => crate::output::diagnostic!("syq watch: using metadata polling because directory watches are unavailable: {error:#}"),
            }
        }
        Ok(Self::Poll {
            baseline: snapshot(root)?,
            interval: interval.unwrap_or(DEFAULT_POLL),
            scanned: Instant::now(),
        })
    }

    /// Watch the tree afresh, after directories were added, removed or
    /// moved. The current watches go first: the new set may need the same
    /// share of the kernel's limit. The copy that follows checks the whole
    /// tree, including anything that changes in between.
    fn rearm(&mut self, root: &Root, interval: Option<Duration>) -> Result<()> {
        *self = Self::Poll {
            baseline: Snapshot::new(),
            interval: interval.unwrap_or(DEFAULT_POLL),
            scanned: Instant::now(),
        };
        *self = Self::new(root, interval)?;
        Ok(())
    }

    fn observe(&mut self, root: &Root) -> Result<Batch> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(native) => native.observe(),
            Self::Poll {
                baseline,
                interval,
                scanned,
            } if scanned.elapsed() >= *interval => {
                let next = snapshot(root)?;
                let changed = *baseline != next;
                *baseline = next;
                *scanned = Instant::now();
                Ok(Batch {
                    changed,
                    ..Batch::default()
                })
            }
            Self::Poll { .. } => Ok(Batch::default()),
        }
    }

    fn wait(&self, timeout: Duration) -> Result<()> {
        // Bound signal latency even if the poll interval is very long.
        let timeout = timeout.min(Duration::from_millis(100));
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(native) => native.wait(timeout),
            Self::Poll {
                interval, scanned, ..
            } => {
                std::thread::sleep(timeout.min(interval.saturating_sub(scanned.elapsed())));
                Ok(())
            }
        }
    }
}

#[derive(Default)]
struct Pending {
    changes: Option<(Instant, Instant)>,
    retry: Option<Instant>,
    /// Copies that failed in a row.
    failures: u32,
}

impl Pending {
    fn change(&mut self, now: Instant) {
        self.changes.get_or_insert((now, now)).1 = now;
    }

    fn delay(&self, now: Instant, quiet: Duration, max_wait: Duration) -> Duration {
        if let Some(deadline) = self.retry {
            return deadline.saturating_duration_since(now);
        }
        self.changes.map_or(Duration::MAX, |(first, last)| {
            quiet
                .saturating_sub(now - last)
                .min(max_wait.saturating_sub(now - first))
        })
    }

    fn finish(&mut self, success: bool, now: Instant) {
        if success {
            *self = Self::default();
        } else {
            // The whole tree stays dirty. Retry even if no more events arrive,
            // waiting twice as long after each failure in a row.
            let wait = RETRY_FIRST
                .saturating_mul(1 << self.failures.min(6))
                .min(RETRY_LONGEST);
            self.failures = self.failures.saturating_add(1);
            self.retry = Some(now + wait);
        }
    }
}

/// SIGINT and SIGTERM. The first stops the watcher once any copy finishes;
/// another during a copy goes on to the copy, which a terminal's Ctrl-C
/// does not reach.
struct Stop {
    requests: Arc<StopRequests>,
    _registrations: crate::process::signals::Owned<crate::process::signals::Registrations>,
}

#[derive(Default)]
struct StopRequests {
    requested: AtomicBool,
    cancel: AtomicI32,
}

impl StopRequests {
    // Runs in the signal handler, so even two deliveries between polls
    // request cancellation. Keep the second signal to forward to the copy.
    fn record(&self, signal: i32) {
        if self.requested.swap(true, Ordering::Relaxed) {
            let _ = self
                .cancel
                .compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

impl Stop {
    fn new() -> Result<Self> {
        let mut handled = Vec::new();
        for signal in [libc::SIGINT, libc::SIGTERM] {
            if !crate::process::signals::inherited_is_ignored(signal)? {
                handled.push(signal);
            }
        }
        let requests = Arc::new(StopRequests::default());
        let registrations = crate::process::signals::owned(&handled, || {
            let mut registrations = crate::process::signals::Registrations::default();
            for &signal in &handled {
                let requests = Arc::clone(&requests);
                // SAFETY: the handler only performs atomic operations.
                registrations.push(unsafe {
                    signal_hook::low_level::register(signal, move || requests.record(signal))
                }?);
            }
            Ok(registrations)
        })?;
        Ok(Self {
            requests,
            _registrations: registrations,
        })
    }

    fn requested(&self) -> bool {
        self.requests.requested.load(Ordering::Relaxed)
    }

    /// Wait for the copy to end, passing on any stop signal after the first.
    fn run_copy(&self, command: &mut Command) -> Result<std::process::ExitStatus> {
        let mut copy = ProcessGroup::spawn(command)
            .map_err(|error| fatal(format!("cannot start syq cp: {error}")))?;
        let mut announced = false;
        loop {
            if let Some(status) = copy.poll()? {
                return Ok(status);
            }
            if !announced && self.requested() {
                announced = true;
                crate::output::diagnostic!(
                    "syq watch: stopping after the current copy; interrupt again to cancel it"
                );
            }
            let signal = self.requests.cancel.swap(0, Ordering::Relaxed);
            if signal != 0 {
                // The copy leads its own group and is not yet reaped.
                unsafe { libc::kill(-(copy.child.id() as libc::pid_t), signal) };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Options {
    /// Stop if the destination lies in the watched tree, or contains it.
    fn check_destination(&self, root: &Root, detector: &Detector) -> Result<()> {
        let destination = match Destination::resolve(&self.destination) {
            Ok(destination) => destination,
            // The copy reports anything else wrong with the destination,
            // such as a file in its place, and is retried.
            Err(error) if !is_fatal(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        let source = ancestry(root.open_directory(&RelativePath::new(b"")?)?)?;
        if destination.overlaps(&source, detector) {
            return Err(fatal("source and destination directories must be separate"));
        }
        Ok(())
    }

    fn copy(&self, root: &Root, stop: &Stop) -> Result<()> {
        // On macOS, the file syq started from may have been replaced by
        // another version, which this one cannot run.
        let mut cp = crate::process::self_command()
            .map_err(|error| fatal(format!("cannot start syq cp: {error}")))?;
        cp.args(["cp", "--quiet"]);
        if self.hash {
            cp.arg("--hash");
        }
        if self.prune {
            cp.arg("--prune");
        }
        let directory = root.open_directory(&RelativePath::new(b"")?)?;
        // Start cp in the pinned source even if the operator path is renamed
        // after the identity check. In its own process group, cp does not get
        // a terminal's Ctrl-C, which the watcher handles (`Stop`); ignoring
        // SIGTTOU lets it report errors to the terminal from the background,
        // even with `stty tostop`. Only async-signal-safe calls run here.
        unsafe {
            cp.pre_exec(move || {
                if libc::fchdir(directory.as_raw_fd()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut ignore: libc::sigaction = std::mem::zeroed();
                ignore.sa_sigaction = libc::SIG_IGN;
                if libc::sigaction(libc::SIGTTOU, &ignore, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cp.args(["--srcs-in", ".", "--into"])
            .arg(&self.destination)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .env("SYQ_TUNING_CACHE", "")
            .env("SYQ_NO_UPDATE_CHECK", "1");
        let status = stop.run_copy(&mut cp)?;
        ensure!(status.success(), "syq cp ended with {status}");
        Ok(())
    }

    fn event(&self, event: &str, cycle: Option<u64>, error: Option<&anyhow::Error>) -> Result<()> {
        if self.json {
            let mut record = serde_json::json!({ "event": event });
            if let Some(n) = cycle {
                record["cycle"] = n.into();
            }
            if let Some(error) = error {
                record["error"] = format!("{error:#}").into();
            }
            writeln!(crate::output::command_stdout(), "{record}")?;
        } else if let Some(e) = error {
            crate::output::diagnostic!("syq watch: cycle {} failed: {e:#}", cycle.unwrap());
        } else if let Some(n) = cycle {
            crate::output::diagnostic!("syq watch: {event} {n}");
        } else if event == "watching" {
            crate::output::diagnostic!("syq watch: watching {}", self.source.display());
        } else {
            crate::output::diagnostic!("syq watch: notification queue overflowed; rescanning");
        }
        Ok(())
    }
}

pub(crate) fn run(args: &[OsString]) -> Result<i32> {
    let matches = command_for_help().try_get_matches_from(args)?;
    let mut options = Options::from_arg_matches(&matches)?;
    options.source =
        std::path::absolute(crate::fsops::resolve(options.source.as_os_str().as_bytes()))?;
    options.destination = std::path::absolute(crate::fsops::resolve(
        options.destination.as_os_str().as_bytes(),
    ))?;
    let src = crate::fsops::lexical_absolute(&options.source);
    let dst = crate::fsops::lexical_absolute(&options.destination);
    ensure!(
        !src.starts_with(&dst) && !dst.starts_with(&src),
        "source and destination directories must be separate"
    );
    let root = source_root(&options.source)
        .map_err(refuse_symlink)
        .context("open watched source")?;
    let stop = Stop::new()?;
    let mut detector = Detector::new(&root, options.poll_interval)?;
    options.check_destination(&root, &detector)?;
    options.event("watching", None, None)?;
    let mut initial = !options.no_initial;
    let mut pending = Pending::default();
    let mut rebuild = false;
    let mut cycle = 0u64;
    let mut source_checked = Instant::now();
    loop {
        if stop.requested() {
            return Ok(i32::from(pending.retry.is_some()));
        }
        if source_checked.elapsed() >= SOURCE_CHECK {
            if let Err(error) = check_source(&options.source, &root) {
                if is_fatal(&error) {
                    return Err(error);
                }
            }
            source_checked = Instant::now();
        }
        if let Some(deadline) = pending.retry {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                std::thread::sleep(remaining.min(Duration::from_millis(100)));
                continue;
            }
        }
        let observation = detector.observe(&root);
        if let Ok(batch) = &observation {
            if batch.changed {
                pending.change(Instant::now());
            }
            if batch.overflow {
                options.event("overflow_rescan", None, None)?;
            }
            rebuild |= batch.rebuild;
            let delay = pending.delay(Instant::now(), options.debounce, options.max_wait);
            if !initial && !delay.is_zero() {
                detector.wait(delay)?;
                continue;
            }
        }
        cycle += 1;
        options.event("cycle_start", Some(cycle), None)?;
        let result = observation.and_then(|_| {
            if rebuild {
                // Arm a fresh set before cp lists the tree. Changes during
                // setup are included in this copy or queued on the new fd.
                detector.rearm(&root, options.poll_interval)?;
                rebuild = false;
            }
            check_source(&options.source, &root)?;
            options.check_destination(&root, &detector)?;
            options.copy(&root, &stop)
        });
        if let Err(error) = result {
            if is_fatal(&error) {
                if options.json {
                    options.event("cycle_error", Some(cycle), Some(&error))?;
                }
                return Err(error);
            }
            options.event("cycle_error", Some(cycle), Some(&error))?;
            pending.finish(false, Instant::now());
        } else {
            options.event("cycle_done", Some(cycle), None)?;
            pending.finish(true, Instant::now());
        }
        let success = pending.retry.is_none();
        if options.max_cycles.is_some_and(|n| cycle >= n.get())
            || (options.once && success && !initial)
        {
            return Ok(i32::from(!success));
        }
        if success {
            initial = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn changes_coalesce_but_continuous_writes_hit_the_maximum() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut batch = Pending::default();
        for t in [0, 100, 200, 300, 400] {
            batch.change(start + ms(t));
            assert_eq!(
                batch.delay(start + ms(t), ms(200), ms(500)),
                ms(200).min(ms(500 - t))
            );
        }
        assert_eq!(
            batch.delay(start + ms(500), ms(200), ms(500)),
            Duration::ZERO
        );
        batch.finish(true, start + ms(500));
        assert_eq!(
            batch.delay(start + ms(501), ms(200), ms(500)),
            Duration::MAX
        );
    }

    #[test]
    fn unsuccessful_batch_stays_due_without_more_changes() {
        let now = Instant::now();
        let second = Duration::from_secs(1);
        let mut pending = Pending::default();
        pending.change(now);
        pending.finish(false, now);
        assert!(pending.changes.is_some());
        assert_eq!(pending.delay(now, second, second), second);
        assert_eq!(pending.delay(now + second, second, second), Duration::ZERO);
        pending.finish(true, now + second);
        assert_eq!(pending.delay(now + second, second, second), Duration::MAX);
    }

    #[test]
    fn repeated_failures_back_off_to_a_minute_until_a_copy_succeeds() {
        let now = Instant::now();
        let mut pending = Pending::default();
        let mut waits = Vec::new();
        for _ in 0..9 {
            pending.finish(false, now);
            waits.push(pending.delay(now, Duration::ZERO, Duration::ZERO).as_secs());
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        pending.finish(true, now);
        pending.finish(false, now);
        assert_eq!(
            pending.delay(now, Duration::ZERO, Duration::ZERO),
            RETRY_FIRST
        );
    }

    #[test]
    fn poll_interval_takes_units_and_must_be_positive() {
        assert_eq!(interval("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(interval("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(interval("1m"), Ok(Duration::from_secs(60)));
        assert_eq!(interval("20"), Ok(Duration::from_millis(20)));
        assert!(interval("0s").is_err());
        assert!(interval("fast").is_err());
    }

    #[test]
    fn destination_overlap_is_decided_by_directory_identity() {
        let temp = crate::test_support::tempdir().unwrap();
        let subdir = temp.path().join("sub");
        fs::create_dir(&subdir).unwrap();
        let sub = identity(&File::open(subdir).unwrap()).unwrap();
        let root = source_root(temp.path()).unwrap();
        let detector = Detector::new(&root, Some(DEFAULT_POLL)).unwrap();
        let source = (root.identity().dev, root.identity().ino);
        let (above, other) = ((1, 2), (1, 30));
        let source_ancestry = [source, above, (1, 1)];
        let at = |exists: bool, chain: &[Identity]| Destination {
            existing: exists.then_some(chain[0]),
            ancestors: chain.iter().copied().collect(),
        };
        // A separate directory, existing or to be created.
        assert!(!at(true, &[other, above, (1, 1)]).overlaps(&source_ancestry, &detector));
        assert!(!at(false, &[other, above, (1, 1)]).overlaps(&source_ancestry, &detector));
        // A source directory reached through a bind mount elsewhere: its
        // parents are those of the mount point, not of the source.
        assert!(at(true, &[sub, (2, 5), (1, 1)]).overlaps(&source_ancestry, &detector));
        // A destination to be created in the source.
        assert!(at(false, &[sub, source, above, (1, 1)]).overlaps(&source_ancestry, &detector));
        // The source itself, or a directory above it under another name.
        assert!(at(true, &[source, (2, 5), (1, 1)]).overlaps(&source_ancestry, &detector));
        assert!(at(true, &[above, (2, 5), (1, 1)]).overlaps(&source_ancestry, &detector));
        // A missing destination named beside the source only shares its
        // parents, which a copy there leaves alone.
        assert!(!at(false, &[above, (1, 1)]).overlaps(&source_ancestry, &detector));
    }

    #[test]
    fn destination_ancestry_finds_the_nearest_existing_directory() {
        let temp = crate::test_support::tempdir().unwrap();
        let source = temp.path().join("src");
        fs::create_dir_all(source.join("sub")).unwrap();
        let root = source_root(&source).unwrap();
        let detector = Detector::new(&root, Some(DEFAULT_POLL)).unwrap();
        let source_ancestry = ancestry(File::open(&source).unwrap()).unwrap();
        let overlaps = |path: &Path| {
            Destination::resolve(path)
                .unwrap()
                .overlaps(&source_ancestry, &detector)
        };
        assert!(overlaps(&source.join("sub/new/deeper")));
        assert!(overlaps(&source.join("sub")));
        assert!(overlaps(temp.path()));
        assert!(!overlaps(&temp.path().join("dst")));
        let destination = Destination::resolve(&temp.path().join("dst/deeper")).unwrap();
        assert_eq!(destination.existing, None);
        let parents = ancestry(File::open(temp.path()).unwrap()).unwrap();
        assert_eq!(destination.ancestors, parents.into_iter().collect());

        assert!(overlaps(&temp.path().join("new/../src/sub/backup")));
        assert!(overlaps(&temp.path().join("new/..")));
        assert!(!overlaps(&temp.path().join("new/sub/../../dst")));
        // cp would create src/sub/new before backing out to dst.
        assert!(overlaps(&source.join("sub/new/../../../dst")));
        assert!(!temp.path().join("new").exists());
    }

    #[test]
    fn two_delivered_interrupts_before_a_poll_request_cancellation() {
        let requests = StopRequests::default();
        requests.record(libc::SIGINT);
        assert!(requests.requested.load(Ordering::Relaxed));
        assert_eq!(requests.cancel.load(Ordering::Relaxed), 0);
        requests.record(libc::SIGINT);
        requests.record(libc::SIGTERM);
        assert_eq!(requests.cancel.load(Ordering::Relaxed), libc::SIGINT);
    }

    #[test]
    fn failure_to_spawn_the_copy_is_fatal() {
        let temp = crate::test_support::tempdir().unwrap();
        let mut command = Command::new(temp.path().join("missing-executable"));
        let error = Stop::new().unwrap().run_copy(&mut command).unwrap_err();
        assert!(is_fatal(&error), "{error:#}");
        assert!(error.to_string().contains("cannot start syq cp"));
    }

    #[test]
    fn symlinks_in_given_paths_are_refused_without_follow_advice() {
        let temp = crate::test_support::tempdir().unwrap();
        fs::create_dir(temp.path().join("real")).unwrap();
        symlink(temp.path().join("real"), temp.path().join("link")).unwrap();
        let error = Destination::resolve(&temp.path().join("link/dst"))
            .err()
            .unwrap();
        assert!(is_fatal(&error));
        let message = format!("{error:#}");
        assert!(message.contains("symlink \"link\""), "{message}");
        assert!(!message.contains("--follow"), "{message}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn overflow_and_directory_moves_require_full_rescan() {
        let mut batch = Batch::default();
        linux::record(&mut batch, libc::IN_MODIFY);
        assert!(batch.changed && !batch.rebuild);
        linux::record(&mut batch, libc::IN_ISDIR | libc::IN_MOVED_TO);
        assert!(batch.rebuild && !batch.overflow);
        let mut lost = Batch::default();
        for event in [libc::IN_Q_OVERFLOW, libc::IN_MODIFY, libc::IN_Q_OVERFLOW] {
            linux::record(&mut lost, event);
        }
        assert!(lost.changed && lost.rebuild && lost.overflow);
    }

    #[test]
    fn snapshots_observe_add_modify_type_change_and_removal_without_following_links() {
        let temp = crate::test_support::tempdir().unwrap();
        let tree = temp.path().join("tree");
        fs::create_dir(&tree).unwrap();
        let root = source_root(&tree).unwrap();
        let path = tree.join("entry");
        let empty = snapshot(&root).unwrap();
        fs::write(&path, b"a").unwrap();
        let added = snapshot(&root).unwrap();
        assert_ne!(added, empty);
        fs::write(&path, b"more").unwrap();
        let modified = snapshot(&root).unwrap();
        assert_ne!(modified, added);
        fs::remove_file(&path).unwrap();
        symlink(temp.path(), &path).unwrap();
        let link = snapshot(&root).unwrap();
        assert_ne!(link, modified);
        assert_eq!(link.len(), 1);
        assert!(link[b"entry".as_slice()].is_symlink());
        fs::remove_file(&path).unwrap();
        assert_eq!(snapshot(&root).unwrap(), empty);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_preserves_non_utf8_names() {
        let temp = crate::test_support::tempdir().unwrap();
        let name = std::ffi::OsStr::from_bytes(b"x\xff");
        fs::write(temp.path().join(name), []).unwrap();
        let names = snapshot(&source_root(temp.path()).unwrap()).unwrap();
        assert!(names.contains_key(name.as_bytes()));
    }
}
