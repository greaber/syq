//! Watchers only decide *when* to run cp. Every batch reconciles the whole
//! directory, including after a lost notification or an unsuccessful copy.
use crate::process::CommandExt as _;
use crate::proto::OperatorSymlinkPolicy;
use crate::rooted::{
    OperatorFinalComponent, OperatorResolver, PinnedPath, RelativePath, Root, RootMetadata,
};
use anyhow::{bail, ensure, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub(crate) const ABOUT: &str = "Keep a local directory in sync as its source changes";
const DEFAULT_POLL: Duration = Duration::from_secs(1);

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
    /// Poll metadata every MS milliseconds
    #[arg(long, value_name = "MS")]
    poll_interval: Option<NonZeroU64>,
    /// Copy on startup (default)
    #[arg(long, conflicts_with = "no_initial")]
    initial: bool,
    /// Wait for a source change before the first copy
    #[arg(long)]
    no_initial: bool,
    /// Remove destination-only entries after each successful copy
    #[arg(long)]
    delete: bool,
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

pub(crate) fn command_for_help() -> clap::Command {
    crate::help::configure(Options::command())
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
    use std::os::unix::fs::MetadataExt;

    pub(super) struct Native(File);

    impl Native {
        pub(super) fn new(root: &Root) -> Result<Self> {
            let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let fd = unsafe { File::from_raw_fd(raw) };
            walk(
                root,
                |directory| {
                    let dev = directory.metadata()?.dev();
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
                        return Err(io::Error::last_os_error()).context("add directory watch");
                    }
                    Ok(())
                },
                |_, _| {},
            )?;
            Ok(Self(fd))
        }

        pub(super) fn observe(&mut self) -> Result<Batch> {
            let mut buffer = [0u8; 16 * 1024];
            let length = match self.0.read(&mut buffer) {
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
                fd: self.0.as_raw_fd(),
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
    fn new(root: &Root, interval: Option<NonZeroU64>) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if interval.is_none() && !root.on_network_file_system() {
            match linux::Native::new(root) {
                Ok(native) => return Ok(Self::Native(native)),
                Err(error) => crate::output::diagnostic!("syq watch: using metadata polling because directory watches are unavailable: {error:#}"),
            }
        }
        Ok(Self::Poll {
            baseline: snapshot(root)?,
            interval: interval.map_or(DEFAULT_POLL, |n| Duration::from_millis(n.get())),
            scanned: Instant::now(),
        })
    }

    fn observe(&mut self, root: &Root, source: &Path) -> Result<Batch> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(native) => native.observe(),
            Self::Poll {
                baseline,
                interval,
                scanned,
            } if scanned.elapsed() >= *interval => {
                ensure!(
                    source_root(source)?.identity() == root.identity(),
                    "watched source directory was replaced"
                );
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
            // The whole tree stays dirty. Retry even if no more events arrive.
            self.retry = Some(now + Duration::from_secs(1));
        }
    }
}

impl Options {
    fn sync(&self, root: &Root) -> Result<()> {
        ensure!(
            source_root(&self.source)?.identity() == root.identity(),
            "watched source directory was replaced"
        );
        let mut cp = crate::process::self_command()?;
        cp.args(["cp", "--hash", "--quiet"]);
        if self.delete {
            cp.arg("--prune");
        }
        let directory = root.open_directory(&RelativePath::new(b"")?)?;
        // Start cp in the pinned source even if the operator path is renamed
        // after the identity check. Only async-signal-safe fchdir runs here.
        unsafe {
            cp.pre_exec(move || {
                if libc::fchdir(directory.as_raw_fd()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let status = cp
            .args(["--srcs-in", ".", "--into"])
            .arg(&self.destination)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .env("SYQ_TUNING_CACHE", "")
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .status_guarded()
            .context("run syq cp")?;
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
    let root = source_root(&options.source).context("open watched source")?;
    let mut signals = Vec::new();
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if !crate::process::signals::inherited_is_ignored(signal)? {
            signals.push(signal);
        }
    }
    let mut stop =
        crate::process::signals::owned(&signals, || signal_hook::iterator::Signals::new(&signals))?;
    let mut detector = Detector::new(&root, options.poll_interval)?;
    crate::output::diagnostic!("syq watch: watching {}", options.source.display());
    let mut initial = !options.no_initial;
    let mut pending = Pending::default();
    let mut rebuild = false;
    let mut cycle = 0u64;
    loop {
        if stop.pending().next().is_some() {
            return Ok(i32::from(pending.retry.is_some()));
        }
        if let Some(deadline) = pending.retry {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                std::thread::sleep(remaining.min(Duration::from_millis(100)));
                continue;
            }
        }
        let observation = detector.observe(&root, &options.source);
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
                detector = Detector::new(&root, options.poll_interval)?;
                rebuild = false;
            }
            options.sync(&root)
        });
        let success = result.is_ok();
        options.event(
            if success { "cycle_done" } else { "cycle_error" },
            Some(cycle),
            result.as_ref().err(),
        )?;
        pending.finish(success, Instant::now());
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
