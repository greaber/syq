//! Native removal command orchestration.
//!
//! `syq rm` delegates one descriptor-rooted operation to the endpoint, whose
//! in-process worker pool owns all pinned handles. Its optional result stream
//! is written on the invoking machine for local and ordinary SSH endpoints;
//! command-restricted receivers deliberately reject native remove.

use crate::cli::{Args, SourceSelection};
use crate::native_rm::{EntryKey, Listed};
use crate::output::display_name;
use crate::progress::{commas, Progress};
use crate::proto::{
    Kind, NativeRemoveDisposition, NativeRemoveErrorClass, NativeRemoveKind, NativeRemoveOutcome,
    NativeRemoveSelection, WireError,
};
use crate::results::{
    RemovalRecord, ResultsWriter, RmResultRecord, RunMode, SelectionResultRecord,
};
use crate::transfer::{connect_ctl, endpoint, io_os_kind, wire_os_kind};
use anyhow::{bail, Context, Result};
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

#[derive(Default)]
struct RemovalSummary {
    selectors_resolved: u64,
    selectors_missing: u64,
    entries_planned: u64,
    entries_removed: u64,
    entries_already_absent: u64,
    entries_failed: u64,
    errors: u64,
    /// Entries `--move-fd` kept: not listed before the copy, or not copied.
    kept: Kept,
}

/// Entries that a `--move-fd` removal kept: created, changed or replaced in the
/// sources during the move, or away when the copy looked, so that it may not have taken
/// them.
#[derive(Default)]
pub(crate) struct Kept {
    count: u64,
    /// The first few, to name.
    paths: Vec<Vec<u8>>,
}

impl Kept {
    const NAMED: usize = 20;

    pub(crate) fn add(&mut self, path: &[u8]) {
        self.count += 1;
        if self.paths.len() < Self::NAMED {
            self.paths.push(path.to_vec());
        }
    }

    /// Say what was kept, for `syq mv`, whose removal this is.
    pub(crate) fn report(&self, quiet: bool) {
        if self.count == 0 || quiet {
            return;
        }
        let mut message = format!(
            "syq mv: kept {} added, changed, replaced or moved in the sources during the move, and the directories holding them:",
            entry_count(self.count)
        );
        for path in &self.paths {
            message.push_str("\n  ");
            message.push_str(&display_name(path));
        }
        if self.count > self.paths.len() as u64 {
            message.push_str(&format!(
                "\n  and {} more",
                commas(self.count - self.paths.len() as u64)
            ));
        }
        message.push_str("\nsyq mv: to move these too, run syq mv again with what is still there");
        crate::output::diagnostic!("{message}");
    }
}

/// The socket that `syq mv` passed as `--move-fd`. What this process starts,
/// such as ssh, does not get it: that could outlive this one, and `syq mv` would
/// go on writing to nobody.
pub(crate) fn move_socket(fd: i32) -> Result<UnixStream> {
    use std::os::fd::FromRawFd;
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        bail!("--move-fd {fd}: {}", std::io::Error::last_os_error());
    }
    // SAFETY: `syq mv` passed this descriptor to this process for this
    // exchange alone; nothing else here uses or closes it.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

/// `rm --move-fd`'s side of the exchange with `syq mv`: say that everything
/// is `listed`, then take note of what the copy has copied, until word comes that
/// it is done. Returns the listed entries that it copied: another one was away
/// when the copy looked, or something else was in its place. Also tells whether a
/// service has renamed others for the copy. None if nothing is to be removed: the
/// socket was closed, or said anything else.
pub(crate) fn listed_then_wait<T>(
    mut socket: UnixStream,
    mut listed: Listed<T>,
) -> Result<Option<(Listed<T>, bool)>> {
    use std::io::{ErrorKind, Read, Write};
    hold_move_for_test("listing")?;
    socket
        .write_all(b"L")
        .context("tell syq mv the listing is done")?;
    let mut answers = std::io::BufReader::new(socket);
    let mut read = |bytes: &mut [u8]| match answers.read_exact(bytes) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(false),
        result => result.map(|()| true).context("wait for syq mv's copy"),
    };
    loop {
        let (mut word, mut count, mut key) = ([0u8; 1], [0u8; 4], EntryKey::default());
        if !read(&mut word)? {
            return Ok(None);
        }
        match &word {
            // The keys of so many sources follow.
            b"K" => {
                if !read(&mut count)? {
                    return Ok(None);
                }
                for _ in 0..u32::from_le_bytes(count) {
                    if !read(&mut key)? {
                        return Ok(None);
                    }
                    listed.mark_copied(&key);
                }
            }
            b"R" | b"N" => {
                hold_move_for_test("removal")?;
                listed.keep_copied();
                return Ok(Some((listed, &word == b"N")));
            }
            _ => return Ok(None),
        }
    }
}

/// Hold `rm --move-fd` before it reports its listing (`listing`) or before
/// it removes anything (`removal`), when tests ask for that phase.
#[cfg(debug_assertions)]
fn hold_move_for_test(phase: &str) -> Result<()> {
    if std::env::var_os("SYQ_TEST_HOLD_MOVE_REMOVAL").is_none_or(|held| held != phase) {
        return Ok(());
    }
    crate::fsops::test_race_barrier(
        "SYQ_TEST_MOVE_REMOVAL_READY_FILE",
        "SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE",
        phase,
    )
}

#[cfg(not(debug_assertions))]
fn hold_move_for_test(_phase: &str) -> Result<()> {
    Ok(())
}

pub fn run(mut args: Args) -> Result<i32> {
    // Take ownership of the move's private results pipe before listing can
    // start an SSH helper that would inherit it.
    let results = crate::results::start(&args, RunMode::Rm)?;
    let listed = match args.native.move_fd {
        Some(fd) => match list_for_move(&args, fd)? {
            Some(listed) => Some(listed),
            None => return Ok(0),
        },
        None => None,
    };
    let selectors_total = args.native.locations.len() as u64;
    let remote = args
        .native
        .locations
        .first()
        .is_some_and(|location| location.is_remote());
    let show_progress = !args.no_progress && !args.quiet && !args.dry_run;
    let progress = Progress::new(show_progress, args.progress, args.output.width);
    let progress = {
        let mut value = Arc::try_unwrap(progress).ok().expect("fresh progress");
        value.rm = true;
        Arc::new(value)
    };
    progress.scan_done.store(true, Relaxed);
    if let Some(writer) = &results {
        progress.set_results(Arc::clone(writer));
    }
    let ticker = progress.spawn_ticker();
    let mut summary = RemovalSummary::default();

    let outcome = run_remove(
        &mut args,
        &progress,
        results.as_deref(),
        &mut summary,
        listed,
    );
    progress.stop();
    if let Some(ticker) = ticker {
        let _ = ticker.join();
    }
    progress.clear();

    match outcome {
        Ok(()) => {
            let exit_code = if summary.entries_failed > 0 { 23 } else { 0 };
            let status = if exit_code == 0 {
                crate::results::Status::Success
            } else {
                crate::results::Status::Partial
            };
            progress.finish(exit_code == 0);
            emit_terminal(
                results.as_deref(),
                &progress,
                &summary,
                selectors_total,
                args.dry_run,
                status,
                exit_code,
            );
            if !args.quiet {
                print_summary(&args, &progress, &summary);
            }
            summary.kept.report(args.quiet);
            Ok(exit_code)
        }
        Err(error) => {
            progress.finish(false);
            summary.errors += 1;
            if let Some(writer) = results.as_deref().filter(|writer| !writer.is_dead()) {
                let (class, os_kind) = fatal_classification(&error, remote);
                writer.emit_error_classified(&format!("{error:#}"), Some(class), os_kind);
            }
            emit_terminal(
                results.as_deref(),
                &progress,
                &summary,
                selectors_total,
                args.dry_run,
                crate::results::Status::Failed,
                1,
            );
            Err(error)
        }
    }
}

pub(crate) fn entry_count(n: u64) -> String {
    format!("{} {}", commas(n), if n == 1 { "entry" } else { "entries" })
}

pub(crate) fn missing_paths(n: u64) -> String {
    format!(
        "{} {} missing",
        commas(n),
        if n == 1 { "path" } else { "paths" }
    )
}

pub(crate) fn error_count(n: u64) -> String {
    format!("{} {}", commas(n), if n == 1 { "error" } else { "errors" })
}

fn print_summary(args: &Args, progress: &Progress, summary: &RemovalSummary) {
    let count = if args.dry_run {
        summary.entries_planned
    } else {
        summary.entries_removed
    };
    let mut details = Vec::new();
    if summary.entries_already_absent > 0 {
        details.push(format!(
            "{} already absent",
            commas(summary.entries_already_absent)
        ));
    }
    if summary.selectors_missing > 0 {
        details.push(missing_paths(summary.selectors_missing));
    }
    if summary.entries_failed > 0 {
        details.push(error_count(summary.entries_failed));
    }
    if summary.kept.count > 0 {
        details.push(format!("{} kept", commas(summary.kept.count)));
    }
    crate::output::human_stdout!(
        "syq: {} {} in {}{}",
        if args.dry_run {
            "would remove"
        } else {
            "removed"
        },
        entry_count(count),
        crate::progress::hms(progress.start.elapsed().as_secs_f64()),
        if details.is_empty() {
            String::new()
        } else {
            format!(", {}", details.join(", "))
        }
    );
}

/// For `rm --move-fd`: list what the selectors select now, as a dry run
/// would remove it, then wait for `syq mv`'s copy. None when the move gave
/// up, so nothing is to be removed. A part of the sources that cannot be
/// listed fails the move before its copy starts.
fn list_for_move(args: &Args, fd: i32) -> Result<Option<Arc<Listed>>> {
    let socket = move_socket(fd)?;
    let mut listed = Listed::default();
    let mut unlisted = 0u64;
    {
        let (endpoint, selections) = endpoint_and_selections(args)?;
        let mut connection = connect_ctl(&endpoint, args)?;
        connection.native_remove(
            args.native.rm_cwd.as_deref(),
            args.native.rm_root.as_deref(),
            &selections,
            args.follows_native_source_paths(),
            true,
            workers(args),
            &mut |_| Ok(()),
            &mut |outcomes| {
                for outcome in outcomes {
                    match (outcome.disposition, outcome.listed_keys) {
                        (NativeRemoveDisposition::WouldRemove, Some((key, other))) => {
                            listed.insert(key);
                            other.into_iter().for_each(|key| listed.insert(key));
                        }
                        (NativeRemoveDisposition::Failed, _) => {
                            unlisted += 1;
                            let message = outcome
                                .failure
                                .as_ref()
                                .map_or("unknown error", |failure| &failure.error.message);
                            crate::output::diagnostic!(
                                "syq: list {:?}: {message}",
                                String::from_utf8_lossy(&outcome.path)
                            );
                        }
                        _ => {}
                    }
                }
                Ok(())
            },
        )?;
    }
    if unlisted > 0 {
        bail!("could not list {} of the sources", entry_count(unlisted));
    }
    // The copy can take hours: wait without holding the connection.
    Ok(listed_then_wait(socket, listed)?.map(|(listed, _)| Arc::new(listed)))
}

fn workers(args: &Args) -> usize {
    if args.transfer.connections_default {
        0
    } else {
        args.transfer.connections
    }
}

fn endpoint_and_selections(
    args: &Args,
) -> Result<(crate::conn::Endpoint, Vec<NativeRemoveSelection>)> {
    let locs = &args.native.locations;
    for location in locs {
        if !location.same_host(&locs[0]) {
            bail!("all paths must be on the same host");
        }
    }
    let endpoint = endpoint(&locs[0], args)?;
    let selections = locs
        .iter()
        .map(|location| NativeRemoveSelection {
            path: location.path.clone(),
            kind: if args.native.clean_partials {
                NativeRemoveKind::Partials
            } else {
                match location.selection {
                    SourceSelection::Contents => NativeRemoveKind::Contents,
                    SourceSelection::File => NativeRemoveKind::File,
                    SourceSelection::Directory => NativeRemoveKind::Directory,
                    SourceSelection::Named | SourceSelection::NamedNoFollow => {
                        NativeRemoveKind::Any
                    }
                    SourceSelection::Rsync => unreachable!("native selector uses rsync semantics"),
                }
            },
        })
        .collect::<Vec<_>>();
    Ok((endpoint, selections))
}

fn run_remove(
    args: &mut Args,
    progress: &Arc<Progress>,
    results: Option<&ResultsWriter>,
    summary: &mut RemovalSummary,
    listed: Option<Arc<Listed>>,
) -> Result<()> {
    let (endpoint, selections) = endpoint_and_selections(args)?;
    let mut connection = connect_ctl(&endpoint, args)?;
    let verbose = !args.quiet && args.verbose > 0;
    let trace_resolution = !args.quiet && args.verbose > 1;

    let mut trace = |messages: Vec<String>| {
        if trace_resolution {
            for message in messages {
                progress.println(&format!("syq: resolve: {message}"));
            }
        }
        Ok(())
    };
    let mut sink = |outcomes: Vec<NativeRemoveOutcome>| {
        for outcome in outcomes {
            record_outcome(outcome, verbose, progress, results, summary);
        }
        if results.is_some_and(ResultsWriter::is_dead) {
            bail!("--results stream became unavailable; stopping native removal");
        }
        Ok(())
    };
    let (cwd, root) = (
        args.native.rm_cwd.as_deref(),
        args.native.rm_root.as_deref(),
    );
    let follow = args.follows_native_source_paths();
    match listed {
        Some(listed) => connection.native_remove_listed(
            cwd,
            root,
            &selections,
            follow,
            workers(args),
            listed,
            &mut trace,
            &mut sink,
        ),
        None => connection.native_remove(
            cwd,
            root,
            &selections,
            follow,
            args.dry_run,
            workers(args),
            &mut trace,
            &mut sink,
        ),
    }
}

fn record_outcome(
    outcome: NativeRemoveOutcome,
    verbose: bool,
    progress: &Progress,
    results: Option<&ResultsWriter>,
    summary: &mut RemovalSummary,
) {
    let kind = outcome.kind.map(kind_name);
    match outcome.disposition {
        NativeRemoveDisposition::Resolved | NativeRemoveDisposition::Missing => {
            let status = if outcome.disposition == NativeRemoveDisposition::Resolved {
                summary.selectors_resolved += 1;
                "resolved"
            } else {
                summary.selectors_missing += 1;
                "missing"
            };
            if let Some(writer) = results {
                writer.emit_selection_result(&SelectionResultRecord {
                    selector: outcome.selector,
                    path: &outcome.path,
                    status,
                    kind,
                });
            }
        }
        NativeRemoveDisposition::WouldRemove => {
            summary.entries_planned += 1;
            progress.files_total.fetch_add(1, Relaxed);
            progress.files_done.fetch_add(1, Relaxed);
            if verbose {
                progress.println(&display_name(&outcome.path));
            }
            if let Some(writer) = results {
                writer.emit_removal_trace(&RemovalRecord {
                    selector: outcome.selector,
                    path: &outcome.path,
                    kind,
                    disposition: "would_remove",
                    attempts: None,
                    retryable: None,
                    class: None,
                    os_kind: None,
                    message: None,
                });
            }
        }
        NativeRemoveDisposition::Removed | NativeRemoveDisposition::AlreadyAbsent => {
            if outcome.disposition == NativeRemoveDisposition::Removed {
                summary.entries_removed += 1;
            } else {
                summary.entries_already_absent += 1;
            }
            progress.files_total.fetch_add(1, Relaxed);
            progress.files_done.fetch_add(1, Relaxed);
            if verbose {
                progress.println(&display_name(&outcome.path));
            }
            if let Some(writer) = results {
                writer.emit_removal_result(&RemovalRecord {
                    selector: outcome.selector,
                    path: &outcome.path,
                    kind,
                    disposition: if outcome.disposition == NativeRemoveDisposition::Removed {
                        "removed"
                    } else {
                        "already_absent"
                    },
                    attempts: outcome.attempts,
                    retryable: None,
                    class: None,
                    os_kind: None,
                    message: None,
                });
            }
        }
        NativeRemoveDisposition::Kept => {
            summary.kept.add(&outcome.path);
            if let Some(writer) = results {
                writer.emit_kept(&outcome.path);
            }
        }
        NativeRemoveDisposition::Failed => {
            summary.entries_failed += 1;
            summary.errors += 1;
            progress.files_total.fetch_add(1, Relaxed);
            let failure = outcome
                .failure
                .as_ref()
                .expect("failed native removal carries a structured failure");
            let class = match failure.class {
                NativeRemoveErrorClass::Io => "io",
                NativeRemoveErrorClass::Conflict => "conflict",
            };
            let retryable = match failure.class {
                NativeRemoveErrorClass::Io => "unknown",
                NativeRemoveErrorClass::Conflict => "no",
            };
            crate::open_files::explain_wire(&failure.error);
            let os_kind = wire_os_kind(&failure.error);
            if let Some(writer) = results {
                writer.emit_removal_result(&RemovalRecord {
                    selector: outcome.selector,
                    path: &outcome.path,
                    kind,
                    disposition: "failed",
                    attempts: outcome.attempts,
                    retryable: Some(retryable),
                    class: Some(class),
                    os_kind,
                    message: Some(&failure.error.message),
                });
            }
            progress.error_classified(
                &format!(
                    "syq: remove {:?}: {}",
                    String::from_utf8_lossy(&outcome.path),
                    failure.error.message
                ),
                Some(class),
                os_kind,
            );
        }
    }
}

fn emit_terminal(
    writer: Option<&ResultsWriter>,
    progress: &Progress,
    summary: &RemovalSummary,
    selectors_total: u64,
    dry_run: bool,
    status: crate::results::Status,
    exit_code: i32,
) {
    if let Some(writer) = writer.filter(|writer| !writer.is_dead()) {
        writer.emit_rm_result(&RmResultRecord {
            status,
            exit_code,
            dry_run,
            selectors_total,
            selectors_resolved: summary.selectors_resolved,
            selectors_missing: summary.selectors_missing,
            entries_planned: summary.entries_planned,
            entries_removed: summary.entries_removed,
            entries_already_absent: summary.entries_already_absent,
            entries_failed: summary.entries_failed,
            errors: summary.errors,
            elapsed_ms: progress.start.elapsed().as_millis() as u64,
        });
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Dir => "dir",
        Kind::File => "file",
        Kind::Symlink => "symlink",
        Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev | Kind::Other => "special",
    }
}

fn fatal_classification(
    error: &anyhow::Error,
    remote: bool,
) -> (&'static str, Option<&'static str>) {
    if let Some(wire) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<WireError>())
    {
        return (
            if wire.io_kind.is_some() {
                "io"
            } else {
                "conflict"
            },
            wire_os_kind(wire),
        );
    }
    if let Some(io) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
    {
        return (
            if remote { "transport" } else { "io" },
            Some(io_os_kind(io)),
        );
    }
    ("internal", None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the removal starts, such as ssh, does not get the socket that
    /// `syq mv` passed to it.
    #[test]
    fn the_socket_of_a_move_goes_no_further() {
        use std::os::fd::{AsRawFd, IntoRawFd};
        let (_mv, rm) = UnixStream::pair().unwrap();
        let fd = rm.into_raw_fd();
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        let socket = move_socket(fd).unwrap();
        let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        assert!(move_socket(-1).is_err());
    }

    /// Of what a move has listed, only what its copy tells of is removed, and
    /// nothing before word that the copy is complete.
    #[test]
    fn a_move_removes_what_it_listed_and_its_copy_copied() {
        use std::io::{Read, Write};
        let key = |n: u8| -> EntryKey { [n; 16] };
        let set = |keys: &[u8]| {
            let mut set = Listed::default();
            keys.iter().for_each(|&n| set.insert(key(n)));
            set
        };
        for (last, removes) in [
            (&b"R"[..], true),
            (b"N", true),
            // The move gave up, or ended in the middle of a message.
            (b"", false),
            (b"K\x01", false),
            (b"K\x01\0\0\0short", false),
            (b"?", false),
        ] {
            let (mut mv, rm) = UnixStream::pair().unwrap();
            // Nobody listed the 9th.
            for copied in [&[2, 9][..], &[3]] {
                mv.write_all(b"K").unwrap();
                mv.write_all(&(copied.len() as u32).to_le_bytes()).unwrap();
                copied.iter().for_each(|&n| mv.write_all(&key(n)).unwrap());
            }
            mv.write_all(last).unwrap();
            mv.shutdown(std::net::Shutdown::Write).unwrap();
            let taken = listed_then_wait(rm, set(&[1, 2, 3])).unwrap();
            let taken = taken.map(|(taken, renamed)| {
                assert_eq!(renamed, last == b"N");
                let mut keys: Vec<_> = taken.keys().copied().collect();
                keys.sort();
                keys
            });
            assert_eq!(taken, removes.then(|| vec![key(2), key(3)]));
            let mut said = Vec::new();
            mv.read_to_end(&mut said).unwrap();
            assert_eq!(said, b"L");
        }
    }
}
