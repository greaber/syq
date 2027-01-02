//! A fixed-height aggregate progress bar. Byte accounting belongs to the engine.

mod timing;
pub(crate) use timing::Measuring;
pub use timing::Timings;

use std::collections::VecDeque;
use std::io::IsTerminal;
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Progress {
    pub(crate) tuning_destination_devices: Mutex<std::collections::BTreeSet<u64>>,
    pub(crate) tuning_history: std::sync::OnceLock<crate::tune::history::Recorder>,
    pub(crate) observations: crate::transfer_observations::Observations,
    pub enabled: bool,
    /// Where to say how far this is, if it runs as a job.
    job_status: Option<std::path::PathBuf>,
    /// Explicit --progress retains the final frame even for very short jobs.
    forced: bool,
    pub(crate) retry_hint: bool,
    /// The server that the copy lost the connection to that it needs until the end.
    pub(crate) lost_server: std::sync::OnceLock<String>,
    pub(crate) local_copy: bool,
    /// Human-only breakdowns. The v1 results count matched file contents
    /// independently of metadata, and exclude the destination container.
    pub(crate) metadata_updates: AtomicU64,
    pub(crate) owners_kept: AtomicU64,
    pub(crate) groups_kept: AtomicU64,
    /// Preview only. A live receiver reports which fields it kept.
    pub(crate) ownership_unconfirmed: AtomicU64,
    pub(crate) hash_matches: AtomicU64,
    pub(crate) linked_matches: AtomicU64,
    pub(crate) container_created: AtomicBool,
    pub(crate) kept_existing: AtomicU64,
    pub(crate) filtered: AtomicU64,
    pub width: Option<usize>,
    /// Removal mode: header counts entries instead of bytes.
    pub rm: bool,
    /// A byte stream whose length is unknown until EOF.
    pub stream: bool,
    /// S3's terminal counts complete objects, including links and markers.
    /// The results stream retains its file and byte counters.
    pub(crate) object_copy: Option<Box<crate::s3::CopyDisplay>>,
    pub bytes_total: AtomicU64,
    pub bytes_done: AtomicU64,
    /// Monotonic high-water mark of logical completion. Recovery may roll
    /// `bytes_done` back, but retransmitting the same range is not fresh useful
    /// throughput and cannot advance this meter until progress passes the mark.
    tuning_high_water: AtomicU64,
    /// Bytes of ranges that are written, or were found there. No loss of a connection
    /// takes them back.
    pub(crate) bytes_kept: AtomicU64,
    /// Capped network copies score continuous transport activity instead of
    /// delayed batch acknowledgments. Display/results still use file progress.
    pub(crate) tuning_transport_bytes: Arc<AtomicU64>,
    pub(crate) tuning_transport: AtomicBool,
    /// Bytes not sent because the destination already had them: whole
    /// unchanged files, and data reused inside transferred files.
    pub bytes_unchanged: AtomicU64,
    /// The part of `bytes_unchanged` that belongs to files left unchanged.
    pub(crate) bytes_in_unchanged_files: AtomicU64,
    /// Planned S3 downloads that a rule left out once their turn came.
    pub(crate) bytes_skipped: AtomicU64,
    pub files_total: AtomicU64,
    // Confirmed completion for display/results. Tuned transfers normally use
    // add_files; fast batches confirm directly after earlier acknowledgment credit.
    pub files_done: AtomicU64,
    // Acknowledged batch files plus ordinary completed files. Provisional
    // acknowledgments are rolled back on failure, independently of files_done.
    tuning_files: AtomicU64,
    tuning_files_high_water: AtomicU64,
    initial_batch_published: Mutex<bool>,
    pub files_unchanged: AtomicU64,
    /// Source files deliberately not transferred (-u, size limits, --existing,
    /// symlinks without -l, ...), excluding ignore rules; neither "transferred"
    /// nor "unchanged".
    pub files_excluded: AtomicU64,
    /// Source paths matched by ignore rules. An ignored directory is one path
    /// here even though its unscanned subtree may contain many entries.
    pub paths_ignored: AtomicU64,
    pub scanned: AtomicU64,
    pub scan_done: AtomicBool,
    pub errors: AtomicU64,
    /// --prune bookkeeping mirrored here so the fatal-error terminal record
    /// can report what the deletion pass did before the run died.
    pub deletions_planned: AtomicU64,
    pub deletions_completed: AtomicU64,
    pub deletions_blocked: AtomicU64,
    /// Under `--in-place=update`, existing files replaced rather than
    /// updated in place, by reason; planned ones in a dry run.
    pub in_place_refusals: InPlaceRefusals,
    /// The files whose destination held partial files from an earlier copy
    /// when this copy first prepared them, and which still do: the receiver
    /// keeps a partial another copy may still be writing.
    pub(crate) earlier_partials: Mutex<std::collections::HashSet<usize>>,
    /// A file named as an earlier copy's partial can be one this copy reads or
    /// writes. It then only reports partials, and removes none.
    pub(crate) partials_may_be_payload: std::sync::atomic::AtomicBool,
    /// Settled creations, mirrored here (like the deletion counters) so a
    /// fatal-error terminal record reports what the run actually did.
    pub directories_created: AtomicU64,
    pub symlinks_created: AtomicU64,
    pub specials_created: AtomicU64,
    /// Workers currently allowed to take work (0 = fixed -j, not shown).
    pub active_workers: AtomicU64,
    /// Whole-run clock, retained for automation and tuning history.
    pub start: Instant,
    separate_transfer_timing: bool,
    transfer_start: std::sync::OnceLock<Instant>,
    transfer_finished: AtomicBool,
    pub(crate) clock: timing::Clock,
    /// Last completed file operation, shared by live timing and tuning history.
    copy_last_ns: AtomicU64,
    term: Mutex<TermState>,
    stop: AtomicBool,
    /// Whether the live display started. A command that fails before it
    /// does has no counts to show, only its error.
    ticker_started: AtomicBool,
    /// `--results`: machine-readable NDJSON outcome stream, set once after
    /// construction so workers and the planner reach it with no plumbing.
    results: std::sync::OnceLock<Arc<crate::results::ResultsWriter>>,
}

/// Span from the first file-work operation to the last completed operation,
/// including gaps/overlap across workers, rather than a sum of worker times.
pub struct CopyingInterval<'a>(&'a Progress);

impl Drop for CopyingInterval<'_> {
    fn drop(&mut self) {
        self.0
            .copy_last_ns
            .fetch_max(self.0.copy_clock_ns(), Relaxed);
    }
}

struct TermState {
    samples: VecDeque<(Instant, u64)>,
    last_results: Option<Instant>,
    /// When a job last said how far it is.
    last_status: Option<Instant>,
    last_observation: Option<Instant>,
    observation: Option<crate::transfer_observations::Interval>,
}

/// Own the ticker until it has stopped. In particular, `?` must not detach a
/// thread that can clear or redraw the final bar after a fatal copy error.
pub struct ProgressTicker {
    progress: Arc<Progress>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ProgressTicker {
    fn stop_and_join(&mut self) -> std::thread::Result<()> {
        self.progress.stop();
        self.thread.take().map_or(Ok(()), |thread| {
            // Collection must not add the remainder of a refresh interval to
            // command latency. The token also covers stopping before park.
            thread.thread().unpark();
            thread.join()
        })
    }

    pub fn join(mut self) -> std::thread::Result<()> {
        self.stop_and_join()
    }
}

impl Drop for ProgressTicker {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

/// Counts of existing files replaced rather than updated in place, by
/// reason (`ReplaceReason::ALL`).
#[derive(Default)]
pub struct InPlaceRefusals([AtomicU64; crate::proto::ReplaceReason::ALL.len()]);

impl InPlaceRefusals {
    pub fn add(&self, reason: crate::proto::ReplaceReason) {
        let index = crate::proto::ReplaceReason::ALL
            .iter()
            .position(|known| *known == reason)
            .expect("every reason is listed");
        self.0[index].fetch_add(1, Relaxed);
    }

    /// Each reason with its count, in `ReplaceReason::ALL` order.
    pub fn counts(&self) -> Vec<(crate::proto::ReplaceReason, u64)> {
        crate::proto::ReplaceReason::ALL
            .iter()
            .zip(&self.0)
            .map(|(reason, count)| (*reason, count.load(Relaxed)))
            .collect()
    }
}

impl Progress {
    /// Public total; keep the components separate for the dry-run explanation.
    pub fn excluded(&self) -> u64 {
        self.files_excluded.load(Relaxed) + self.paths_ignored.load(Relaxed)
    }

    /// A copy's terminal record from these counters. `prune` and
    /// `in_place_update` add the fields only those runs report.
    pub(crate) fn result_record(
        &self,
        status: crate::results::Status,
        exit_code: i32,
        dry_run: bool,
        prune: bool,
        in_place_update: bool,
    ) -> crate::results::ResultRecord {
        crate::results::ResultRecord {
            files_transferred: self.files_done.load(Relaxed),
            files_unchanged: self.files_unchanged.load(Relaxed),
            files_excluded: self.excluded(),
            directories_created: self.directories_created.load(Relaxed),
            symlinks_created: self.symlinks_created.load(Relaxed),
            specials_created: self.specials_created.load(Relaxed),
            metadata_updates: Some(self.metadata_updates.load(Relaxed)),
            // Error records relayed from a remote coordinator are counted
            // in the stream, not here.
            errors: self.errors.load(Relaxed)
                + self
                    .results_writer()
                    .map_or(0, |writer| writer.relayed_errors()),
            bytes_transferred: self.bytes_done.load(Relaxed),
            bytes_unchanged: self.bytes_unchanged.load(Relaxed),
            timings: self.final_timings(),
            deletions_planned: prune.then(|| self.deletions_planned.load(Relaxed)),
            deletions_completed: prune.then(|| self.deletions_completed.load(Relaxed)),
            deletions_blocked: prune.then(|| self.deletions_blocked.load(Relaxed)),
            replaced_not_in_place: in_place_update.then(|| {
                crate::results::ReplacedNotInPlace::from_counts(&self.in_place_refusals.counts())
            }),
            ..crate::results::ResultRecord::new(status, exit_code, dry_run)
        }
    }

    pub fn new(enabled: bool, force: bool, width: Option<usize>) -> Arc<Self> {
        Self::starting_at(enabled, force, width, Instant::now())
    }

    pub fn starting_at(
        enabled: bool,
        force: bool,
        width: Option<usize>,
        start: Instant,
    ) -> Arc<Self> {
        Arc::new(Progress {
            tuning_destination_devices: Default::default(),
            tuning_history: std::sync::OnceLock::new(),
            observations: Default::default(),
            enabled: enabled
                && (force
                    || (std::io::stderr().is_terminal()
                        && std::env::var_os("TERM").is_none_or(|term| term != "dumb"))),
            forced: force,
            retry_hint: false,
            lost_server: Default::default(),
            local_copy: false,
            metadata_updates: AtomicU64::new(0),
            owners_kept: AtomicU64::new(0),
            groups_kept: AtomicU64::new(0),
            ownership_unconfirmed: AtomicU64::new(0),
            hash_matches: AtomicU64::new(0),
            linked_matches: AtomicU64::new(0),
            container_created: AtomicBool::new(false),
            kept_existing: AtomicU64::new(0),
            filtered: AtomicU64::new(0),
            width,
            rm: false,
            stream: false,
            object_copy: None,
            bytes_total: AtomicU64::new(0),
            bytes_done: AtomicU64::new(0),
            tuning_high_water: AtomicU64::new(0),
            bytes_kept: AtomicU64::new(0),
            tuning_transport_bytes: Arc::new(AtomicU64::new(0)),
            tuning_transport: AtomicBool::new(false),
            bytes_unchanged: AtomicU64::new(0),
            bytes_in_unchanged_files: AtomicU64::new(0),
            bytes_skipped: AtomicU64::new(0),
            files_total: AtomicU64::new(0),
            files_done: AtomicU64::new(0),
            tuning_files: AtomicU64::new(0),
            tuning_files_high_water: AtomicU64::new(0),
            initial_batch_published: Mutex::new(false),
            files_unchanged: AtomicU64::new(0),
            files_excluded: AtomicU64::new(0),
            paths_ignored: AtomicU64::new(0),
            scanned: AtomicU64::new(0),
            scan_done: AtomicBool::new(false),
            errors: AtomicU64::new(0),
            deletions_planned: AtomicU64::new(0),
            deletions_completed: AtomicU64::new(0),
            deletions_blocked: AtomicU64::new(0),
            in_place_refusals: Default::default(),
            earlier_partials: Default::default(),
            partials_may_be_payload: Default::default(),
            directories_created: AtomicU64::new(0),
            symlinks_created: AtomicU64::new(0),
            specials_created: AtomicU64::new(0),
            active_workers: AtomicU64::new(0),
            start,
            separate_transfer_timing: false,
            transfer_start: std::sync::OnceLock::new(),
            transfer_finished: AtomicBool::new(false),
            clock: Default::default(),
            copy_last_ns: AtomicU64::new(0),
            job_status: crate::job::job_file(crate::job::STATUS, "status.json"),
            term: Mutex::new(TermState {
                samples: VecDeque::from([(Instant::now(), 0)]),
                last_results: None,
                last_status: None,
                last_observation: None,
                observation: None,
            }),
            stop: AtomicBool::new(false),
            ticker_started: AtomicBool::new(false),
            results: std::sync::OnceLock::new(),
        })
    }

    pub fn transfer_starting_at(
        enabled: bool,
        force: bool,
        width: Option<usize>,
        start: Instant,
    ) -> Arc<Self> {
        let mut progress = Self::starting_at(enabled, force, width, start);
        Arc::get_mut(&mut progress)
            .unwrap()
            .separate_transfer_timing = true;
        progress
    }

    /// Start with the first selected file operation.
    /// Retries and reconnects after this point remain part of the transfer.
    pub fn begin_transfer(&self) {
        self.begin_transfer_at(Instant::now());
    }

    pub(crate) fn begin_transfer_at(&self, start: Instant) {
        let mut term = self.term.lock().unwrap();
        if self.transfer_start.get().is_none() {
            let _ = self.transfer_start.set(start);
            term.samples = VecDeque::from([(start, self.bytes_done.load(Relaxed))]);
        }
    }

    pub fn finish_transfer(&self) {
        // All file-work guards have finished before the coordinator calls this.
        // Publish their last timestamp to the progress ticker.
        if self.transfer_start.get().is_some() {
            self.transfer_finished.store(true, Release);
        }
    }

    pub fn timings(&self) -> Timings {
        let transfer = self.transfer_elapsed();
        let mut timings = self.clock.snapshot(
            self.start,
            self.separate_transfer_timing
                .then(|| transfer.unwrap_or_default()),
        );
        // Engines without coordinator setup/planning measurements can still
        // report the file-work interval they already measure (for example S3).
        if !self.separate_transfer_timing {
            timings.transfer_ms = transfer.map(|elapsed| elapsed.as_millis() as u64);
        }
        timings
    }

    /// The timings of the final record.
    pub fn final_timings(&self) -> Timings {
        Timings {
            stalled_ms: crate::s3::stalled_ms(),
            ..self.timings()
        }
    }

    /// Setup before file work began, in whole milliseconds as the results
    /// count them, for the timing line. The results' `setup_ms` also counts
    /// connections added while copying.
    pub fn setup_before_transfer_ms(&self) -> u64 {
        self.clock
            .setup_before(self.start, self.transfer_start.get().copied())
            .as_millis() as u64
    }

    fn transfer_elapsed(&self) -> Option<Duration> {
        self.transfer_start.get().map(|start| {
            let end = if self.transfer_finished.load(Acquire) {
                self.last_copy_end()
            } else {
                Instant::now()
            };
            end.saturating_duration_since(*start)
        })
    }

    fn last_copy_end(&self) -> Instant {
        self.start + Duration::from_nanos(self.copy_last_ns.load(Relaxed))
    }

    pub fn display_elapsed(&self) -> Duration {
        if self.separate_transfer_timing {
            self.transfer_elapsed().unwrap_or_default()
        } else {
            self.start.elapsed()
        }
    }

    pub(crate) fn observe_destination_devices<'a>(
        &self,
        entries: impl Iterator<Item = &'a crate::proto::Entry>,
    ) {
        let mut devices = self.tuning_destination_devices.lock().unwrap();
        devices.extend(entries.map(|entry| entry.dev));
    }

    pub fn set_results(&self, writer: Arc<crate::results::ResultsWriter>) {
        let _ = self.results.set(writer);
    }

    pub fn results_writer(&self) -> Option<&Arc<crate::results::ResultsWriter>> {
        self.results.get()
    }

    fn copy_clock_ns(&self) -> u64 {
        self.start.elapsed().as_nanos().min(u64::MAX as u128 - 1) as u64
    }

    pub fn copying_interval(&self) -> CopyingInterval<'_> {
        if self.transfer_start.get().is_none() {
            self.begin_transfer();
        }
        CopyingInterval(self)
    }

    pub fn copying_elapsed_ms(&self) -> Option<u64> {
        // Preserve the tuning-history convention: no measurement until bytes
        // have transferred and at least one file-work operation has completed.
        if self.bytes_done.load(Relaxed) == 0 {
            return None;
        }
        self.last_copy_end()
            .checked_duration_since(*self.transfer_start.get()?)
            .map(|elapsed| elapsed.as_millis() as u64)
    }

    /// Count the size of a file left unchanged whose bytes were added to
    /// `bytes_unchanged`.
    pub(crate) fn add_unchanged_file_bytes(&self, size: u64) {
        self.bytes_in_unchanged_files.fetch_add(size, Relaxed);
    }

    /// Data reused inside transferred files rather than sent: the part of
    /// `bytes_unchanged` that no unchanged file accounts for.
    pub(crate) fn bytes_reused(&self) -> u64 {
        self.bytes_unchanged
            .load(Relaxed)
            .saturating_sub(self.bytes_in_unchanged_files.load(Relaxed))
    }

    /// Planned bytes neither copied, found unchanged nor skipped so far.
    pub(crate) fn bytes_left(&self) -> u64 {
        self.bytes_total
            .load(Relaxed)
            .saturating_sub(self.bytes_done.load(Relaxed))
            .saturating_sub(self.bytes_unchanged.load(Relaxed))
            .saturating_sub(self.bytes_skipped.load(Relaxed))
    }

    /// Planned files neither copied nor found unchanged so far. Those that were
    /// skipped still count.
    pub(crate) fn files_left(&self) -> u64 {
        self.files_total
            .load(Relaxed)
            .saturating_sub(self.files_done.load(Relaxed))
            .saturating_sub(self.files_unchanged.load(Relaxed))
    }

    /// More whenever the copy has got further for good. It can become less if a file is
    /// replaced after all that was found unchanged. A new maximum is reached only so often.
    pub(crate) fn kept(&self) -> u64 {
        let files = self.files_done.load(Relaxed) + self.files_unchanged.load(Relaxed);
        self.bytes_kept.load(Relaxed) + files
    }

    pub fn add_bytes(&self, n: u64) {
        let done = self.bytes_done.fetch_add(n, Relaxed).saturating_add(n);
        self.tuning_high_water.fetch_max(done, Relaxed);
    }

    /// Complete ordinary file work that has not already received batch credit.
    pub fn add_files(&self, n: u64) {
        self.files_done.fetch_add(n, Relaxed);
        self.add_tuning_files(n);
    }

    pub(crate) fn credit_small_batch(&self, bytes: u64, files: u64, initial: bool) {
        // Only a group spanning slow-read detection needs to serialize its
        // credit with sampling. Ordinary batches use the existing atomics.
        let publication =
            (initial && files > 0).then(|| self.initial_batch_published.lock().unwrap());
        self.add_bytes(bytes);
        self.add_tuning_files(files);
        if let Some(mut published) = publication {
            *published = true;
        }
    }

    /// Give the tuner timely file activity without claiming source validation
    /// has finished. Like bytes, retried files must catch up to the previous
    /// high-water mark before they count as fresh throughput.
    pub fn add_tuning_files(&self, n: u64) {
        let done = self.tuning_files.fetch_add(n, Relaxed).saturating_add(n);
        self.tuning_files_high_water.fetch_max(done, Relaxed);
    }

    pub fn undo_tuning_files(&self, n: u64) {
        self.tuning_files.fetch_sub(n, Relaxed);
    }

    /// Print a line to stdout, keeping the progress area intact.
    pub fn println(&self, line: &str) {
        crate::output::emit_human_stdout(format_args!("{line}"));
    }

    /// Note it if `error` says that a connection was lost that the copy needs until its
    /// end.
    pub(crate) fn note_lost_server(&self, error: &anyhow::Error) {
        if let Some(lost) = error.downcast_ref::<crate::conn::ControlLost>() {
            let _ = self.lost_server.set(lost.server.clone());
        }
    }

    /// Print diagnostics through the same output lock as the live bar.
    pub fn eprintln(&self, line: &str) {
        crate::output::diagnostic!("{line}");
    }

    pub fn error(&self, line: &str) {
        self.error_classified(line, None, None);
    }

    pub fn error_classified(
        &self,
        line: &str,
        class: Option<&'static str>,
        os_kind: Option<&'static str>,
    ) {
        self.entry_error_classified(line, class, os_kind, None);
    }

    /// A counted error about one destination entry, `dst` relative to the
    /// destination, which a restricted receiver may list itself.
    pub fn entry_error_classified(
        &self,
        line: &str,
        class: Option<&'static str>,
        os_kind: Option<&'static str>,
        entry: Option<(&[u8], crate::results::ReceiverListing)>,
    ) {
        self.errors.fetch_add(1, Relaxed);
        self.eprintln(line);
        if let Some(results) = self.results.get() {
            results.emit_entry_error(line, class, os_kind, entry);
        }
    }

    /// Whether a restricted receiver lists failures itself: only then does
    /// the coordinator need to know which it lists.
    pub fn receiver_lists_failures(&self) -> bool {
        self.results
            .get()
            .is_some_and(|results| results.destination_reports())
    }

    pub fn warning(&self, message: &str) {
        crate::output::diagnostic!("syq: warning: {message}");
    }

    fn rate(&self, t: &mut TermState, now: Instant, done: u64) -> f64 {
        if self.transfer_finished.load(Acquire) {
            // Once file work has settled, show its average rate, matching the
            // summary. Finalization redraws must not extend the rate window.
            let seconds = self.transfer_elapsed().unwrap_or_default().as_secs_f64();
            return if seconds > 0.0 {
                done as f64 / seconds
            } else {
                0.0
            };
        }
        if t.samples
            .back()
            .is_some_and(|&(_, previous)| done < previous)
        {
            // Recovery can retract bytes whose acknowledgement is uncertain.
            t.samples.clear();
        }
        // Sample byte changes, not redraws. Keep the sample before the window:
        // a block taking 30 seconds must not look like it arrived in 5 seconds.
        if t.samples
            .back()
            .is_none_or(|&(_, previous)| done != previous)
        {
            t.samples.push_back((now, done));
        }
        while t.samples.len() > 2 && now - t.samples[1].0 > Duration::from_secs(5) {
            t.samples.pop_front();
        }
        let (t0, b0) = t.samples[0];
        let dt = (now - t0).as_secs_f64();
        if dt < 0.2 {
            return 0.0;
        }
        (done - b0) as f64 / dt
    }

    pub fn render(&self) {
        self.render_status(None, true);
    }

    /// Sample progress for the results stream, and draw it unless `draw` is
    /// false.
    fn render_status(&self, status: Option<&str>, draw: bool) {
        let mut t = self.term.lock().unwrap();
        let now = Instant::now();
        let done = self.bytes_done.load(Relaxed);
        let rate = self.rate(&mut t, now, done);
        let total = self.bytes_total.load(Relaxed);
        let fdone = self.files_done.load(Relaxed);
        let ftotal = self.files_total.load(Relaxed);
        let skipped = self.bytes_unchanged.load(Relaxed);
        let scan_done = self.scan_done.load(Relaxed);
        let remaining = total.saturating_sub(done);
        let eta = if rate > 0.0 && scan_done {
            Some(remaining as f64 / rate)
        } else {
            None
        };

        if self.observations.enabled.load(Relaxed)
            && (status.is_some()
                || t.last_observation
                    .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1)))
        {
            t.last_observation = Some(now);
            t.observation = Some(self.observations.sample());
        }
        if let Some(results) = self.results.get().filter(|_| status.is_none() || !self.rm) {
            let now = Instant::now();
            if status.is_some()
                || t.last_results
                    .is_none_or(|last| now - last >= Duration::from_secs(1))
            {
                t.last_results = Some(now);
                results.emit_progress(&crate::results::ProgressRecord {
                    bytes_done: done,
                    bytes_total: total,
                    bytes_unchanged: skipped,
                    files_done: fdone,
                    files_total: ftotal,
                    files_unchanged: self.files_unchanged.load(Relaxed),
                    files_excluded: self.excluded(),
                    scanned: self.scanned.load(Relaxed),
                    scan_done,
                    timings: self.timings(),
                    rate_bytes_per_second: rate.round() as u64,
                    eta_ms: eta.map(|seconds| (seconds * 1000.0).round() as u64),
                    activity: t.observation.as_ref(),
                });
            }
        }
        if let Some(file) = &self.job_status {
            let is_due = |last| now.duration_since(last) >= Duration::from_secs(1);
            if status.is_some() || t.last_status.is_none_or(is_due) {
                t.last_status = Some(now);
                let left = eta.map(|eta| format!(", {} left", hms(eta)));
                // It has ended, or still looks for files.
                let is_still = status.is_some() || done == 0;
                let status = crate::job::Status {
                    done,
                    total: if scan_done { total } else { 0 },
                    note: match is_still {
                        true => String::new(),
                        false => format!("{}/s{}", human(rate as u64), left.unwrap_or_default()),
                    },
                };
                // Whoever looks at the job misses that. The copy does not.
                let _ = crate::job::replace(file, &status);
            }
        }
        // Do not flash a bar on short jobs. Still sample automation and
        // tuning from the first tick and never wait for the display threshold.
        if !self.enabled
            || !draw
            || (!self.forced && self.start.elapsed() < Duration::from_millis(180))
        {
            return;
        }
        if let Some(copy) = &self.object_copy {
            copy.draw(self, status, rate);
            return;
        }
        let age = now - t.samples.back().unwrap().0;
        let elapsed = self.display_elapsed();
        let state = if let Some(status) = status {
            status.to_string()
        } else if !scan_done && self.stream {
            format!("{}/s", human(rate as u64))
        } else if !scan_done {
            format!("scanning {}", commas(self.scanned.load(Relaxed)))
        } else if self.errors.load(Relaxed) > 0 {
            let n = self.errors.load(Relaxed);
            format!("{n} {}", if n == 1 { "error" } else { "errors" })
        } else if !self.rm && done >= total && fdone < ftotal {
            "finishing".to_string()
        } else if age >= Duration::from_secs(5) && !self.rm {
            format!("no update {}", hms(age.as_secs_f64()))
        } else if self.rm {
            "removing".to_string()
        } else {
            format!("{}/s", human(rate as u64))
        };
        let (count, total, units) = if self.rm {
            (
                fdone,
                ftotal,
                format!("{}/{} entries", commas(fdone), commas(ftotal)),
            )
        } else {
            (
                done,
                total,
                if self.stream && !scan_done {
                    human(done)
                } else {
                    format!("{}/{}", human(done), human(total))
                },
            )
        };
        let mut details = vec![state];
        let reused = self.bytes_reused();
        if self.separate_transfer_timing && reused > 0 {
            details.push(format!("{} reused", human(reused)));
        } else if self.retry_hint && status.is_none() && !self.forced && scan_done {
            // This frame remains visible on Ctrl-C without intercepting the
            // signal or delaying termination to print a diagnostic.
            details.push("rerun to resume".into());
        }
        details.push(format!("elapsed {}", hms(elapsed.as_secs_f64())));
        if status.is_none() && age < Duration::from_secs(5) && !self.rm {
            if let Some(eta) = eta {
                details.push(format!("ETA {}", hms(eta)));
            }
        }
        if !self.rm {
            details.push(format!("files {fdone}/{ftotal}"));
        }
        let unchanged = if self.separate_transfer_timing {
            self.bytes_in_unchanged_files.load(Relaxed)
        } else {
            skipped
        };
        if unchanged > 0 {
            details.push(format!("unchanged {}", human(unchanged)));
        }
        let active = self.active_workers.load(Relaxed);
        if active > 0 && !self.local_copy {
            details.push(format!("{active} conn"));
        }
        let line = bar_line(
            self.width.unwrap_or_else(term_width).saturating_sub(1),
            count,
            total,
            scan_done || status.is_some(),
            status == Some("done")
                || (status.is_none()
                    && scan_done
                    && ftotal > 0
                    && fdone == ftotal
                    && self.errors.load(Relaxed) == 0),
            &units,
            &details,
        );
        // Never blank the display between frames or move through worker rows.
        // One buffered write replaces this line and clears only its old tail.
        crate::output::draw_progress(line);
    }

    /// Keep explicitly requested bars and failure details. Call after joining the ticker, with the
    /// actual operation outcome; a full byte counter alone is not success.
    /// A failure before the live display started draws no bar: its zero
    /// counts would only stand between the user and the error.
    pub fn finish(&self, success: bool) {
        self.finish_transfer();
        self.clock.finish();
        self.render_status(
            Some(if success { "done" } else { "incomplete" }),
            if success {
                self.forced
            } else {
                self.ticker_started.load(Relaxed)
            },
        );
        if success && !self.forced {
            self.clear();
        } else if self.enabled {
            crate::output::finish_progress();
        }
        if self.observations.human_summary.load(Relaxed) {
            if let Some(observation) = &self.term.lock().unwrap().observation {
                crate::output::diagnostic!("{}", observation.summary());
            }
        }
    }

    pub fn clear(&self) {
        if self.enabled {
            crate::output::clear_progress();
        }
    }

    /// Draw how much of these `files` with so many `bytes` has `gone`, before there is anything
    /// else to draw. Until the result is dropped.
    pub(crate) fn draw_ahead<'a>(
        &'a self,
        scope: &'a std::thread::Scope<'a, '_>,
        (files, bytes): (usize, u64),
        gone: Arc<AtomicU64>,
    ) -> Option<std::sync::mpsc::Sender<()>> {
        let (shown, ended) = std::sync::mpsc::channel();
        let draw = move || {
            let pause = Duration::from_millis(100);
            while ended.recv_timeout(pause) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                let elapsed = self.display_elapsed();
                // As `render_status`.
                if !self.forced && elapsed < Duration::from_millis(180) {
                    continue;
                }
                let gone = gone.load(Relaxed);
                let width = self.width.unwrap_or_else(term_width).saturating_sub(1);
                let units = format!("{}/{}", human(gone), human(bytes));
                let details = [
                    "sending".to_owned(),
                    format!("elapsed {}", hms(elapsed.as_secs_f64())),
                    format!("files 0/{files}"),
                ];
                let line = bar_line(width, gone, bytes, true, false, &units, &details);
                crate::output::draw_progress(line);
            }
            self.clear();
        };
        let drawing = self
            .enabled
            .then(|| std::thread::Builder::new().spawn_scoped(scope, draw));
        drawing.and_then(Result::ok).map(|_| shown)
    }

    pub fn spawn_ticker(self: &Arc<Self>) -> Option<ProgressTicker> {
        // A results stream needs the ticker too: sampled progress records
        // are emitted from render() even when stderr is not a terminal.
        // So does a job, which shows how far it is.
        if !self.enabled
            && self.results.get().is_none()
            && !self.observations.enabled.load(Relaxed)
            && self.job_status.is_none()
        {
            return None;
        }
        self.ticker_started.store(true, Relaxed);
        let p = self.clone();
        let thread = std::thread::Builder::new()
            .spawn(move || {
                while !p.stop.load(Relaxed) {
                    p.render();
                    std::thread::park_timeout(Duration::from_millis(100));
                }
                p.clear();
            })
            .ok()?;
        Some(ProgressTicker {
            progress: self.clone(),
            thread: Some(thread),
        })
    }

    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
    }
}

pub fn term_width() -> usize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(2, libc::TIOCGWINSZ, &mut ws) };
    if r == 0 && ws.ws_col > 0 {
        ws.ws_col as usize
    } else {
        80
    }
}

/// All fields are ASCII and the line reserves the terminal's final column,
/// avoiding autowrap. Drop optional fields whole; never truncate away progress.
pub(crate) fn bar_line(
    width: usize,
    done: u64,
    total: u64,
    known: bool,
    success: bool,
    units: &str,
    details: &[String],
) -> String {
    let pct = if total > 0 {
        (u128::from(done.min(total)) * 100 / u128::from(total)) as usize
    } else if success {
        100
    } else {
        0
    };
    let percent = if known {
        format!("{pct:>3}%")
    } else {
        " ---".to_string()
    };
    let cells = (width / 5).clamp(3, 24);
    let filled = if known { pct * cells / 100 } else { 0 };
    let mut line = format!(
        "[{}{}] {percent}",
        "=".repeat(filled),
        " ".repeat(cells - filled)
    );
    if line.len() > width {
        return percent.trim().chars().take(width).collect();
    }
    for field in details
        .iter()
        .take(1)
        .map(String::as_str)
        .chain(std::iter::once(units))
        .chain(details.iter().skip(1).map(String::as_str))
    {
        if line.len() + 2 + field.len() <= width {
            line.push_str("  ");
            line.push_str(field);
        }
    }
    line
}

/// So many `seconds`, in the largest unit that still tells them apart.
pub(crate) fn ago(seconds: u64) -> String {
    match seconds {
        0..=119 => format!("{seconds} s"),
        120..=7199 => format!("{} min", seconds / 60),
        7200..=172_799 => format!("{} h", seconds / 3600),
        _ => format!("{} days", seconds / 86_400),
    }
}

pub fn human(n: u64) -> String {
    HumanSize(n).to_string()
}

/// Human-readable byte count, with an optional minimum column width.
pub(crate) struct HumanSize(pub u64);

impl std::fmt::Display for HumanSize {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
        let mut v = self.0 as f64;
        let mut i = 0;
        while v >= 1024.0 && i < UNITS.len() - 1 {
            v /= 1024.0;
            i += 1;
        }
        let unit = UNITS[i];
        let width = out
            .width()
            .unwrap_or_default()
            .saturating_sub(unit.len() + 1);
        if i == 0 {
            write!(out, "{:>width$} B", self.0)
        } else {
            let places = if v < 10.0 {
                2
            } else if v < 100.0 {
                1
            } else {
                0
            };
            write!(out, "{v:>width$.places$} {unit}")
        }
    }
}

pub fn hms(secs: f64) -> String {
    let s = secs.round() as u64;
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

pub fn commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl crate::tune::Meter for Progress {
    fn take_tuning_sample(&self) -> ((u64, u64), bool) {
        let mut published = self.initial_batch_published.lock().unwrap();
        (
            (self.bytes(), self.files()),
            std::mem::take(&mut *published),
        )
    }

    fn history(&self) -> Option<crate::tune::history::Recorder> {
        self.tuning_history.get().cloned()
    }
    fn bytes(&self) -> u64 {
        if self.tuning_transport.load(Relaxed) {
            self.tuning_transport_bytes.load(Relaxed)
        } else {
            self.tuning_high_water.load(Relaxed)
        }
    }
    fn files(&self) -> u64 {
        if self.tuning_transport.load(Relaxed) {
            // Batch file credit would reintroduce the same completion spikes.
            0
        } else {
            self.tuning_files_high_water.load(Relaxed)
        }
    }
    fn set_active(&self, n: usize) {
        self.active_workers.store(n as u64, Relaxed);
    }
    fn allows_short_ssh_sample(&self) -> bool {
        !self.observations.tracks_tcp_sockets()
    }
    fn sample_congestion(&self, active: usize) -> Option<crate::tune::CongestionSignal> {
        self.observations.sample_congestion(active)
    }
    fn reset_congestion(&self) {
        self.observations.reset_congestion_window();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn byte_counts_align_without_changing_precision_at_unit_boundaries() {
        for (size, expected) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.00 KiB"),
            (10 * 1024 - 1, "10.00 KiB"),
            (10 * 1024, "10.0 KiB"),
            (100 * 1024 - 1, "100.0 KiB"),
            (100 * 1024, "100 KiB"),
            ((1 << 20) - 1, "1024 KiB"),
            (1 << 20, "1.00 MiB"),
            (1 << 30, "1.00 GiB"),
            (1 << 40, "1.00 TiB"),
            (1 << 50, "1.00 PiB"),
            (u64::MAX, "16384 PiB"),
        ] {
            assert_eq!(super::human(size), expected);
            assert_eq!(
                format!("{:>9}", super::HumanSize(size)),
                format!("{expected:>9}")
            );
        }
    }

    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn results_do_not_enable_collection_and_only_copies_emit_a_final_sample() {
        for removal in [false, true] {
            let mut progress = super::Progress::new(false, false, None);
            std::sync::Arc::get_mut(&mut progress).unwrap().rm = removal;
            let sink = Sink::default();
            progress.set_results(std::sync::Arc::new(crate::results::ResultsWriter::new(
                Box::new(sink.clone()),
            )));
            assert!(!progress
                .observations
                .enabled
                .load(std::sync::atomic::Ordering::Relaxed));
            progress.finish(true);
            let bytes = sink.0.lock().unwrap();
            if removal {
                assert!(bytes.is_empty());
            } else {
                let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(record["type"], "progress");
                assert!(record.get("activity").is_none());
            }
        }
    }

    #[test]
    fn results_estimates_cover_scanning_completion_and_rollback() {
        let progress = Progress::new(false, false, None);
        let sink = Sink::default();
        progress.set_results(Arc::new(crate::results::ResultsWriter::new(Box::new(
            sink.clone(),
        ))));
        progress.bytes_total.store(4000, Relaxed);
        progress.bytes_done.store(2000, Relaxed);
        progress.term.lock().unwrap().samples =
            VecDeque::from([(Instant::now() - Duration::from_secs(10), 0)]);
        let sample = || {
            sink.0.lock().unwrap().clear();
            progress.term.lock().unwrap().last_results = None;
            progress.render();
            serde_json::from_slice::<serde_json::Value>(&sink.0.lock().unwrap()).unwrap()
        };
        let scanning = sample();
        assert!((190..=210).contains(&scanning["rate_bytes_per_second"].as_u64().unwrap()));
        assert!(scanning.get("eta_ms").is_none());
        progress.scan_done.store(true, Relaxed);
        let copying = sample();
        assert!((9500..=11000).contains(&copying["eta_ms"].as_u64().unwrap()));
        progress.bytes_done.store(4000, Relaxed);
        assert_eq!(sample()["eta_ms"], 0);
        progress.bytes_done.store(1000, Relaxed);
        let rollback = sample();
        assert_eq!(rollback["rate_bytes_per_second"], 0);
        assert!(rollback.get("eta_ms").is_none());
    }

    #[test]
    fn finishing_wakes_a_parked_ticker() {
        let progress = super::Progress::new(false, false, None);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let start = std::time::Instant::now();
            std::thread::park_timeout(std::time::Duration::from_secs(10));
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "ticker was not woken on shutdown"
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        super::ProgressTicker {
            progress,
            thread: Some(thread),
        }
        .join()
        .unwrap();
    }

    use super::*;
    use crate::tune::Meter;

    #[test]
    fn transfer_rate_starts_with_work_and_freezes_before_finalization() {
        let progress = Progress::transfer_starting_at(
            false,
            false,
            None,
            Instant::now() - Duration::from_secs(60),
        );
        assert_eq!(progress.timings().transfer_ms, Some(0));
        assert_eq!(progress.display_elapsed(), Duration::ZERO);
        progress.begin_transfer();
        let began = *progress.transfer_start.get().unwrap();
        let mut term = progress.term.lock().unwrap();
        assert_eq!(
            progress.rate(&mut term, began + Duration::from_secs(2), 400),
            200.0
        );
        drop(term);
        progress.begin_transfer();
        assert_eq!(progress.transfer_start.get(), Some(&began));
        let ended = began + Duration::from_secs(2);
        progress.copy_last_ns.store(
            ended.duration_since(progress.start).as_nanos() as u64,
            Relaxed,
        );
        progress.finish_transfer();
        assert_eq!(progress.timings().transfer_ms, Some(2_000));
        assert_eq!(progress.display_elapsed(), Duration::from_secs(2));
        let mut term = progress.term.lock().unwrap();
        for delay in [0, 4, 30] {
            assert_eq!(
                progress.rate(&mut term, ended + Duration::from_secs(delay), 400),
                200.0,
                "finalization must not dilute the completed transfer rate"
            );
        }
        assert!(progress.start.elapsed() >= Duration::from_secs(60));
    }

    #[test]
    fn copying_interval_excludes_initial_setup_and_counts_overlap_once() {
        let mut progress = Progress::new(false, false, None);
        // Move the origin back without sleeping: setup must not enter the span.
        Arc::get_mut(&mut progress).unwrap().start = Instant::now() - Duration::from_secs(60);
        assert_eq!(progress.copying_elapsed_ms(), None);
        let first = progress.copying_interval();
        let began = *progress.transfer_start.get().unwrap();
        assert!(began.duration_since(progress.start) >= Duration::from_secs(60));
        let overlapping = progress.copying_interval();
        drop(first);
        let first_end = progress.copy_last_ns.load(Relaxed);
        drop(overlapping);
        assert_eq!(progress.transfer_start.get(), Some(&began));
        assert!(progress.copy_last_ns.load(Relaxed) >= first_end);
        assert_eq!(progress.copying_elapsed_ms(), None);
        progress.add_bytes(1);
        let span = progress.last_copy_end().duration_since(began).as_millis() as u64;
        assert_eq!(progress.copying_elapsed_ms(), Some(span));
        progress.finish_transfer();
        assert_eq!(progress.timings().transfer_ms, Some(span));
        // A measured sub-millisecond copy is distinct from absent timing.
        progress.copy_last_ns.store(
            began.duration_since(progress.start).as_nanos() as u64 + 999_999,
            Relaxed,
        );
        assert_eq!(progress.copying_elapsed_ms(), Some(0));
        assert_eq!(progress.timings().transfer_ms, Some(0));
    }

    #[test]
    fn engines_without_coordinator_measurements_preserve_transfer_timing() {
        let progress = Progress::new(false, false, None);
        assert!(progress.timings().transfer_ms.is_none());
        drop(progress.copying_interval());
        progress.finish_transfer();
        let timings = progress.timings();
        assert!(timings.transfer_ms.is_some());
        assert!(timings.setup_ms.is_none());
        assert!(timings.planning_ms.is_none());
        assert!(timings.finalization_ms.is_none());
        assert!(timings.helper_install_ms.is_none());
    }

    #[test]
    fn capped_transport_activity_does_not_claim_completed_files() {
        let progress = Progress::new(false, false, None);
        progress.tuning_transport.store(true, Relaxed);
        progress.tuning_transport_bytes.store(1024, Relaxed);
        assert_eq!(Meter::bytes(&*progress), 1024);
        assert_eq!(Meter::files(&*progress), 0);
        assert_eq!(progress.bytes_done.load(Relaxed), 0);
        assert_eq!(progress.files_done.load(Relaxed), 0);
        progress.add_bytes(512);
        progress.add_files(4);
        assert_eq!(Meter::bytes(&*progress), 1024);
        assert_eq!(Meter::files(&*progress), 0);
        assert_eq!(progress.bytes_done.load(Relaxed), 512);
        assert_eq!(progress.files_done.load(Relaxed), 4);
    }

    #[test]
    fn rollback_resets_display_rate_and_retries_do_not_inflate_tuning_progress() {
        let progress = Progress::new(false, false, None);
        progress.add_bytes(1_000);
        let mut term = progress.term.lock().unwrap();
        term.samples
            .push_back((Instant::now() - Duration::from_secs(1), 1_000));

        progress.bytes_done.fetch_sub(600, Relaxed);
        assert_eq!(progress.rate(&mut term, Instant::now(), 400), 0.0);
        assert_eq!(term.samples.len(), 1);
        assert_eq!(Meter::bytes(&*progress), 1_000);

        progress.add_bytes(600);
        assert_eq!(Meter::bytes(&*progress), 1_000);
        progress.add_bytes(100);
        assert_eq!(Meter::bytes(&*progress), 1_100);
    }

    #[test]
    fn slow_blocks_keep_their_full_measurement_interval() {
        let progress = Progress::new(false, false, None);
        let mut term = progress.term.lock().unwrap();
        let start = Instant::now();
        term.samples = VecDeque::from([(start, 0)]);
        for second in 1..30 {
            assert_eq!(
                progress.rate(&mut term, start + Duration::from_secs(second), 0),
                0.0
            );
        }
        let block = 4 * 1024 * 1024;
        let rate = progress.rate(&mut term, start + Duration::from_secs(30), block);
        assert_eq!(rate, block as f64 / 30.0);
        // No invented bytes, and no jump to zero after the old five-second window.
        assert_eq!(
            progress.rate(&mut term, start + Duration::from_secs(40), block),
            block as f64 / 40.0
        );
        assert_eq!(
            progress.rate(&mut term, start + Duration::from_secs(60), block * 2),
            block as f64 / 30.0
        );
    }

    #[test]
    fn bar_stays_visible_across_sparse_updates_without_scrolling_or_clearing() {
        let mut term = crate::output::Terminal::default();
        let mut output = Vec::new();
        let first = bar_line(
            79,
            25,
            100,
            true,
            false,
            "25 B/100 B",
            &["elapsed 0:01".into()],
        );
        term.draw(&mut output, first.clone()).unwrap();
        let before = output.clone();
        term.draw(&mut output, first.clone()).unwrap();
        assert_eq!(output, before, "identical frames need no terminal writes");
        let waiting = bar_line(
            79,
            25,
            100,
            true,
            false,
            "25 B/100 B",
            &["no update 0:30".into()],
        );
        assert_eq!(first.split(']').next(), waiting.split(']').next());
        term.draw(&mut output, waiting.clone()).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("\r{first}\x1b[K\r{waiting}\x1b[K")
        );
    }

    #[test]
    fn bar_fits_narrow_terminals_and_keeps_counts_and_outcomes() {
        for width in 0..200 {
            let line = bar_line(
                width,
                u64::MAX,
                u64::MAX,
                true,
                false,
                "16.0 EiB/16.0 EiB",
                &["incomplete".into(), "elapsed 0:30".into()],
            );
            assert!(line.len() <= width, "width {width}: {line}");
            assert!(!line.contains('\n'));
            if width >= 30 {
                assert!(line.contains("incomplete"), "{line}");
            }
        }
        let scanning = bar_line(
            79,
            10,
            10,
            false,
            false,
            "10 B/10 B",
            &["scanning 10".into()],
        );
        assert!(scanning.contains("---") && !scanning.contains("100%"));
        let empty = bar_line(79, 0, 0, true, true, "0 B/0 B", &["done".into()]);
        assert!(empty.contains("100%") && empty.contains("done"));
    }

    #[test]
    fn ticker_is_joined_when_an_error_leaves_its_scope() {
        let progress = Progress::new(false, false, None);
        let stopped = Arc::new(AtomicBool::new(false));
        let p = progress.clone();
        let done = stopped.clone();
        let result: Result<(), ()> = (|| {
            let _ticker = ProgressTicker {
                progress: progress.clone(),
                thread: Some(std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !p.stop.load(Relaxed) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    assert!(p.stop.load(Relaxed), "ticker was detached on error");
                    done.store(true, Relaxed);
                })),
            };
            Err(())?;
            Ok(())
        })();
        assert!(result.is_err());
        assert!(
            stopped.load(Relaxed),
            "finalization must wait for the ticker to exit"
        );
        assert_eq!(Arc::strong_count(&progress), 1);
    }
}
