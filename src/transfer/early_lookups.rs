//! Destination lookups sent before their batch's turn.
//!
//! A remote destination answers one combined lookup for each scan batch
//! (`Request::PlanBatch`). Sent one at a time, each waits a round trip while
//! the scan is usually several batches ahead. So the scan shows the planner
//! the batches it has complete (`Conn::scan_ahead`), and the planner sends
//! each one's lookup then, keeping several in flight.
//!
//! The receiver answers a lookup when it reads it, which may be before the
//! planner has applied an earlier batch: before it widened a directory, say,
//! that hid what the lookup asked about. Every such change goes through the
//! control connection the lookup used, so the planner counts what it sends
//! there. An early reply is used only if nothing but lookups was sent
//! between asking and using it; otherwise it is dropped and the batch asks
//! again in its turn, as it would have without this. What workers and other
//! programs do to the destination meanwhile races with a lookup sent in turn
//! just the same.

use super::*;
use crate::conn::PendingReply;
use std::collections::HashMap;

/// Consecutive short, file-only subtree walks. Their parents have already
/// been planned by the list. Keep the original batch boundaries and
/// validate each slice of the reply as for other early lookups.
#[derive(Default)]
pub(super) struct SubtreeFiles {
    batches: Vec<Vec<Entry>>,
    paths: Vec<PathBytes>,
    bytes: usize,
}

impl SubtreeFiles {
    // Keep at most one startup batch of files and limit the number of
    // walks even for one-file directories.
    const MAX_WALKS: usize = 64;

    pub(super) fn try_push(
        &mut self,
        batch: &mut Vec<Entry>,
        dst_root: &[u8],
        pl: &Planner<'_>,
    ) -> bool {
        if batch.is_empty()
            || self.batches.len() >= Self::MAX_WALKS
            || self.paths.len() + batch.len() > STARTUP_BATCH_FILES
        {
            return false;
        }
        let mut bytes = self.bytes;
        let start = self.paths.len();
        for entry in batch.iter() {
            let dst = join(dst_root, &entry.path);
            bytes += source_request_bytes(&dst, None);
            if bytes > SOURCE_BATCH_PATH_BYTES || pl.under_blocked_directory(&dst) {
                self.paths.truncate(start);
                return false;
            }
            self.paths.push(dst);
        }
        self.bytes = bytes;
        batch.shrink_to_fit();
        self.batches.push(std::mem::take(batch));
        true
    }

    pub(super) fn full(&self) -> bool {
        self.batches.len() == Self::MAX_WALKS || self.paths.len() == STARTUP_BATCH_FILES
    }

    pub(super) fn flush(
        &mut self,
        pl: &mut Planner<'_>,
        src_root: &[u8],
        dst_root: &[u8],
    ) -> Result<()> {
        let Self { batches, paths, .. } = std::mem::take(self);
        if batches.len() < 2 {
            if let Some(batch) = batches.into_iter().next() {
                pl.handle_batch(batch, src_root, b"", dst_root)?;
            }
            return Ok(());
        }
        // A speculative lookup that cannot answer leaves each batch to
        // ask in its own turn, including reporting any lookup error.
        let mut replies = None;
        if let Some(request) = Request::plan_batch(&[], &paths, false) {
            pl.count_batch_lookup();
            match pl.dst.call(request)? {
                Response::BatchPlan {
                    directories,
                    others: Some(stats),
                } if directories.is_empty() && stats.len() == paths.len() => {
                    replies = Some((paths.into_iter(), stats.into_iter(), pl.other_requests()));
                }
                _ => {}
            }
        }
        for batch in batches {
            let early = replies.as_mut().map(|(paths, stats, after)| {
                let response = Response::BatchPlan {
                    directories: Vec::new(),
                    others: Some(stats.by_ref().take(batch.len()).collect()),
                };
                EarlyLookup {
                    directories: Vec::new(),
                    others: paths.by_ref().take(batch.len()).collect(),
                    selection: None,
                    reply: Some((PendingReply::Ready(response), *after)),
                }
            });
            pl.handle_batch_with_lookup(batch, src_root, b"", dst_root, early)?;
            if pl.collision {
                break;
            }
        }
        Ok(())
    }
}

/// A batch the scan showed before its turn, with its lookup.
pub(super) struct EarlyLookup {
    /// What its lookup asks about, as `Planner::plan_batch` is expected to
    /// select and map the batch.
    directories: Vec<PathBytes>,
    others: Vec<PathBytes>,
    // Decisions in scan order up to the first error, reported in turn.
    selection: Option<BatchSelection>,
    /// The reply to come, and how many other requests the destination had
    /// been sent when the lookup was (`Planner::other_requests`).
    reply: Option<(PendingReply, u64)>,
}

struct BatchSelection {
    len: usize,
    first: PathBytes,
    last: PathBytes,
    decisions: Vec<bool>,
    error: Option<anyhow::Error>,
}

impl BatchSelection {
    fn new(batch: &[Entry]) -> Option<Self> {
        Some(Self {
            len: batch.len(),
            first: batch.first()?.path.clone(),
            last: batch.last()?.path.clone(),
            decisions: Vec::with_capacity(batch.len()),
            error: None,
        })
    }

    fn matches(&self, batch: &[Entry]) -> bool {
        self.len == batch.len()
            && batch.first().is_some_and(|entry| entry.path == self.first)
            && batch.last().is_some_and(|entry| entry.path == self.last)
    }
}

/// What was looked up before the planner started (`foreseen`), by path.
pub(super) struct Known {
    directories: HashMap<PathBytes, Option<Entry>>,
    /// None if the destination has something else in the place of a directory.
    others: Option<HashMap<PathBytes, Option<Entry>>>,
    /// How many other requests it had been sent (`Planner::other_requests`).
    after: u64,
}

impl Known {
    /// `found` is what the destination replied about `names`. None if it is not.
    pub(super) fn new(names: PlannedNames, mut found: FoundEntries, after: u64) -> Option<Self> {
        if names.preview && found.directories.len() >= names.directories.len() {
            let others = found.directories.split_off(names.directories.len());
            found.others = Some(others);
        }
        let by_path = |paths: Vec<_>, found: Vec<_>| {
            (paths.len() == found.len()).then(|| paths.into_iter().zip(found).collect())
        };
        Some(Self {
            directories: by_path(names.directories, found.directories)?,
            others: match found.others {
                Some(found) => Some(by_path(names.others, found)?),
                None => None,
            },
            after,
        })
    }

    /// What a lookup of just these paths would reply. None if some are not known.
    fn reply(&mut self, directories: &[PathBytes], others: &[PathBytes]) -> Option<Response> {
        let find = |known: &mut HashMap<_, _>, paths: &[PathBytes]| -> Option<Vec<_>> {
            paths.iter().map(|path| known.remove(path)).collect()
        };
        Some(Response::BatchPlan {
            directories: find(&mut self.directories, directories)?,
            others: match &mut self.others {
                Some(known) => Some(find(known, others)?),
                None => None,
            },
        })
    }
}

impl EarlyLookup {
    // A slice of a shared lookup has no separate send event.
    #[cfg(debug_assertions)]
    fn trace_prefix(reply: &PendingReply) -> &'static str {
        match reply {
            PendingReply::Ready(_) => "shared ",
            PendingReply::Queued(_) => "",
        }
    }

    pub(super) fn take_selection(
        &mut self,
        batch: &[Entry],
    ) -> Option<impl Iterator<Item = Result<bool>> + use<>> {
        let selection = self
            .selection
            .take()
            .filter(|selection| selection.matches(batch))?;
        Some(
            selection
                .decisions
                .into_iter()
                .map(Ok)
                .chain(selection.error.map(Err)),
        )
    }

    fn discard_reply(&mut self, dst: &mut dyn Conn, rich: bool, deferred: &mut bool, _fate: &str) {
        if let Some((reply, _)) = self.reply.take() {
            #[cfg(debug_assertions)]
            let prefix = Self::trace_prefix(&reply);
            let response = dst.take_reply(reply);
            *deferred |= rich && matches!(response, Ok(Response::BatchPlanDeferred));
            #[cfg(debug_assertions)]
            let _ = crate::fsops::record_test_event(
                "SYQ_TEST_EARLY_LOOKUPS",
                format_args!("{prefix}{_fate}"),
            );
        }
    }
}

#[derive(Default)]
pub(super) struct EarlyLookups {
    /// Batches shown and not yet planned, oldest first: at most
    /// `scan::AHEAD`.
    shown: std::collections::VecDeque<EarlyLookup>,
    /// Batch lookups the planner has sent, early or in turn.
    sent: u64,
    /// How many batches in a row, up to `scan::AHEAD`, sent the destination
    /// nothing but their lookups: as many lookups are kept in flight. A
    /// batch that sends more wastes those in flight and is likely followed
    /// by others that do, so the count starts again from none, and a copy
    /// whose batches keep sending more wastes few.
    quiet_run: usize,
    known: Option<Known>,
    /// The receiver asked for chunked rich metadata lookups on this run.
    pub(super) rich_batch_deferred: bool,
}

impl EarlyLookups {
    pub(super) fn has_known(&self) -> bool {
        self.known.is_some()
    }

    pub(super) fn new(known: Option<Known>) -> Self {
        Self {
            known,
            ..Self::default()
        }
    }
}

impl Planner<'_> {
    /// Whether scans should show batches early: this copy looks each batch
    /// up in one request, plans it as it arrives, and its connection can
    /// leave replies for later.
    pub(super) fn looks_up_early(&self) -> bool {
        self.batch_lookups_configured()
            && self.dst.requests_sent().is_some()
            && self
                .dst
                .reply_queue()
                .is_some_and(|replies| replies >= crate::scan::AHEAD)
    }

    /// How many upcoming batches an explicit-list scan should keep prepared
    /// ahead of the batch currently being planned.
    pub(super) fn early_lookup_window(&self) -> usize {
        if !self.looks_up_early()
            || self.early_lookups.rich_batch_deferred
            || self.collision
            || self.early_lookups.quiet_run == 0
        {
            0
        } else {
            (self.early_lookups.quiet_run + 1).min(crate::scan::AHEAD)
        }
    }

    /// Requests sent to the destination other than batch lookups: any of
    /// them may have changed what a lookup sent before it saw. Those of a
    /// preview do not count.
    pub(super) fn other_requests(&self) -> u64 {
        let sent = self.dst.requests_sent().filter(|_| !self.opts.dry_run);
        sent.map_or(0, |sent| sent.wrapping_sub(self.early_lookups.sent))
    }

    pub(super) fn count_batch_lookup(&mut self) {
        self.early_lookups.sent += 1;
    }

    /// The scan has `entries` complete, to be planned after the batches
    /// shown before it: look its destinations up now if that is useful.
    pub(super) fn show_upcoming(
        &mut self,
        entries: &[Entry],
        src_root: &[u8],
        sub: &[u8],
        dst_root: &[u8],
    ) {
        if self.early_lookups.rich_batch_deferred {
            return;
        }
        // Before a lookup that could find one that is then removed.
        self.note_partial_names(entries.iter().map(|entry| entry.path.as_slice()));
        let mut directories = Vec::new();
        let mut others = Vec::new();
        // `map_batch` joins the same three parts, the last two first.
        let base = join(dst_root, sub);
        // `plan_batch` drops what `--where` leaves out before it maps the
        // batch, so the lookup leaves the same entries out.
        // Otherwise the lookup would ask what is about to be known.
        let paths = entries.iter().map(|entry| join(&base, &entry.path));
        let paths: Vec<_> = self.compared.iter().flat_map(|_| paths.clone()).collect();
        if self.await_compared(paths.iter().zip(entries)).is_err() {
            return;
        }
        let filtered = self.filters_scanned_entries();
        #[cfg(debug_assertions)]
        let filtered = filtered && std::env::var_os("SYQ_TEST_EARLY_LOOKUPS_UNFILTERED").is_none();
        let mut selection = filtered.then(|| BatchSelection::new(entries)).flatten();
        for entry in entries {
            if let Some(selection) = &mut selection {
                match self.selects_scanned_entry(entry, src_root) {
                    Ok(keep) => {
                        selection.decisions.push(keep);
                        if !keep {
                            continue;
                        }
                    }
                    // The batch's turn reports it and ends the copy: ask
                    // nothing for it.
                    Err(e) => {
                        selection.error = Some(e);
                        directories.clear();
                        others.clear();
                        break;
                    }
                }
            }
            let list = match self.claim_for(entry) {
                Some(Claim::Dir) => &mut directories,
                Some(Claim::File { .. } | Claim::Leaf) => &mut others,
                Some(Claim::Weak) | None => continue,
            };
            let path = join(&base, &entry.path);
            // As `inspect_destination_batch`.
            if self.compared_entry(&path, entry).is_none() {
                list.push(path);
            }
        }
        self.early_lookups.shown.push_back(EarlyLookup {
            directories,
            others,
            selection,
            reply: None,
        });
        self.send_early_lookups();
    }

    /// The lookup of the batch whose turn has come, if it was `shown`.
    pub(super) fn next_early_lookup(&mut self, shown: bool) -> Option<EarlyLookup> {
        shown
            .then(|| self.early_lookups.shown.pop_front())
            .flatten()
    }

    /// The reply to the first lookup of this copy, if that is about paths that were
    /// looked up before it started, and if nothing was sent since that may have
    /// changed something.
    pub(super) fn known_reply(
        &mut self,
        directories: &[PathBytes],
        others: &[PathBytes],
    ) -> Option<Response> {
        let mut known = self.early_lookups.known.take()?;
        let is_current = known.after == self.other_requests();
        let reply = known.reply(directories, others).filter(|_| is_current);
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_EARLY_LOOKUPS",
            format_args!(
                "shared {}",
                if reply.is_some() { "used" } else { "repeated" }
            ),
        );
        reply
    }

    /// Send the lookups of the next shown batches that have none in flight,
    /// as many batches as `quiet_run` allows.
    fn send_early_lookups(&mut self) {
        if !self.looks_up_batches() || self.collision {
            return;
        }
        let ahead = self.early_lookups.quiet_run;
        let after = self.other_requests();
        for early in self.early_lookups.shown.iter_mut().take(ahead) {
            if early.reply.is_some() || (early.directories.is_empty() && early.others.is_empty()) {
                continue;
            }
            let Some(request) = batch_lookup(self.opts, &early.directories, &early.others) else {
                continue;
            };
            // A failure to send is reported by the batch's lookup in turn.
            let Ok(reply) = self.dst.send_pending(request) else {
                return;
            };
            self.early_lookups.sent += 1;
            early.reply = Some((reply, after));
            #[cfg(debug_assertions)]
            let _ = crate::fsops::record_test_event(
                "SYQ_TEST_EARLY_LOOKUPS",
                format_args!("sent {} {}", early.directories.len(), early.others.len()),
            );
        }
    }

    /// The reply to `early`, if it asked about exactly these paths of the
    /// batch and nothing else was sent to the destination since. None leaves
    /// the batch to ask in its turn, which also reports a lookup that failed.
    pub(super) fn early_reply(
        &mut self,
        early: EarlyLookup,
        directories: &[&PathBytes],
        others: &[&PathBytes],
    ) -> Option<Response> {
        let (reply, after) = early.reply?;
        #[cfg(debug_assertions)]
        let prefix = EarlyLookup::trace_prefix(&reply);
        // Taken whether or not it is used, so that it is not kept.
        let response = self.dst.take_reply(reply);
        let current = after == self.other_requests()
            && early.directories.iter().eq(directories.iter().copied())
            && early.others.iter().eq(others.iter().copied());
        // A deferral carries no observations that can go stale. Even a
        // discarded lookup can tell us to stop requesting rich batches.
        let response = response.ok().filter(|response| match response {
            Response::BatchPlan { .. } => current,
            Response::BatchPlanDeferred => current || self.opts.inode_preservation.any(),
            // A preview then asks in another way (`batch_stats`).
            Response::Err(_) | Response::EndpointError(_) => self.opts.dry_run && current,
            _ => false,
        });
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_EARLY_LOOKUPS",
            format_args!(
                "{prefix}{}",
                match &response {
                    Some(Response::BatchPlan { .. }) => "used",
                    Some(Response::BatchPlanDeferred) => "deferred",
                    Some(_) => "refused",
                    None => "repeated",
                }
            ),
        );
        response
    }

    /// Take and drop the reply to a lookup that will not be used.
    pub(super) fn discard_early_lookup(&mut self, mut early: EarlyLookup) {
        early.discard_reply(
            &mut *self.dst,
            self.opts.inode_preservation.any(),
            &mut self.early_lookups.rich_batch_deferred,
            "discarded",
        );
    }

    /// Take and drop the replies to the lookups in flight: the destination
    /// is about to be, or has been, sent something they did not see. Their
    /// batches stay shown, to be looked up again.
    pub(super) fn withdraw_early_lookups(&mut self) {
        for early in &mut self.early_lookups.shown {
            early.discard_reply(
                &mut *self.dst,
                self.opts.inode_preservation.any(),
                &mut self.early_lookups.rich_batch_deferred,
                "withdrawn",
            );
        }
    }

    /// The scan that showed batches has ended: none is planned any more.
    pub(super) fn drop_early_lookups(&mut self) {
        self.withdraw_early_lookups();
        self.early_lookups.shown.clear();
    }

    /// A batch has been planned, having sent `before` other requests when
    /// it started. Lookups in flight are stale if it sent any, and none is
    /// sent ahead of the next batch; otherwise one more batch than before
    /// is looked up ahead.
    pub(super) fn batch_planned(&mut self, before: u64) {
        if self.other_requests() == before {
            self.early_lookups.quiet_run =
                (self.early_lookups.quiet_run + 1).min(crate::scan::AHEAD);
        } else {
            self.withdraw_early_lookups();
            self.early_lookups.quiet_run = 0;
        }
        self.send_early_lookups();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_selection_checks_batch_length_and_endpoints() {
        let entry = |name: u8| implicit_dir_entry(vec![name]);
        let shown = (*b"abc").map(entry);
        let selection = BatchSelection::new(&shown).unwrap();
        assert!(selection.matches(&shown));
        for different in [b"ab".as_slice(), b"abbc", b"xbc", b"abx"] {
            let batch: Vec<_> = different.iter().copied().map(entry).collect();
            assert!(!selection.matches(&batch));
        }
    }
}
