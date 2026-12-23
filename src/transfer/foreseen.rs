//! The first lookups of an upload, sent along with preparing its destination.
//!
//! The planner looks a scanned batch up at the destination
//! (`Request::PlanBatch`), and can do so for the first one only once the
//! destination is prepared: a round trip each. So the scan of the source
//! starts before that. If it is done at once, as that of a small source is,
//! the request to prepare the destination names what it found, and the
//! receiver looks that up if there is something at the destination.
//!
//! Where a source goes is only a guess at that time. The planner takes an
//! answer by its path, and a batch that is not covered entirely asks in its
//! turn, as it would have without this. As for the lookups of later batches
//! (`early_lookups`), answers count only as long as nothing was sent to the
//! destination that may have changed them.

use super::*;

/// The most entries, within one batch of a scan, and bytes of destination
/// paths that are looked up together.
const ENTRIES: usize = 2048;
const PATH_BYTES: usize = 64 << 10;

/// The most that these paths take on the way. Together with the requests
/// before them, that fits in the ten packets that TCP sends before it waits
/// for a first reply. So the reply of a destination that has no use for them,
/// as it is new, takes no more round trips.
const SENT_BYTES: usize = 12 << 10;

/// How long the request that prepares the destination waits for the scan of
/// the source, which goes on meanwhile and afterwards.
const WAIT: std::time::Duration = std::time::Duration::from_millis(4);

/// Start the scan of `source` for the planner to take later. If all that it
/// holds is known at once, say where the copy to `base` puts it. None if there
/// is too much, or if there are special files and the copy takes those: only
/// the planner knows which of them the receiver can create.
pub(super) fn scan_ahead(
    src: &mut dyn Conn,
    source: ScanRoot,
    ignore: &[String],
    base: &[u8],
    (links, specials): (bool, bool),
    compress: bool,
) -> Option<PlannedNames> {
    // Should this fail, the scan that is not started here reports it.
    src.queue_scans(vec![source], (ignore, false)).ok()?;
    let most = ENTRIES.min(crate::scan::batch_entries());
    let entries = src.peek_scan(most, std::time::Instant::now() + WAIT)?;
    let mut names = PlannedNames::default();
    let mut room = PATH_BYTES;
    for entry in entries {
        // Nothing is said about what the copy leaves out.
        let list = match entry.kind {
            Kind::Dir => &mut names.directories,
            Kind::File => &mut names.others,
            Kind::Symlink if links => &mut names.others,
            Kind::Symlink => continue,
            _ if specials => return None,
            _ => continue,
        };
        let target = join(base, &entry.path);
        room = room.checked_sub(target.len())?;
        list.push(target);
    }
    (sent_bytes(&names, compress) <= SENT_BYTES).then_some(names)
}

/// About what the paths take on the way.
fn sent_bytes(names: &PlannedNames, compress: bool) -> usize {
    let paths = || names.directories.iter().chain(&names.others);
    let bytes = paths().map(|path| path.len() + 1).sum();
    if !compress || bytes <= SENT_BYTES {
        return bytes;
    }
    let mut together = Vec::with_capacity(bytes);
    for path in paths() {
        together.extend_from_slice(path);
        together.push(0);
    }
    // As the connection does it.
    zstd::bulk::compress(&together, 1).map_or(bytes, |sent| sent.len())
}

/// Paths and what was found at them, in the order of the scan, which is that
/// of the batches.
struct Answers(std::iter::Zip<std::vec::IntoIter<PathBytes>, std::vec::IntoIter<Option<Entry>>>);

impl Answers {
    fn new(paths: Vec<PathBytes>, found: Vec<Option<Entry>>) -> Option<Self> {
        (paths.len() == found.len()).then(|| Self(paths.into_iter().zip(found)))
    }

    /// What was found at `paths`, if they are the next ones.
    fn take(&mut self, paths: &[PathBytes]) -> Option<Vec<Option<Entry>>> {
        let take = |path: &PathBytes| {
            let (next, found) = self.0.next()?;
            (next == *path).then_some(found)
        };
        paths.iter().map(take).collect()
    }
}

/// What was found at the names, for the planner to take.
pub(super) struct Foreseen {
    /// `Planner::other_requests` then.
    after: u64,
    directories: Answers,
    /// The receiver answers for what directories hold only if all of them
    /// are there, except to a preview.
    others: Option<Answers>,
}

impl Foreseen {
    pub(super) fn new(names: PlannedNames, found: FoundEntries, after: u64) -> Option<Self> {
        let others = match found.others {
            Some(found) => Some(Answers::new(names.others, found)?),
            None => None,
        };
        Some(Self {
            after,
            directories: Answers::new(names.directories, found.directories)?,
            others,
        })
    }
}

/// Whether the receiver looks at what is in this directory
/// (`Request::PlanBatch`).
fn can_be_entered(entry: Option<&Entry>) -> bool {
    entry.is_some_and(|entry| entry.kind == Kind::Dir && entry.mode & 0o700 == 0o700)
}

impl Planner<'_> {
    /// The answers for this batch, as the reply to its own lookup would give
    /// them, if they are all there and still hold. None leaves this batch and
    /// those after it to ask in their turn.
    pub(super) fn foreseen_reply(
        &mut self,
        mapped: &Mapped,
    ) -> Option<(Vec<PathBytes>, Vec<PathBytes>, Response)> {
        if mapped.dirs.is_empty() && mapped.others.is_empty() {
            return None;
        }
        let mut foreseen = self.early_lookups.foreseen.take()?;
        if foreseen.after != self.other_requests() {
            return None;
        }
        let directories: Vec<_> = mapped
            .dirs
            .iter()
            .map(|(path, _, _)| path.clone())
            .collect();
        let others: Vec<_> = mapped.others.iter().map(|plan| plan.dst.clone()).collect();
        let mut found = foreseen.directories.take(&directories)?;
        let mut found_others = match &mut foreseen.others {
            Some(answers) => Some(answers.take(&others)?),
            // This batch has no answer either only if one of its own
            // directories is the reason.
            None if !others.is_empty()
                && found.iter().all(|found| can_be_entered(found.as_ref())) =>
            {
                return None
            }
            None => None,
        };
        if self.opts.dry_run {
            // As the reply to `batch_lookup` gives them.
            found.extend(found_others.take()?);
        }
        let response = Response::BatchPlan {
            directories: found,
            others: found_others,
        };
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_FORESEEN_LOOKUPS",
            format_args!("used {} {}", directories.len(), others.len()),
        );
        self.early_lookups.foreseen = Some(foreseen);
        Some((directories, others, response))
    }
}
