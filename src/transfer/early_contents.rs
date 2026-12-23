//! The contents of a small source that arrive with its listing.
//!
//! A worker can ask a source for a small file only once the planner has seen
//! it in the listing, and has found that the destination needs it: a round
//! trip after the one of the listing. But a local destination that has nothing
//! yet where the source goes needs all of it. So the request for the listing
//! asks for the contents too, if they are so small that one worker would
//! receive them over the same connection. They come before the listing, so a
//! worker finds them here once it has a job for the file.
//!
//! Each file is read and checked just as for `ReadSmallBatch`, and a worker
//! takes it as a part of the reply to that. What did not come, for whatever
//! reason, is requested as usual.

use super::*;
use crate::conn::ListedContents;
use std::path::Path;

/// Whether the copy of `source` finds nothing at the local `dst` where it
/// goes. This is only a guess, on which nothing but the contents that are
/// asked for depends.
pub(super) fn finds_nothing(placement: Placement, source: &Location, dst: &Location) -> bool {
    let missing = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    let dst = crate::fsops::resolve(&dst.path);
    if missing(&dst) {
        return true;
    }
    if placement == Placement::As {
        return false;
    }
    if source.copies_contents() {
        return std::fs::read_dir(&dst).is_ok_and(|mut entries| entries.next().is_none());
    }
    missing(&dst.join(OsStr::from_bytes(&source.basename())))
}

/// Take the contents of these files that came with the listing, in their
/// order. A file that is read again has changed since.
pub(super) fn take(
    contents: &ListedContents,
    jobs: &[WorkerJob],
) -> Vec<Option<std::result::Result<SmallBlock, WireError>>> {
    let mut contents = contents.lock().unwrap();
    if contents.is_empty() {
        return Vec::new();
    }
    let taken: Vec<_> = jobs
        .iter()
        .map(|job| {
            let block = contents.remove(job.source().relative())?;
            (job.attempt == 0).then_some(Ok(block))
        })
        .collect();
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_LISTED_CONTENTS",
        format_args!("used {} of {}", taken.iter().flatten().count(), taken.len()),
    );
    taken
}
