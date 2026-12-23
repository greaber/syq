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

/// Whether the copy of `source` finds nothing at the local `dst` where it
/// goes, but does find what it has to. This is only a guess, on which nothing
/// but the contents that are asked for depends.
pub(super) fn finds_nothing(args: &Args, source: &Location, dst: &Location) -> bool {
    let policy = destination_operator_symlink_policy(args, true);
    let empty = |path: &[u8]| crate::fsops::FsOps::operator_directory_empty(path, policy);
    match empty(&dst.path) {
        Ok(None) => args.native.target_existence != Existence::Existing,
        Ok(Some(_)) if args.native.placement == Placement::As => false,
        Ok(Some(empty)) if source.copies_contents() => empty,
        Ok(Some(_)) => matches!(empty(&join(&dst.path, &source.basename())), Ok(None)),
        Err(_) => false,
    }
}

/// Take the contents of these files that came with the listing, in their
/// order. A file that changed since is copied again in another way.
pub(super) fn take(
    contents: &ListedContents,
    jobs: &[WorkerJob],
) -> Vec<Option<std::result::Result<SmallBlock, WireError>>> {
    let mut contents = contents.lock().unwrap();
    let taken: Vec<_> = jobs
        .iter()
        .map(|job| contents.remove(job.source().relative()).map(Ok))
        .collect();
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_LISTED_CONTENTS",
        format_args!("used {} of {}", taken.iter().flatten().count(), taken.len()),
    );
    taken
}
