//! The contents of a small source that arrive with its listing.
//!
//! A worker can ask a source for a small file only once the planner has seen
//! it in the listing, and has found that the destination needs it: a round
//! trip after the one of the listing. But a local destination that has nothing
//! yet where the source goes needs all of it, and one that the same copy was
//! made to before probably needs what has changed since (`last_listing`). So
//! the request for the listing asks for the contents too, if they are so small
//! that one worker would receive them over the same connection. They come
//! before the listing, so a worker finds them here once it has a job for the
//! file.
//!
//! Each file is read and checked just as for `ReadSmallBatch`, and a worker
//! takes it as a part of the reply to that. One that it compares with the
//! destination first is compared here (`differing`). What did not come, for
//! whatever reason, is requested as usual.

use super::*;
use crate::conn::ListedContents;

/// What to ask for along with the listing of `source`, if anything. `bytes` is
/// the most that one worker would receive over the same connection anyway.
pub(super) fn wanted(
    args: &Args,
    opts: &Opts,
    (source, dst): (&Location, &Location),
    last: Option<&last_listing::LastListing>,
    bytes: u64,
) -> Option<ContentsAhead> {
    let everything = ContentsAhead {
        bytes: bytes as u32,
        since: None,
        largest: u64::MAX,
    };
    if finds_nothing(args, source, dst) {
        return Some(everything);
    }
    let since = last?
        .latest_change()
        .filter(|_| replaces_by_size_and_time(args, opts));
    since.map(|since| ContentsAhead {
        since: Some(since),
        // The blocks of a larger file are compared.
        largest: match opts.reuses_blocks() {
            true => small_compare::patch_block(opts),
            false => u64::MAX,
        },
        ..everything
    })
}

/// Whether the copy of `source` finds nothing at the local `dst` where it
/// goes, but does find what it has to. This is only a guess, on which nothing
/// but the contents that are asked for depends.
fn finds_nothing(args: &Args, source: &Location, dst: &Location) -> bool {
    use crate::fsops::{FoundThere, FsOps};
    let root = clean_root(&dst.path);
    let exact = args.native.placement == Placement::As;
    let (directory, name) = if exact {
        (parent_path(&root), Some(dst.basename()))
    } else if source.copies_contents() {
        (root, None)
    } else {
        (root, Some(source.basename()))
    };
    let policy = destination_operator_symlink_policy(args, true);
    let has_to_exist = args.native.target_existence == Existence::Existing;
    match FsOps::look_in_operator_directory(&directory, name.as_deref(), policy) {
        Ok(FoundThere::NoDirectory) => !has_to_exist,
        Ok(FoundThere::Nothing) => !(exact && has_to_exist),
        Ok(FoundThere::Something) | Err(_) => false,
    }
}

/// Take the contents of these files that came with the listing, in their
/// order. A file that changed since is copied again in another way.
pub(super) fn take(
    contents: &ListedContents,
    jobs: &[WorkerJob],
) -> Vec<Option<std::result::Result<SmallBlock, WireError>>> {
    let mut contents = contents.lock().unwrap();
    let taken: Vec<_> = if contents.is_empty() {
        Vec::new()
    } else {
        jobs.iter()
            .map(|job| contents.remove(job.paths.source_relative()).map(Ok))
            .collect()
    };
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_LISTED_CONTENTS",
        format_args!("used {} of {}", taken.iter().flatten().count(), jobs.len()),
    );
    taken
}

/// The reply to a request for the blocks of these files that differ from the
/// destination's, if the contents of all came with the listing.
pub(super) fn differing(
    contents: &ListedContents,
    policy: crate::hashing::HashPolicy,
    request: &Request,
) -> Option<Response> {
    let (Request::ReadDifferingBatch { block, reads }
    | Request::ReadCompactDifferingBatch { block, reads }) = request
    else {
        return None;
    };
    let mut contents = contents.lock().unwrap();
    let path = |read: &DifferingRead| Some(read.source.as_ref()?.relative().to_vec());
    let paths: Vec<_> = reads.iter().map(path).collect::<Option<_>>()?;
    if !paths.iter().all(|path| contents.contains_key(path)) {
        return None;
    }
    let differing: Vec<_> = reads
        .iter()
        .zip(&paths)
        .map(|(read, path)| {
            let SmallBlock { source, data, hash } = contents.remove(path)?;
            // A file of more blocks is not sent ahead if there is one here.
            if data.len() != read.len as usize || data.len() as u64 > *block {
                return None;
            }
            let same = read.expected.first() == Some(&policy.algorithm.hash(&data));
            let matching = match data.is_empty() {
                true => Vec::new(),
                false => vec![same],
            };
            // The source's hash of what is passed on, so that the receiver
            // checks what the source has read.
            let (data, hash) = match (same || read.compare_only, policy.transfer_integrity) {
                (false, _) => (data, hash),
                (true, true) => (Vec::new(), policy.payload_algorithm().hash(&[])),
                (true, false) => (Vec::new(), [0; 32]),
            };
            Some(Ok(DifferingBlocks {
                source,
                matching,
                data,
                hash,
            }))
        })
        .collect::<Option<_>>()?;
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_LISTED_CONTENTS",
        format_args!("used {0} of {0}", reads.len()),
    );
    Some(Response::DifferingBlocks(differing))
}
