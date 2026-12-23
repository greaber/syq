//! The contents of a small source that arrive with its listing.
//!
//! A worker can ask a source for a small file only once the planner has seen
//! it in the listing, and has found that the destination needs it: a round
//! trip after the one of the listing. But a local destination that has nothing
//! yet where the source goes needs all of it, and one that has little can say
//! what that is. So the request for the listing asks for the contents too, if
//! they are so small that one worker would receive them over the same
//! connection. They come before the listing, so a worker finds them here once
//! it has a job for the file.
//!
//! Each file is read and checked just as for `ReadSmallBatch`, and a worker
//! takes it as a part of the reply to that. One that it compares first is
//! compared here instead (`differing`). What did not come, for whatever reason,
//! is requested as usual.

use super::*;
use crate::conn::ListedContents;

/// The most entries at the destination that the source is told about. Those of
/// more hardly fit in the packets that TCP sends before it waits for a reply.
const ENTRIES: usize = 1000;
/// How long the request waits for them. They are looked for while the source
/// connects, so that they are usually there by then.
const WAIT: std::time::Duration = std::time::Duration::from_millis(4);

/// What a copy finds where its source goes at a local destination. This is only
/// a guess, on which nothing but the contents that are asked for depends.
pub(super) struct Found(std::sync::mpsc::Receiver<Option<Vec<Stamped>>>);
type Stamped = (PathBytes, (u64, i64, u32));

/// Begin to look for that. Nothing comes of it if the destination does not hold
/// what the copy requires.
pub(super) fn look(args: &Args, source: &Location, dst: &Location) -> Option<Found> {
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
    let (found, receive) = std::sync::mpsc::sync_channel(1);
    let look = move || {
        let looked =
            FsOps::look_in_operator_directory(&directory, name.as_deref(), policy, ENTRIES);
        let _ = found.send(match looked {
            Ok(FoundThere::NoDirectory) => (!has_to_exist).then(Vec::new),
            Ok(FoundThere::Nothing) => (!(exact && has_to_exist)).then(Vec::new),
            Ok(FoundThere::Files(files)) => Some(files).filter(|files| !files.is_empty()),
            Err(_) => None,
        });
    };
    std::thread::Builder::new()
        .name("syq-look-ahead".into())
        .spawn(look)
        .ok()?;
    Some(Found(receive))
}

impl Found {
    /// What to ask for, if anything. `bytes` is the most that one worker would
    /// receive over the same connection anyway.
    pub(super) fn wanted(self, args: &Args, opts: &Opts, bytes: u64) -> Option<ContentsAhead> {
        let have = self.0.recv_timeout(WAIT).ok()??;
        if !have.is_empty() {
            // The paths and times take about as much as in `foreseen`.
            let fits = foreseen::fits_first_packets(have.iter().map(|(path, _)| path), args.compress);
            if !fits || !replaces_by_size_and_time(args, opts) {
                return None;
            }
        }
        Some(ContentsAhead {
            bytes: bytes as u32,
            have,
            block: if opts.reuses_blocks() {
                small_compare::patch_block(opts)
            } else {
                u64::MAX
            },
            keeps_newer: opts.update,
        })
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
