//! The contents of small sources that arrive with their listing.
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

/// About how much the source can send before it hears from here again, besides its
/// other replies: TCP starts with 14 KB. So this much hardly takes longer.
const FIRST_FLIGHT: usize = 12 << 10;

/// Whether that holds what the source replies as it registers these sources, and the
/// listing of each if it is a file. If not, the replies about the route for data come
/// later than if the listing was requested afterwards.
pub(super) fn listings_fit(sources: &[Location]) -> bool {
    let replies = |source: &Location| 80 + source.basename().len();
    sources.len() == 1 || sources.iter().map(replies).sum::<usize>() <= FIRST_FLIGHT
}

/// What to ask for along with the listing of `sources`, if anything. `bytes` is
/// the most that one worker would receive over the same connection anyway, and
/// `after_pause` if its TCP begins anew after one (`ContentsAhead`).
pub(super) fn wanted(
    args: &Args,
    opts: &Opts,
    (sources, dst): (&[Location], &Location),
    last: Option<&last_listing::LastListing>,
    (bytes, after_pause): (u64, u64),
) -> Option<ContentsAhead> {
    let mut nothing = true;
    for source in sources {
        nothing = finds_nothing(args, source, dst)?;
        if !nothing {
            break;
        }
    }
    let since = last.and_then(last_listing::LastListing::latest_change);
    let since = since.filter(|_| !nothing);
    // What has changed is not needed if the copy keeps what is there.
    let changes = since.is_some() && !opts.ignore_existing && !opts.protects_existing_contents();
    let needed = (nothing || changes) && !opts.leaves_out_scanned();
    // To read them can change their access times.
    if !needed && opts.inode_preservation.atimes {
        return None;
    }
    Some(ContentsAhead {
        bytes: match needed {
            true => bytes,
            // It may be needless.
            false => bytes.min(FIRST_FLIGHT as u64),
        } as u32,
        after_pause: after_pause as u32,
        since,
        // The blocks of a larger file are compared.
        largest: match !nothing && opts.reuses_blocks() {
            true => small_compare::patch_block(opts),
            false => u64::MAX,
        }
        .min(opts.max_size.unwrap_or(u64::MAX)),
        // `rsync` skips a directory without `--recursive`.
        only_sources: !opts.recursive,
        one_link: opts.hardlinks,
    })
}

/// Whether the copy of `source` finds nothing at the local `dst` where it
/// goes. None if it does not find what it has to, or may not go there. This is
/// only a guess, on which nothing but the contents that are asked for depends.
fn finds_nothing(args: &Args, source: &Location, dst: &Location) -> Option<bool> {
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
    let existence = args.native.target_existence;
    let has_to_exist = existence == Existence::Existing;
    match FsOps::look_in_operator_directory(&directory, name.as_deref(), policy) {
        Ok(FoundThere::NoDirectory) => (!has_to_exist).then_some(true),
        // Nor may there be an empty directory where a new one is to go.
        Ok(FoundThere::Nothing) if !exact && existence == Existence::New => None,
        Ok(FoundThere::Nothing) => (!(exact && has_to_exist)).then_some(true),
        Ok(FoundThere::Something) => (existence != Existence::New).then_some(false),
        // `rsync` can replace a file at the destination itself.
        Err(_) => {
            let file = || std::fs::symlink_metadata(crate::fsops::resolve(&dst.path));
            (args.native.placement == Placement::Rsync && file().is_ok_and(|file| file.is_file()))
                .then_some(false)
        }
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
            .map(|job| {
                let block = contents.remove(&job.source());
                // It was changed since if this is not the first attempt.
                block.filter(|_| job.attempt == 0).map(Ok)
            })
            .collect()
    };
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_LISTED_CONTENTS",
        format_args!("used {} of {}", taken.iter().flatten().count(), jobs.len()),
    );
    taken
}

/// Answer a request for the blocks of files that differ from the destination's,
/// for those whose contents came with the listing. The request keeps the others.
/// The answers are by the position of each file in it, and none if there are
/// none.
pub(super) fn differing(
    contents: &ListedContents,
    policy: crate::hashing::HashPolicy,
    request: &mut Request,
) -> Vec<Option<DifferingBlocks>> {
    let (Request::ReadDifferingBatch { block, reads }
    | Request::ReadCompactDifferingBatch { block, reads }) = request
    else {
        return Vec::new();
    };
    let mut contents = contents.lock().unwrap();
    if contents.is_empty() {
        return Vec::new();
    }
    let payload_hash = |data: &[u8]| match policy.transfer_integrity {
        true => policy.payload_algorithm().hash(data),
        false => [0; 32],
    };
    let mut answer = |read: &DifferingRead| {
        // If it differs, it is copied whole next, with these contents (`take`).
        if read.compare_only {
            return None;
        }
        // What cannot be used here is of no use elsewhere.
        let SmallBlock { source, data, hash } = contents.remove(read.source.as_ref()?)?;
        // A file of more blocks is not sent ahead if there is one here.
        let expected = data.len() == read.len as usize && data.len() as u64 <= *block;
        // The receiver checks what it is passed, but not what is only compared.
        let intact = !policy.transfer_integrity || payload_hash(&data) == hash;
        #[cfg(debug_assertions)]
        let intact =
            intact && !(policy.transfer_integrity && crate::fsops::test_corrupt_payload_once());
        if !(expected && intact) {
            return None;
        }
        let same = read.expected.first() == Some(&policy.algorithm.hash(&data));
        Some(DifferingBlocks {
            source,
            matching: if data.is_empty() { vec![] } else { vec![same] },
            hash: if same { payload_hash(&[]) } else { hash },
            data: if same { Vec::new() } else { data },
        })
    };
    let answers: Vec<_> = reads.iter().map(&mut answer).collect();
    let mut answered = answers.iter().map(Option::is_some);
    reads.retain(|_| answered.next() != Some(true));
    #[cfg(debug_assertions)]
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_LISTED_CONTENTS",
        format_args!("used {} of {}", answers.len() - reads.len(), answers.len()),
    );
    if reads.len() == answers.len() {
        return Vec::new();
    }
    answers
}
