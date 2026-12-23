//! The first lookups of an upload, sent along with preparing its destination.
//!
//! The planner looks a scanned batch up at the destination
//! (`Request::PlanBatch`), and can do so for the first one only once the
//! destination is prepared: a round trip each. What a small source holds can
//! be listed before that, so the request to prepare the destination names it,
//! and the receiver looks it up if there is something at the destination.
//!
//! The listing only guesses what the scan will find. The planner takes an
//! answer by its path, and a batch that is not covered entirely asks in its
//! turn, as it would have without this. As for the lookups of later batches
//! (`early_lookups`), answers count only as long as nothing was sent to the
//! destination that may have changed them.

use super::*;
use syq_rooted::rooted::{RelativePath, Root};
use syq_rooted::sys::{MODE_DIRECTORY, MODE_REGULAR, MODE_SYMLINK};

/// The most entries, within one batch of a scan, and bytes of destination
/// paths that are looked up together. A new destination has no use for them,
/// and paths that share their directories compress to a small part of this.
const ENTRIES: usize = 2048;
const PATH_BYTES: usize = 64 << 10;

/// The most directories that are listed, one after the other. Opening one
/// takes several microseconds, and all of them together must not take longer
/// than a short round trip.
const DIRECTORIES: usize = 128;

/// Where the copy of `source` to `base` puts each entry, each list sorted as a
/// scan reports it. None if there are too many, if not all can be listed at
/// once, or if there are special files and the copy takes those: only the
/// planner knows which of them the receiver can create.
pub(super) fn list(
    source: std::fs::File,
    base: &[u8],
    (links, specials): (bool, bool),
) -> Option<PlannedNames> {
    let filesystem = source.metadata().ok()?.dev();
    let root = Root::from_directory(source).ok()?;
    let most = ENTRIES.min(crate::scan::batch_entries());
    let mut names = PlannedNames::default();
    let mut room = PATH_BYTES.checked_sub(base.len())?;
    names.directories.push(base.to_vec());
    let mut unread = vec![Vec::new()];
    while let Some(path) = unread.pop() {
        let directory = root.open_directory(&RelativePath::new(&path).ok()?).ok()?;
        // Another one may be slow to answer.
        if directory.metadata().ok()?.dev() != filesystem {
            return None;
        }
        let left = most.checked_sub(names.directories.len() + names.others.len())?;
        let listing = root.start_listing(&directory, left + 1).ok()?;
        if !listing.is_finished() || listing.count() > left {
            return None;
        }
        for entry in root.finish_listing(listing).ok()? {
            let path = join(&path, &entry.name);
            let target = join(base, &path);
            room = room.checked_sub(target.len())?;
            // Nothing is said about what the copy leaves out.
            match entry.file_type? {
                MODE_DIRECTORY if names.directories.len() < DIRECTORIES => {
                    names.directories.push(target);
                    unread.push(path);
                }
                MODE_DIRECTORY => return None,
                MODE_REGULAR => names.others.push(target),
                MODE_SYMLINK if links => names.others.push(target),
                MODE_SYMLINK => {}
                _ if specials => return None,
                _ => {}
            }
        }
    }
    names.directories.sort_unstable();
    names.others.sort_unstable();
    Some(names)
}

/// Sorted paths and what was found at them, each for one batch to take.
struct Answers {
    paths: Vec<PathBytes>,
    found: Vec<Option<Option<Entry>>>,
    /// Batches come in the same order, so this is usually the next one.
    next: usize,
}

impl Answers {
    fn new(paths: Vec<PathBytes>, found: Vec<Option<Entry>>) -> Option<Self> {
        (paths.len() == found.len()).then(|| Self {
            paths,
            found: found.into_iter().map(Some).collect(),
            next: 0,
        })
    }

    fn take(&mut self, paths: &[PathBytes]) -> Option<Vec<Option<Entry>>> {
        let take = |path| {
            let at = match self.paths.get(self.next) {
                Some(next) if next == path => self.next,
                _ => self.paths.binary_search(path).ok()?,
            };
            self.next = at + 1;
            self.found[at].take()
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
    /// are there.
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
        let found_others = match &mut foreseen.others {
            // A preview asks for all of them as directories.
            _ if self.opts.dry_run => {
                found.extend(foreseen.directories.take(&others)?);
                None
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_listed_as_the_copy_places_it() {
        let source = crate::test_support::tempdir().unwrap();
        let at = |name: &str| source.path().join(name);
        std::fs::create_dir_all(at("a/b")).unwrap();
        for file in ["one", "a/two", "a/b/three"] {
            std::fs::write(at(file), b"").unwrap();
        }
        std::os::unix::fs::symlink("one", at("link")).unwrap();
        let listed = |base: &str, links, specials| {
            let source = std::fs::File::open(source.path()).unwrap();
            let names = list(source, base.as_bytes(), (links, specials))?;
            let text = |paths: Vec<PathBytes>| {
                let paths = paths
                    .into_iter()
                    .map(|path| String::from_utf8(path).unwrap());
                paths.collect::<Vec<_>>().join(" ")
            };
            Some((text(names.directories), text(names.others)))
        };
        // A base can end with the separator, or be the directory itself.
        for (base, before) in [("/to/dst", "/to/dst/"), ("/", "/"), ("", "")] {
            let under = |names: &str| {
                let names = names.split(' ').map(|name| format!("{before}{name}"));
                names.collect::<Vec<_>>().join(" ")
            };
            let directories = format!("{base} {}", under("a a/b"));
            assert_eq!(
                listed(base, true, true),
                Some((directories.clone(), under("a/b/three a/two link one")))
            );
            assert_eq!(
                listed(base, false, true),
                Some((directories, under("a/b/three a/two one")))
            );
        }
        // Whether a special file is copied is for the planner to say.
        let _socket = std::os::unix::net::UnixListener::bind(at("socket")).unwrap();
        assert!(listed("/to", true, true).is_none());
        assert!(listed("/to", true, false).unwrap().1.ends_with("/to/one"));

        // As many as may be asked about, and one more.
        let fits = || listed("/to", true, false).is_some();
        for index in 8..=ENTRIES {
            std::fs::write(at(&format!("a/b/{index}")), b"").unwrap();
        }
        assert!(fits());
        std::fs::write(at("last"), b"").unwrap();
        assert!(!fits());
        for index in 8..=ENTRIES {
            std::fs::remove_file(at(&format!("a/b/{index}"))).unwrap();
        }
        // The same for directories.
        for index in 3..DIRECTORIES {
            std::fs::create_dir(at(&format!("a/{index}"))).unwrap();
        }
        assert!(fits());
        std::fs::create_dir(at("a/last")).unwrap();
        assert!(!fits());
        std::fs::remove_dir(at("a/last")).unwrap();
        // And fewer with long names.
        for index in 0..PATH_BYTES / 200 {
            std::fs::write(at(&format!("{index:0200}")), b"").unwrap();
        }
        assert!(!fits());
    }
}
