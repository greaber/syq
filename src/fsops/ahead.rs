//! What the sender expects to send next, along with `PrepareDestination`.
//!
//! An upload that changes a few files would first learn what is there, then make
//! new directories, send the contents, and at last set the times of all those
//! directories. If a simple rule says which files it replaces (`ReplaceRule`), it
//! can send those along that it will probably have to (`SentAhead`). Nothing of
//! it is done unless the lookups show that the sender would ask for exactly that:
//!
//! - If directories are missing, they are made with the requests that the sender
//!   would make (`making`). So is a root which this has just created.
//! - A file is written only if nothing is at its place, or a regular file that the
//!   rule replaces and that has other contents. It is written just as with
//!   `PutSmallBatch`.
//! - None is written if the sender would first change the mode or group of a
//!   directory that was there, so that nobody can reach the contents who may not.
//! - Nothing is deleted. But if nothing else is left to do, the receiver looks
//!   whether there is anything to delete (`prunes`).
//! - Directories get their final metadata only if every file of the copy then
//!   looks like its source, if there is nothing to delete, and if none that was
//!   there needs more than its time: the sender can have more to do in it before
//!   others may reach it. Nor do they if one of them then hides what is in it from
//!   its owner, as the sender changes that after those within.
//!
//! The reply holds what the lookups found before that, and what was done. The
//! sender plans with the first, and takes the second for the replies to what it
//! would send. Whatever was not done, or failed, it requests as usual.

use super::arriving::{Arriving, Patience};
use super::*;
use crate::proto::{
    DirectoryAhead, DoneAhead, FileAhead, FilesArriving, FoundEntries, ListedEntries, NamesAhead,
    SentAhead, TargetAhead,
};

/// About what the entries that are listed for a copy that prunes take at most, and
/// what one takes besides its name. The sender would ask for the same otherwise, so
/// this only limits what is read in vain because it is too much.
const LISTED_BYTES: usize = 128 << 10;
const LISTED_ENTRY_BYTES: usize = 40;

/// The directories of a copy, before anything was done ahead.
pub(crate) struct Directories<'a> {
    pub paths: &'a [PathBytes],
    /// The one that the copy writes into, which can be one of them.
    pub root: &'a [u8],
    /// Whether the copy has just created that, as `NewDestinationDirectory`.
    pub created: bool,
    pub found: Vec<Option<Entry>>,
    /// What is known of the root.
    within: Option<&'a Entry>,
}

impl<'a> Directories<'a> {
    /// `entry` is that of the root. Without `found`, nothing else is there. None
    /// if that is about other directories.
    pub(crate) fn new(
        paths: &'a [PathBytes],
        (root, created, entry): (&'a [u8], bool, Option<&'a Entry>),
        found: Option<&FoundEntries>,
    ) -> Option<Self> {
        let found = match found {
            Some(found) => found.directories.clone(),
            None => paths
                .iter()
                .map(|path| entry.filter(|_| path == root).cloned())
                .collect(),
        };
        (found.len() == paths.len()).then_some(Self {
            paths,
            root,
            created,
            found,
            within: entry,
        })
    }

    /// Whether none of those that were there can be another one as well, as one can
    /// that is mounted in several places (`planner::independent`).
    fn are_apart(&self) -> bool {
        let mut known = HashSet::new();
        let mut is_another = |it: &Entry| known.insert((it.dev, it.ino));
        let within = self.within.is_none_or(&mut is_another);
        let mut found = self.found.iter().flatten();
        within
            && found.all(|it| {
                let is_beside = self.within.is_some_and(|within| within.dev == it.dev);
                is_another(it) && is_beside && it.mode & 0o100 != 0
            })
    }

    /// Whether the copy creates this one.
    fn is_new(&self, index: usize) -> bool {
        self.found[index].is_none() || self.created && self.paths[index] == self.root
    }

    /// What `ahead` says for how these are. None if it does not tell about a new
    /// one.
    pub(crate) fn last<'b>(&self, ahead: &'b [DirectoryAhead]) -> Option<Vec<Last<'b>>> {
        let mut last = Vec::new();
        for DirectoryAhead {
            index,
            meta,
            there,
            new,
        } in ahead
        {
            let index = *index as usize;
            if index >= self.paths.len() {
                return None;
            }
            let is_new = self.is_new(index);
            let flags = if is_new { new } else { there };
            last.extend(flags.map(|flags| Last {
                index,
                meta,
                flags,
                is_new,
            }));
        }
        let known = last.iter().filter(|last| last.is_new).count();
        let new = (0..self.paths.len()).filter(|&index| self.is_new(index));
        (known == new.count()).then_some(last)
    }

    /// What the sender would request before it copies something to the new ones
    /// (`Planner::create_directories`): to make those that are missing, and
    /// changes of these and of a root that is private until then. None if there
    /// is more to it, or if there is a target that must be new (`SentAhead`).
    pub(crate) fn making(&self, last: &[Last<'_>], new_target: bool) -> Option<Making> {
        let mut making = Making::default();
        if new_target && self.found.first()?.is_some() {
            return None;
        }
        for last in last.iter().filter(|last| last.is_new) {
            let is_target = new_target && last.index == 0;
            // One that takes a mode from its creation gets that in two steps.
            let has = |flag| last.flags & flag != 0;
            let found = self.found[last.index].as_ref();
            if has(flags::RECEIVER_MODE)
                || found.is_some() && has(flags::GROUP) && !has(flags::MODE)
                || crate::fsops::has_acl(last.meta.inode_metadata.as_deref())
            {
                return None;
            }
            let path = &self.paths[last.index];
            if found.is_none() {
                let bits = if has(flags::MODE) { 0o7777 } else { 0o777 };
                let (missing, condition) = match is_target {
                    true => (&mut making.target, TargetCondition::Absent),
                    false => (&mut making.missing, TargetCondition::Any),
                };
                missing.push(Op::Mkdir {
                    path: path.clone(),
                    mode: last.meta.mode & bits,
                    condition,
                });
            }
            let mut flags = early_ownership(last.meta, last.flags, found);
            let mut mode = 0;
            if let Some(root) = found.filter(|_| has(flags::MODE)) {
                mode = private_root_mode(last.meta.mode, root);
                flags |= flags::MODE;
            }
            if flags != 0 {
                let changes = match is_target {
                    true => &mut making.target,
                    false => &mut making.changes,
                };
                changes.push(early_change(path.clone(), mode, last.meta, flags, found));
            }
        }
        Some(making)
    }
}

/// Requests that make the directories of a copy.
#[derive(Debug, Default)]
pub(crate) struct Making {
    /// Create a target that must be new, and change it. These come first.
    pub target: Vec<Op>,
    pub missing: Vec<Op>,
    pub changes: Vec<Op>,
}

/// The final metadata of one of the directories.
pub(crate) struct Last<'a> {
    pub index: usize,
    pub meta: &'a Meta,
    pub flags: u8,
    /// Whether the copy creates it.
    pub is_new: bool,
}

/// What a directory gets of its final owner and group before anything is
/// created in it, if it is new or has been `found`.
pub(crate) fn early_ownership(last: &Meta, flags: u8, found: Option<&Entry>) -> u8 {
    // A new directory's starting group is unknown here; an existing one needs a
    // change only if its group differs.
    if flags & flags::GROUP == 0 || found.is_some_and(|found| found.gid == last.gid) {
        return 0;
    }
    let mut early = flags & (flags::GROUP | flags::REQUIRE_GROUP);
    // Ownership changes in one call, so move the owner along.
    if found.is_none_or(|found| found.uid != last.uid) {
        early |= flags & (flags::OWNER | flags::REQUIRE_OWNER);
    }
    early
}

/// The mode that a root created private gets before its contents, if its final
/// one is `last`. It keeps the setgid bit it inherited until its own
/// subdirectories have inherited it too.
pub(crate) fn private_root_mode(last: u32, found: &Entry) -> u32 {
    (last & 0o777) | 0o700 | (found.mode & 0o2000)
}

/// The request for such a change.
pub(crate) fn early_change(
    path: PathBytes,
    mode: u32,
    last: &Meta,
    flags: u8,
    found: Option<&Entry>,
) -> Op {
    Op::SetMeta {
        path,
        meta: Meta {
            mode,
            uid: last.uid,
            gid: last.gid,
            mtime: 0,
            mtime_nsec: 0,
            inode_metadata: None,
        },
        flags,
        condition: found.map_or(TargetCondition::Any, |found| TargetCondition::Matches {
            dev: found.dev,
            ino: found.ino,
        }),
        directory: true,
    }
}

/// What comes over a connection of its own.
struct Arrivals<'a> {
    what: &'a FilesArriving,
    from: Arc<Arriving>,
    began: std::time::Instant,
    patience: Patience,
}

impl<'a> Arrivals<'a> {
    fn new(what: &'a FilesArriving, from: Arc<Arriving>) -> Self {
        Self {
            what,
            from,
            began: std::time::Instant::now(),
            patience: Patience::of(what),
        }
    }

    fn names(&self, ops: &FsOps) -> Option<(Box<NamesAhead>, crate::wire_budget::Hold)> {
        let is_over = || ops.is_ending();
        self.from.names(self.began, self.patience, &is_over)
    }

    fn next(&self, ops: &FsOps) -> Option<Vec<(Vec<FileAhead>, crate::wire_budget::Hold)>> {
        let is_over = || ops.is_ending();
        self.from.next(self.began, self.patience, &is_over)
    }
}

impl FsOps {
    /// Whether the connection that asks is gone, or this process is about to end.
    fn is_ending(&self) -> bool {
        // Its removals end with it, too.
        let removals = self.deletions.as_ref();
        removals.is_some_and(crate::deletion::Batch::is_stopped)
    }

    /// The names that come another way than the request does to which `ahead` belongs, with
    /// what they take of this connection's memory. None if they do not come.
    pub(super) fn names_ahead(
        &mut self,
        ahead: &mut SentAhead,
    ) -> Option<(PlannedNames, crate::wire_budget::Hold)> {
        let what = ahead.arriving.filter(|what| what.names)?;
        // If they do not come, there is no use in waiting for the files.
        let from = self.arriving.take()?;
        let (told, hold) = Arrivals::new(&what, from.clone()).names(self)?;
        self.arriving = Some(from);
        ahead.directories = told.directories;
        Some((told.names, hold))
    }

    pub(super) fn do_ahead(
        &mut self,
        names: &PlannedNames,
        ahead: SentAhead,
        root: Option<&Entry>,
        selected: &SelectedDestination,
    ) -> Option<DoneAhead> {
        #[cfg(debug_assertions)]
        let _ = record_test_event(
            "SYQ_TEST_CONTENTS_AHEAD",
            format_args!(
                "{}",
                ahead.files.iter().map(|it| it.data.len()).sum::<usize>()
            ),
        );
        let filesystem = selected.filesystem.as_ref()?.as_ref()?;
        if !filesystem.takes_files_ahead() || !ahead.goes_on.with(root) {
            return None;
        }
        let arriving = ahead.arriving.as_ref().zip(self.arriving.take());
        let arriving = arriving.map(|(what, from)| Arrivals::new(what, from));
        if names.sources.len() != names.others.len() {
            return None;
        }
        let created = match &selected.created {
            Some(Ok(created)) if created.created => Some(&created.entry),
            Some(_) => return None,
            None => None,
        };
        // The directory that the copy writes into.
        let within;
        let directory = match created {
            Some(created) => created,
            None if selected.is_root => root?,
            None => {
                selected.ticket.as_ref()?;
                within = self.prune_lookup(&[Vec::new()]).ok()?.pop()??;
                &within
            }
        };
        // As `plan_batch` requires it of the directories within: the sender
        // would first widen it.
        if directory.kind != Kind::Dir || directory.mode & 0o700 != 0o700 {
            return None;
        }
        let nothing: Vec<Option<Entry>>;
        let others = match &selected.found {
            Some(found) => found.others.as_ref()?,
            None if created.is_some() || selected.holds_nothing(root) => {
                nothing = vec![None; names.others.len()];
                &nothing
            }
            None => return None,
        };
        let paths = names.directories.iter();
        let paths: Vec<_> = paths
            .map(|path| self.destination_relative(path))
            .collect::<Result<_>>()
            .ok()?;
        let directory = (&b""[..], created.is_some(), Some(directory));
        let directories = Directories::new(&paths, directory, selected.found.as_ref())?;
        if ahead.several && !directories.are_apart() {
            return None;
        }
        let last = directories.last(&ahead.directories)?;
        let Making {
            target,
            missing: mut making,
            mut changes,
        } = directories.making(&last, ahead.new_target)?;
        #[cfg(debug_assertions)]
        let missing_directories = making.len() + usize::from(!target.is_empty());
        making.append(&mut changes);
        let there = last.iter().filter(|last| !last.is_new);
        let there: Vec<_> = there
            .map(|last| Some((directories.found[last.index].as_ref()?, last)))
            .collect::<Option<_>>()?;
        if there.iter().any(|(found, last)| changes_first(found, last)) {
            return None;
        }
        // Anything else in the place of a file is a conflict, or takes more.
        let in_the_way = |(source, found): (&LeafSource, &Option<Entry>)| {
            let found = found.as_ref().map(|found| found.kind);
            match source {
                LeafSource::File { .. } | LeafSource::Unchanged => {
                    found.is_some_and(|kind| kind != Kind::File)
                }
                LeafSource::Symlink => found == Some(Kind::Dir),
                // Something in that can stop the deletions.
                LeafSource::Nothing => ahead.prunes.is_some() && found == Some(Kind::Dir),
            }
        };
        // Nor may anything be there that is to stay (`SentAhead::only_where_free`).
        let taken = |(source, found): (&LeafSource, &Option<Entry>)| {
            *source != LeafSource::Nothing && found.is_some()
        };
        let mut places = names.sources.iter().zip(others);
        if places.clone().any(in_the_way) || ahead.only_where_free && places.any(taken) {
            return None;
        }
        let unchanged = names.sources.iter().zip(others);
        let unchanged = unchanged.filter(|(source, _)| **source == LeafSource::Unchanged);
        let unchanged = unchanged.map(|(_, found)| {
            // No file has that time.
            let found = found.as_ref();
            found.map_or((0, i64::MIN), |found| (found.size, found.mtime))
        });
        let unchanged = names.unchanged == Some(crate::proto::stamps(unchanged));
        // Only the sender knows where a symlink is to lead, and the fraction of a
        // second of an unchanged file. Should it replace one of these nevertheless,
        // it asks for the metadata again.
        let is_current = |index: usize| match (names.sources[index], &others[index]) {
            (LeafSource::Nothing, _) => true,
            (LeafSource::Unchanged, _) => unchanged,
            (source, Some(found)) => names.rule.keeps(source, found),
            (_, None) => false,
        };
        let mut missing: HashSet<usize> = (0..others.len()).filter(|&i| !is_current(i)).collect();
        let mut done = DoneAhead::default();
        if !target.is_empty() {
            #[cfg(debug_assertions)]
            let _ = test_race_barrier(
                "SYQ_TEST_NEW_TARGET_READY_FILE",
                "SYQ_TEST_NEW_TARGET_CONTINUE_FILE",
                "a new target that is about to be made",
            );
            // The sender would try a change that has failed again at the end.
            if self.apply(&target).first()?.is_err() {
                return Some(done);
            }
            match self.identity_ahead(&paths[0]) {
                Some(identity) => done.target = TargetAhead::Made(identity),
                None => {
                    done.target = TargetAhead::Lost;
                    return Some(done);
                }
            }
        }
        // If one fails, the sender asks for all of it again.
        if !making.is_empty() && self.apply(&making).iter().any(Result::is_err) {
            return Some(done);
        }
        done.made = true;
        let found = (&others[..], selected.found.as_ref());
        let copy = (ahead.copy_id, ahead.flags);
        let puts = self.puts_ahead(names, copy, ahead.files, found, &mut missing);
        self.publish_ahead(puts, &mut missing, &mut done);
        if let Some(arriving) = arriving {
            let found = (&others[..], selected.found.as_ref());
            let copy = (ahead.copy_id, ahead.flags);
            self.publish_arriving(names, arriving, copy, found, &mut missing, &mut done);
        }
        #[cfg(debug_assertions)]
        let _ = test_race_barrier(
            "SYQ_TEST_WROTE_AHEAD_READY_FILE",
            "SYQ_TEST_WROTE_AHEAD_CONTINUE_FILE",
            "files that were written ahead",
        );
        // Another program can have put something else in the place of a new target.
        let target = match done.target {
            TargetAhead::Made(identity) => Some(identity),
            _ => None,
        };
        let stayed = |ops: &mut Self| target.is_none() || ops.identity_ahead(&paths[0]) == target;
        if !stayed(self) {
            done.target = TargetAhead::Lost;
            return Some(done);
        }
        let only_times = |(found, last): &(&Entry, &Last<'_>)| {
            needs_only_a_time(found, last, names.rule.precise_mtime)
        };
        let searchable = |last: &Last<'_>| {
            last.flags & (flags::MODE | flags::RECEIVER_MODE) == 0 || last.meta.mode & 0o100 != 0
        };
        if ahead.finish
            && missing.is_empty()
            && there.iter().all(only_times)
            && last.iter().all(searchable)
        {
            if let Some(ignore) = &ahead.prunes {
                done.listed = self.list_ahead(names, &paths, ignore);
            }
            if ahead.prunes.is_none() || matches!(done.listed, Some(ListedAhead::Nothing)) {
                done.directories = self.finish_ahead(&directories, &last, target);
            }
        }
        // Otherwise the sender goes on, perhaps for long, and has to look at the end.
        if let (Some(identity), Some(_)) = (target, &done.directories) {
            done.target = match stayed(self) {
                true => TargetAhead::Stayed(identity),
                false => TargetAhead::Lost,
            };
        }
        #[cfg(debug_assertions)]
        let _ = record_test_event(
            "SYQ_TEST_SENT_AHEAD",
            format_args!(
                "{}wrote {}{}",
                match missing_directories {
                    0 => String::new(),
                    count => format!("made {count}, "),
                },
                done.files.len(),
                if done.directories.is_some() {
                    " and finished"
                } else {
                    ""
                }
            ),
        );
        Some(done)
    }

    /// What to ask for to publish those of `files` that are `missing` (`put_ahead`).
    fn puts_ahead(
        &mut self,
        names: &PlannedNames,
        copy: (CopyId, u8),
        files: Vec<FileAhead>,
        (others, found): (&[Option<Entry>], Option<&FoundEntries>),
        missing: &mut HashSet<usize>,
    ) -> Vec<(usize, SmallPut)> {
        let mut puts = Vec::new();
        for file in files {
            let index = file.index as usize;
            if !missing.contains(&index) {
                continue;
            }
            let known = found.and_then(|found| {
                let mut hashes = found.hashes.iter();
                hashes.find(|(place, _)| *place == file.index)
            });
            let found = (others[index].as_ref(), known.map(|(_, hashes)| hashes));
            match self.put_ahead(names, copy, file, found) {
                Some(Some(put)) => puts.push((index, put)),
                // The sender finds that too, and can still change its metadata.
                Some(None) => _ = missing.remove(&index),
                None => {}
            }
        }
        puts
    }

    fn publish_ahead(
        &mut self,
        puts: Vec<(usize, SmallPut)>,
        missing: &mut HashSet<usize>,
        done: &mut DoneAhead,
    ) {
        let (places, mut puts): (Vec<_>, Vec<_>) = puts.into_iter().unzip();
        for (index, result) in places.into_iter().zip(self.put_small_batch(&mut puts)) {
            if let Ok(identity) = result {
                missing.remove(&index);
                done.files.push((index as u32, identity));
            }
        }
    }

    /// Publish the files that come over a connection of their own as they arrive, until none
    /// is `missing`, no more come, or that takes too long.
    fn publish_arriving(
        &mut self,
        names: &PlannedNames,
        arriving: Arrivals<'_>,
        copy: (CopyId, u8),
        found: (&[Option<Entry>], Option<&FoundEntries>),
        missing: &mut HashSet<usize>,
        done: &mut DoneAhead,
    ) {
        let mut left = arriving.what.files as usize;
        let (others, _) = found;
        let is_compared =
            |index: usize, size| others[index].is_some() && size > arriving.what.compared_above;
        // What else is missing, such as a symlink, comes later in any case.
        let is_of_use = |index: &usize| match names.sources[*index] {
            LeafSource::File { size, .. } => !is_compared(*index, size),
            _ => false,
        };
        while left > 0 && missing.iter().any(is_of_use) {
            let Some(chunks) = arriving.next(self) else {
                break;
            };
            for (mut files, _hold) in chunks {
                left = left.saturating_sub(files.len());
                files.retain(|file| {
                    let (index, size) = (file.index as usize, file.data.len() as u64);
                    index < others.len() && !is_compared(index, size)
                });
                let puts = self.puts_ahead(names, copy, files, found, missing);
                self.publish_ahead(puts, missing, done);
            }
        }
    }

    /// What the sender would ask for to publish `file` where the lookup `found`
    /// this, whose hashes may be `known`: nothing if that has the same contents.
    /// None if it may have, as hashing it here would have taken too long
    /// (`hash_differing`), or if the sender has to do more about it.
    fn put_ahead(
        &mut self,
        names: &PlannedNames,
        (copy_id, flags): (CopyId, u8),
        file: FileAhead,
        (found, known): (Option<&Entry>, Option<&ExistingHashes>),
    ) -> Option<Option<SmallPut>> {
        let path = names.others.get(file.index as usize)?;
        let path = self.destination_relative(path).ok()?;
        let size = file.data.len() as u64;
        let (condition, scanned) = match found {
            None => (TargetCondition::Absent, ScannedDestination::Absent),
            Some(found) => (
                TargetCondition::Matches {
                    dev: found.dev,
                    ino: found.ino,
                },
                ScannedDestination::File(found.mode & 0o7777),
            ),
        };
        if let Some(found) = found {
            let compares = match names.hashing {
                // The sender compares the blocks of a larger one.
                Some(hashing) if size > hashing.block => return None,
                Some(_) => found.size == size,
                None if !names.rule.trusts_time => return None,
                None => false,
            };
            if compares {
                // The sender tells of partial files that others have left.
                let known = known.filter(|known| !known.partials)?;
                let there = known.hashes.first()?;
                if *there == self.hash_policy.algorithm.hash(&file.data) {
                    return Some(None);
                }
            }
            if names.rule.in_place {
                return None;
            }
        }
        Some(Some(SmallPut {
            path,
            copy_id,
            data: file.data,
            hash: file.hash,
            meta: file.meta,
            flags,
            inplace: names.rule.new_in_place && found.is_none(),
            condition,
            replaces: found.is_some(),
            scanned,
            clone_of: None,
            expected_hash: None,
        }))
    }

    /// What is in the copy's `directories` besides its `names`, if that is known
    /// without reading much.
    fn list_ahead(
        &mut self,
        names: &PlannedNames,
        directories: &[PathBytes],
        ignore: &[String],
    ) -> Option<ListedAhead> {
        // The sender reports what goes wrong as it scans them itself.
        if !self.holds_others(names, directories).ok()?? {
            return Some(ListedAhead::Nothing);
        }
        let is_within = |path: &[u8], directories: &HashSet<&[u8]>| {
            let parents = path.iter().rposition(|&byte| byte == b'/');
            let parent = parents.map_or(&b""[..], |at| &path[..at]);
            !path.is_empty() && directories.contains(parent)
        };
        let all: HashSet<_> = directories.iter().map(Vec::as_slice).collect();
        let own_directories: HashSet<_> = names.directories.iter().map(Vec::as_slice).collect();
        // What the copy has there itself is all there by now, but on some file systems
        // with another spelling, which the sender has to see.
        let own = names.others.iter().zip(&names.sources);
        let own = own.filter(|(path, source)| {
            // Beside the directories, there can be files that are sources themselves.
            **source != LeafSource::Nothing && is_within(path, &own_directories)
        });
        let mut own: HashSet<&[u8]> = own.map(|(path, _)| &path[..]).collect();
        let mut left = LISTED_BYTES;
        let mut listed = Vec::new();
        for (index, path) in directories.iter().enumerate() {
            if is_within(path, &all) {
                continue;
            }
            let roots = vec![(names.directories[index].clone(), None)];
            let batches = crate::scan::Batching::Normal;
            let mut scan = self
                .named_roots(roots, (ignore, true), batches, false)
                .ok()?;
            let mut found = ListedEntries::default();
            let left = std::cell::RefCell::new(&mut left);
            let take = |bytes: usize| -> Result<()> {
                let mut left = left.borrow_mut();
                **left = left.checked_sub(bytes).context("too many")?;
                Ok(())
            };
            let root = &names.directories[index];
            let mut sink = |mut batch: Vec<Entry>| {
                batch.retain(|it| {
                    let path = join(root, &it.path);
                    it.kind == Kind::Dir || !own.remove(&path[..])
                });
                let bytes = batch.iter().map(|it| {
                    it.path.len() + it.link.as_ref().map_or(0, Vec::len) + LISTED_ENTRY_BYTES
                });
                take(bytes.sum())?;
                found.entries.extend(batch);
                Ok(())
            };
            let ignored = &mut found.ignored;
            let mut ignored = |paths: Vec<PathBytes>| {
                take(paths.iter().map(|path| path.len() + 2).sum())?;
                ignored.extend(paths);
                Ok(())
            };
            let mut failed = false;
            let mut warn = |_| failed = true;
            scan.scan_next(&mut sink, None, &mut ignored, &mut warn)
                .ok()?;
            if failed {
                return None;
            }
            listed.push((index as u32, found));
        }
        if !own.is_empty() {
            return None;
        }
        // What the patterns leave out stays.
        let is_own = |(index, found): &(u32, ListedEntries)| {
            let root = &names.directories[*index as usize];
            let mut entries = found.entries.iter();
            entries.all(|it| own_directories.contains(&join(root, &it.path)[..]))
        };
        Some(match listed.iter().all(is_own) {
            true => ListedAhead::Nothing,
            false => ListedAhead::Others(listed),
        })
    }

    /// Whether anything is in the copy's `directories` besides its `names`. None if
    /// they hold so much that their entries need not be looked at.
    fn holds_others(
        &self,
        names: &PlannedNames,
        directories: &[PathBytes],
    ) -> Result<Option<bool>> {
        let root = self.destination_root.as_ref().context("no destination")?;
        let others = names
            .others
            .iter()
            .map(|path| self.destination_relative(path));
        let others = others.collect::<Result<Vec<_>>>()?;
        let mut held: HashMap<&[u8], HashSet<&[u8]>> = HashMap::new();
        for path in directories
            .iter()
            .chain(&others)
            .filter(|path| !path.is_empty())
        {
            let at = path.iter().rposition(|&byte| byte == b'/');
            let (parent, name) =
                at.map_or((&b""[..], &path[..]), |at| (&path[..at], &path[at + 1..]));
            held.entry(parent).or_default().insert(name);
        }
        let nothing = HashSet::new();
        let most_listed = LISTED_BYTES / LISTED_ENTRY_BYTES;
        let (mut all, mut unknown) = (0, false);
        for path in directories {
            let known = held.get(&path[..]).unwrap_or(&nothing);
            let directory = root.open_directory(&RelativePath::new(path)?)?;
            // More than that need not be read.
            let most = known.len().max(most_listed);
            let listing = root.start_listing(&directory, most + 1)?;
            if !listing.is_finished() {
                return Ok(None);
            }
            let found = root.finish_listing(listing)?;
            all += found.len();
            unknown |= !found.iter().all(|entry| known.contains(&entry.name[..]));
            if unknown && all > most_listed {
                return Ok(None);
            }
        }
        Ok(Some(unknown))
    }

    /// The device and inode of the directory at `path`.
    fn identity_ahead(&mut self, path: &PathBytes) -> Option<(u64, u64)> {
        let found = self.prune_lookup(std::slice::from_ref(path)).ok()?;
        let directory = found.first()?.as_ref();
        let directory = directory.filter(|found| found.kind == Kind::Dir)?;
        Some((directory.dev, directory.ino))
    }

    /// Give the directories their last metadata. `target` is the identity of the first
    /// one, if that had to be new.
    fn finish_ahead(
        &mut self,
        directories: &Directories<'_>,
        last: &[Last<'_>],
        target: Option<(u64, u64)>,
    ) -> Option<Vec<ApplyResult>> {
        let ops: Vec<_> = last
            .iter()
            .filter(|last| last.flags != 0)
            .map(|last| Op::SetMeta {
                path: directories.paths[last.index].clone(),
                meta: last.meta.clone(),
                flags: last.flags,
                condition: match (&directories.found[last.index], target) {
                    (_, Some((dev, ino))) if last.index == 0 => {
                        TargetCondition::Matches { dev, ino }
                    }
                    (Some(found), _) if !last.is_new => TargetCondition::Matches {
                        dev: found.dev,
                        ino: found.ino,
                    },
                    _ => TargetCondition::Any,
                },
                directory: true,
            })
            .collect();
        if ops.is_empty() {
            return None;
        }
        #[cfg(target_os = "macos")]
        self.clone_staging.flush().ok()?;
        Some(self.apply(&ops))
    }
}

impl DestinationFilesystemInfo {
    /// Whether files that go there are sent ahead. Several workers write faster
    /// where each file takes a while. Rounded times are for the sender to
    /// compare. And what was found has to be known again.
    pub(crate) fn takes_files_ahead(&self) -> bool {
        let rounds = |it: &FilesystemHint| kind_has_two_second_mtimes(&it.kind);
        !self.network && self.inode_numbers_trusted && !self.filesystem.as_ref().is_some_and(rounds)
    }
}

/// Whether the sender would change the mode or group of the directory that was
/// `found` before it copies something there (`early_directory_metadata`).
fn changes_first(found: &Entry, last: &Last<'_>) -> bool {
    let narrows = last.flags & flags::MODE != 0 && found.mode & 0o077 & !last.meta.mode != 0;
    let regroups = last.flags & flags::GROUP != 0
        && found.gid != last.meta.gid
        && (last.flags & flags::REQUIRE_GROUP != 0 || may_set_group(last.meta.gid));
    narrows || regroups
}

/// Whether the final metadata of the directory that was `found` changes at most
/// its time, unless that is one which the sender leaves as it is, as it only has
/// fewer digits (`final_directory_metadata`). `changes_first` has looked at the
/// group.
fn needs_only_a_time(found: &Entry, last: &Last<'_>, precise: bool) -> bool {
    let has = |flag| last.flags & flag != 0;
    let mode = has(flags::MODE) && (found.mode ^ last.meta.mode) & 0o7777 != 0;
    let owner = has(flags::OWNER)
        && found.uid != last.meta.uid
        && (has(flags::REQUIRE_OWNER) || is_superuser());
    let rounded = has(flags::TIMES)
        && precise
        && found.mtime == last.meta.mtime
        && found.mtime_nsec != last.meta.mtime_nsec
        && destination_fraction_matches(last.meta.mtime_nsec, found.mtime_nsec);
    !(mode || owner || rounded)
}

/// Whether this process may be able to give something of its own this group.
fn may_set_group(gid: u32) -> bool {
    // macOS does not list all groups.
    if crate::restricted::may_be_privileged() || cfg!(not(target_os = "linux")) {
        return true;
    }
    // SAFETY: without room, this only counts them.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let mut groups = vec![0; count.max(0) as usize];
    // SAFETY: the array has as much room as this says.
    let found = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    // SAFETY: this takes nothing and cannot fail.
    count < 0 || found != count || groups.contains(&gid) || gid == unsafe { libc::getegid() }
}
