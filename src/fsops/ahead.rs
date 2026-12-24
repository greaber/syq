//! What the sender expects to send next, along with `PrepareDestination`.
//!
//! An upload that changes a few files would first learn what is there, then
//! send their contents, and at last set the times of their directories. Where it
//! has replaced only what differs in size or time before, it knows what it will
//! have to send, and so sends that along (`SentAhead`). Nothing of it is done
//! unless the lookups show that the sender would ask for exactly that:
//!
//! - A file is written only if nothing is at its place, or a regular file that
//!   differs in size or time, and in contents. It is written just as with
//!   `PutSmallBatch`.
//! - None is written if the sender would first change the mode or group of a
//!   directory, so that nobody can reach the contents who may not.
//! - A directory gets its final time only if every file of the copy then looks
//!   like its source, and if no directory needs more than that: the sender can
//!   have more to do in it before others may reach it.
//!
//! The reply holds what the lookups found before that, and what was done. The
//! sender plans with the first, and takes the second for the replies to what it
//! would send. Whatever was not done, or failed, it requests as usual.

use super::*;
use crate::proto::{DirectoryAhead, DoneAhead, FileAhead, SentAhead};

impl FsOps {
    pub(super) fn do_ahead(
        &mut self,
        names: &PlannedNames,
        ahead: SentAhead,
        root: Option<&Entry>,
        selected: &SelectedDestination,
    ) -> Option<DoneAhead> {
        let filesystem = selected.filesystem.as_ref()?.as_ref()?;
        if !selected.is_root
            || !filesystem.takes_files_ahead()
            || names.files.len() != names.others.len()
        {
            return None;
        }
        // As `plan_batch` requires it of the directories within: the sender
        // would first widen it.
        let is_closed = |it: &Entry| it.kind == Kind::Dir && it.mode & 0o700 != 0o700;
        if root.is_some_and(is_closed) {
            return None;
        }
        let created = match &selected.created {
            Some(Ok(created)) if created.created => Some(&created.entry),
            Some(_) => return None,
            None => None,
        };
        let nothing: Vec<Option<Entry>>;
        let (directories, others) = match &selected.found {
            Some(found) => (found.directories.clone(), found.others.as_ref()?),
            // Only the root itself is there, and is empty.
            None if created.is_some() || filesystem.empty == Some(true) => {
                let [only] = names.directories.as_slice() else {
                    return None;
                };
                if !self.destination_relative(only).ok()?.is_empty() {
                    return None;
                }
                let root = created.or(root).filter(|root| root.kind == Kind::Dir)?;
                nothing = vec![None; names.others.len()];
                (vec![Some(root.clone())], &nothing)
            }
            None => return None,
        };
        let directories: Vec<_> = ahead
            .directories
            .into_iter()
            .filter(|last| last.created == created.is_some())
            .map(|last| Some((directories.get(last.index as usize)?.clone()?, last)))
            .collect::<Option<_>>()?;
        if directories
            .iter()
            .any(|(found, last)| changes_first(found, last))
        {
            return None;
        }
        // Anything else in the place of a file is a conflict, or takes more.
        let in_the_way = |(source, found): (&Option<_>, &Option<Entry>)| {
            let found = found.as_ref().map(|found| found.kind);
            match source {
                Some(_) => found.is_some_and(|kind| kind != Kind::File),
                None => found == Some(Kind::Dir),
            }
        };
        if names.files.iter().zip(others).any(in_the_way) {
            return None;
        }
        let is_current = |index: usize| {
            let Some(found) = &others[index] else {
                return false;
            };
            // Only the sender knows where a symlink is to lead. Should it be
            // replaced, the sender asks for the metadata again.
            let Some((size, mtime, nsec)) = names.files[index] else {
                return found.kind == Kind::Symlink;
            };
            found.size == size
                && found.mtime == mtime
                && (!ahead.precise_mtime || destination_fraction_matches(nsec, found.mtime_nsec))
        };
        let mut missing: HashSet<usize> = (0..others.len()).filter(|&i| !is_current(i)).collect();
        let mut done = DoneAhead::default();
        let mut puts = Vec::new();
        for file in ahead.files {
            let index = file.index as usize;
            if !missing.contains(&index) {
                continue;
            }
            let known = selected.found.as_ref().and_then(|found| {
                let mut hashes = found.hashes.iter();
                hashes.find(|(place, _)| *place == file.index)
            });
            let found = (others[index].as_ref(), known.map(|(_, hashes)| hashes));
            if let Some(put) = self.put_ahead(names, (ahead.copy_id, ahead.flags), file, found) {
                puts.push((index, put));
            }
        }
        let (places, mut puts): (Vec<_>, Vec<_>) = puts.into_iter().unzip();
        for (index, result) in places.into_iter().zip(self.put_small_batch(&mut puts)) {
            if let Ok(identity) = result {
                missing.remove(&index);
                done.files.push((index as u32, identity));
            }
        }
        let only_times = |(found, last): &(Entry, DirectoryAhead)| {
            needs_only_a_time(found, last, ahead.precise_mtime)
        };
        if ahead.finish && missing.is_empty() && directories.iter().all(only_times) {
            done.directories = self.finish_ahead(names, &directories);
        }
        #[cfg(debug_assertions)]
        let _ = record_test_event(
            "SYQ_TEST_SENT_AHEAD",
            format_args!(
                "wrote {}{}",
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

    /// What the sender would ask for to publish `file` where the lookup `found`
    /// this, whose hashes may be `known`. None if it would not, as the file there
    /// has the same contents, or may have: hashing it here would have taken too
    /// long (`hash_differing`).
    fn put_ahead(
        &mut self,
        names: &PlannedNames,
        (copy_id, flags): (CopyId, u8),
        file: FileAhead,
        (found, known): (Option<&Entry>, Option<&ExistingHashes>),
    ) -> Option<SmallPut> {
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
        if let (Some(found), Some(hashing)) = (found, names.hashing) {
            // The sender compares the blocks of a larger one.
            if size > hashing.block {
                return None;
            }
            if found.size == size {
                let there = known?.hashes.first()?;
                if *there == self.hash_policy.algorithm.hash(&file.data) {
                    return None;
                }
            }
        }
        Some(SmallPut {
            path,
            copy_id,
            data: file.data,
            hash: file.hash,
            meta: file.meta,
            flags,
            inplace: false,
            condition,
            replaces: found.is_some(),
            scanned,
            clone_of: None,
            expected_hash: None,
        })
    }

    fn finish_ahead(
        &mut self,
        names: &PlannedNames,
        directories: &[(Entry, DirectoryAhead)],
    ) -> Option<Vec<ApplyResult>> {
        let ops: Vec<_> = directories
            .iter()
            .map(|(found, last)| {
                let path = names.directories.get(last.index as usize)?;
                Some(Op::SetMeta {
                    path: self.destination_relative(path).ok()?,
                    meta: last.meta.clone(),
                    flags: last.flags,
                    condition: match last.created {
                        true => TargetCondition::Any,
                        false => TargetCondition::Matches {
                            dev: found.dev,
                            ino: found.ino,
                        },
                    },
                    directory: true,
                })
            })
            .collect::<Option<_>>()?;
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
fn changes_first(found: &Entry, last: &DirectoryAhead) -> bool {
    if last.created {
        return last.flags & (flags::MODE | flags::RECEIVER_MODE | flags::GROUP) != 0;
    }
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
fn needs_only_a_time(found: &Entry, last: &DirectoryAhead, precise: bool) -> bool {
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
