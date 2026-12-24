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
//!   `PutSmallBatch`, and only over what the lookup found.
//! - A directory gets its final metadata only if every file of the copy then
//!   looks like its source.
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
        // Several workers write faster where each file takes a while. Rounded
        // times are for the sender to compare. And what was found has to be
        // known again.
        let kind = filesystem.filesystem.as_ref().map(|it| &it.kind);
        if !selected.is_root
            || filesystem.network
            || !filesystem.inode_numbers_trusted
            || kind.is_some_and(|kind| kind_has_two_second_mtimes(kind))
            || names.files.len() != names.others.len()
        {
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
            None if (created.is_some() || filesystem.empty == Some(true))
                && names.directories.len() == 1 =>
            {
                nothing = vec![None; names.others.len()];
                (vec![created.or(root).cloned()], &nothing)
            }
            None => return None,
        };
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
        if missing.is_empty() {
            done.directories =
                self.finish_ahead(names, ahead.directories, &directories, created.is_some());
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
    /// has the same contents.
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
                let read = ExistingRead {
                    path: path.clone(),
                    len: size,
                    condition,
                };
                let there = match known {
                    Some(known) => known.hashes.first().copied(),
                    None => {
                        let mut buffer = Vec::new();
                        let there = self.hash_existing(hashing.block, &read, &mut buffer, false);
                        there.ok()?.hashes.first().copied()
                    }
                };
                let ours = self.hash_policy.algorithm.hash(&file.data);
                if there.is_none_or(|there| there == ours) {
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
            expected_hash: None,
        })
    }

    fn finish_ahead(
        &mut self,
        names: &PlannedNames,
        directories: Vec<DirectoryAhead>,
        found: &[Option<Entry>],
        created: bool,
    ) -> Option<Vec<ApplyResult>> {
        let ops: Vec<_> = directories
            .into_iter()
            .filter(|directory| directory.created == created)
            .map(|directory| {
                let index = directory.index as usize;
                let there = found.get(index)?.as_ref()?;
                Some(Op::SetMeta {
                    path: self
                        .destination_relative(names.directories.get(index)?)
                        .ok()?,
                    meta: directory.meta,
                    flags: directory.flags,
                    condition: match created {
                        true => TargetCondition::Any,
                        false => TargetCondition::Matches {
                            dev: there.dev,
                            ino: there.ino,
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
