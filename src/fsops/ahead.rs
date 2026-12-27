//! What the sender expects to send next, along with `PrepareDestination`.
//!
//! An upload that changes a few files would first learn what is there, then make
//! new directories, send the contents, and at last set the times of all those
//! directories. Where it replaces only what differs in size or time, it knows
//! what it will have to send, and so sends that along (`SentAhead`). Nothing of
//! it is done unless the lookups show that the sender would ask for exactly that:
//!
//! - If directories are missing, they are made with the requests that the sender
//!   would make (`making`). So is a root which this has just created.
//! - A file is written only if nothing is at its place, or a regular file that
//!   differs in size or time, and in contents. It is written just as with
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

use super::*;
use crate::proto::{DirectoryAhead, DoneAhead, FileAhead, FoundEntries, SentAhead};

/// About what the entries that are listed for a copy that prunes take at most, so
/// that TCP sends them before it waits for an answer, and what one takes besides
/// its name.
const LISTED_BYTES: usize = 12 << 10;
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
    /// is more to it.
    pub(crate) fn making(&self, last: &[Last<'_>]) -> Option<(Vec<Op>, Vec<Op>)> {
        let (mut missing, mut changes) = (Vec::new(), Vec::new());
        for last in last.iter().filter(|last| last.is_new) {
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
                missing.push(Op::Mkdir {
                    path: path.clone(),
                    mode: last.meta.mode & bits,
                    condition: TargetCondition::Any,
                });
            }
            let mut flags = early_ownership(last.meta, last.flags, found);
            let mut mode = 0;
            if let Some(root) = found.filter(|_| has(flags::MODE)) {
                mode = private_root_mode(last.meta.mode, root);
                flags |= flags::MODE;
            }
            if flags != 0 {
                changes.push(early_change(path.clone(), mode, last.meta, flags, found));
            }
        }
        Some((missing, changes))
    }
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

impl FsOps {
    pub(super) fn do_ahead(
        &mut self,
        names: &PlannedNames,
        ahead: SentAhead,
        root: Option<&Entry>,
        selected: &SelectedDestination,
    ) -> Option<DoneAhead> {
        let filesystem = selected.filesystem.as_ref()?.as_ref()?;
        if !filesystem.takes_files_ahead() || names.files.len() != names.others.len() {
            return None;
        }
        if !ahead.goes_on.with(root) {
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
        let (mut making, mut changes) = directories.making(&last)?;
        #[cfg(debug_assertions)]
        let missing_directories = making.len();
        making.append(&mut changes);
        let there = last.iter().filter(|last| !last.is_new);
        let there: Vec<_> = there
            .map(|last| Some((directories.found[last.index].as_ref()?, last)))
            .collect::<Option<_>>()?;
        if there.iter().any(|(found, last)| changes_first(found, last)) {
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
        // If one fails, the sender asks for all of it again.
        if !making.is_empty() && self.apply(&making).iter().any(Result::is_err) {
            return Some(done);
        }
        done.made = true;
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
        let only_times = |(found, last): &(&Entry, &Last<'_>)| {
            needs_only_a_time(found, last, ahead.precise_mtime)
        };
        let searchable = |last: &Last<'_>| {
            last.flags & (flags::MODE | flags::RECEIVER_MODE) == 0 || last.meta.mode & 0o100 != 0
        };
        if ahead.finish
            && missing.is_empty()
            && there.iter().all(only_times)
            && last.iter().all(searchable)
        {
            if ahead.prunes {
                done.listed = match created {
                    Some(_) => Some(ListedAhead::Nothing),
                    None => self.list_ahead(names, &paths),
                };
            }
            if !ahead.prunes || matches!(done.listed, Some(ListedAhead::Nothing)) {
                done.directories = self.finish_ahead(&directories, &last);
            }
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

    /// What is in the copy's `directories` besides its `names`, if that is known
    /// without reading much.
    fn list_ahead(
        &mut self,
        names: &PlannedNames,
        directories: &[PathBytes],
    ) -> Option<ListedAhead> {
        // The sender reports what goes wrong as it scans them itself.
        if !self.holds_others(names, directories).ok()?? {
            return Some(ListedAhead::Nothing);
        }
        let all: HashSet<&[u8]> = directories.iter().map(Vec::as_slice).collect();
        let is_within = |path: &[u8]| {
            let parents = path.iter().rposition(|&byte| byte == b'/');
            let parent = parents.map_or(&b""[..], |at| &path[..at]);
            !path.is_empty() && all.contains(parent)
        };
        let mut left = LISTED_BYTES;
        let mut listed = Vec::new();
        for (index, path) in directories.iter().enumerate() {
            if is_within(path) {
                continue;
            }
            let roots = vec![(names.directories[index].clone(), None)];
            let batches = crate::scan::Batching::Normal;
            let mut scan = self.named_roots(roots, (&[], true), batches, false).ok()?;
            let mut found = Vec::new();
            let mut sink = |batch: Vec<Entry>| {
                let bytes = batch.iter().map(|it| {
                    it.path.len() + it.link.as_ref().map_or(0, Vec::len) + LISTED_ENTRY_BYTES
                });
                left = left.checked_sub(bytes.sum()).context("too many")?;
                found.extend(batch);
                Ok(())
            };
            let mut failed = false;
            let mut warn = |_| failed = true;
            scan.scan_next(&mut sink, None, &mut |_| Ok(()), &mut warn)
                .ok()?;
            if failed {
                return None;
            }
            listed.push((index as u32, found));
        }
        Some(ListedAhead::All(listed))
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
        let (mut all, mut unknown) = (0, false);
        for path in directories {
            let known = held.get(&path[..]).unwrap_or(&nothing);
            let directory = root.open_directory(&RelativePath::new(path)?)?;
            // More than that need not be read.
            let most = known.len().max(LISTED_BYTES / LISTED_ENTRY_BYTES);
            let listing = root.start_listing(&directory, most + 1)?;
            if !listing.is_finished() {
                return Ok(None);
            }
            let found = root.finish_listing(listing)?;
            all += found.len();
            unknown |= !found.iter().all(|entry| known.contains(&entry.name[..]));
        }
        let too_many = unknown && all > LISTED_BYTES / LISTED_ENTRY_BYTES;
        Ok((!too_many).then_some(unknown))
    }

    fn finish_ahead(
        &mut self,
        directories: &Directories<'_>,
        last: &[Last<'_>],
    ) -> Option<Vec<ApplyResult>> {
        let ops: Vec<_> = last
            .iter()
            .filter(|last| last.flags != 0)
            .map(|last| Op::SetMeta {
                path: directories.paths[last.index].clone(),
                meta: last.meta.clone(),
                flags: last.flags,
                condition: match &directories.found[last.index] {
                    Some(found) if !last.is_new => TargetCondition::Matches {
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
