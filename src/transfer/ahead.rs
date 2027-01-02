//! The sender's part of `fsops::ahead`: what goes along with the request that
//! prepares the destination of an upload, and what comes of it.
//!
//! An upload that was made before (`last_listing`) sends the files that have
//! changed since. One that was not probably goes to a new directory. Then it
//! sends all files if these are so few that the request takes no longer with
//! them, whatever is there. So does one that will have to send more later. Both
//! say what directories the receiver may have to make for them.
//!
//! The plan is made as if nothing had been sent, whenever the planner looks at
//! the destination (`Done::hide`). For a file that the receiver has published
//! already there is just nothing left to do (`Way::Ahead`), and the same goes
//! for directories that it has made (`Done::has_made`) and for their final
//! metadata (`Planner::applied_ahead`).

use super::*;
use crate::fsops::ahead::{Directories, Making};
use crate::proto::{
    ContentsAhead, DirectoryAhead, DoneAhead, FileAhead, FoundEntries, GoesOn, ListedAhead,
    ListedEntries, SentAhead, TargetAhead,
};
use std::collections::HashMap;

/// The most files that one worker would send over the control connection.
const FILES: usize = STARTUP_BATCH_FILES;
/// About what a file and a directory take besides contents and name.
const FILE_BYTES: usize = 64;
const DIRECTORY_BYTES: usize = 16;

/// What a copy may send along.
pub(super) struct Offer<'a> {
    pub opts: &'a Opts,
    /// The last change that the copy before has seen, if there was one.
    pub since: Option<last_listing::Time>,
    /// The most file data for that case.
    pub bytes: u64,
    /// The most that the request may take with file data, if that is limited.
    pub most: Option<u64>,
    /// The destination must be new, so all files are needed.
    pub is_new: bool,
    /// So must a directory with an exact name, which is the only source's.
    pub new_target: bool,
    /// The copy deletes what else is in its directories, but nothing that these
    /// patterns name.
    pub prunes: Option<&'a [String]>,
}

/// What `scan_ahead` has found.
pub(super) struct Chosen {
    files: Vec<ChosenFile>,
    wanted: ContentsAhead,
    directories: Vec<DirectoryAhead>,
    finish: bool,
    prunes: Option<Vec<String>>,
    new_target: bool,
}

struct ChosenFile {
    /// Its place among the names.
    index: u32,
    /// The source that it is in.
    source: usize,
    entry: Entry,
}

impl Offer<'_> {
    /// From the entries of the `names`' directories, and of the others with the
    /// source that each is in. The request has `taken` some bytes for these already, and
    /// has `room` for so many without a further round trip.
    pub(super) fn choose(
        &self,
        entries: &[&Entry],
        others: &[(usize, &Entry)],
        names: &PlannedNames,
        (taken, room): (usize, usize),
    ) -> Option<Chosen> {
        let mut directories = self.directories(entries);
        // If there are too many to say how each would be made, most are there, or
        // nothing can go along.
        if directories.len() * DIRECTORY_BYTES > room {
            if self.is_new {
                return None;
            }
            let is_source = |it: &DirectoryAhead| entries[it.index as usize].path.is_empty();
            for directory in directories.iter_mut().filter(|it| !is_source(it)) {
                directory.new = None;
            }
            directories.retain(|it| it.there.is_some() || it.new.is_some());
        }
        let finish = directories.len() * DIRECTORY_BYTES <= room;
        if !finish {
            // The receiver has to know these before it publishes a file.
            let first = flags::MODE | flags::RECEIVER_MODE | flags::GROUP;
            directories.retain(|directory| {
                directory.new.is_some() || directory.there.unwrap_or(0) & first != 0
            });
        }
        let room = room.checked_sub(directories.len() * DIRECTORY_BYTES)?;
        let largest = match self.opts.reuses_blocks() {
            true => small_compare::patch_block(self.opts),
            false => u64::MAX,
        };
        let files = others
            .iter()
            .enumerate()
            .filter(|(index, _)| matches!(names.sources[*index], LeafSource::File { .. }));
        // If only the contents tell which ones differ, others that have not changed
        // take another round trip, unless the receiver has all of them.
        let since = self.since.filter(|_| names.rule.trusts_time);
        let files: Vec<_> = files
            .filter(|(_, (_, entry))| since < Some((entry.ctime, entry.ctime_nsec)))
            .collect();
        // Blocks of a larger one are compared, and a syq sidecar gets a warning.
        let can_go = |(index, (_, entry)): &(usize, &(usize, &Entry))| {
            let name = split_name(&names.others[*index]).1;
            entry.size <= largest && !is_partial_name(OsStr::from_bytes(name))
        };
        // If this may be all that the copy sends, it can take as long as it would
        // later. If not, the others would have to wait for it. Without a copy
        // before, some of the files alone save nothing.
        let is_all = files.iter().all(can_go);
        // Those that are there may stay, or be changed in place, or stop the copy, and
        // then nothing goes ahead (`SentAhead::only_where_free`).
        let replaces =
            !names.rule.keeps_all && !names.rule.in_place && !self.opts.only_where_free();
        let (bytes, each) = match (since.is_some() && replaces || self.is_new, is_all) {
            (true, true) => (self.bytes, 0),
            (false, false) => (0, FILE_BYTES as u64),
            _ => (room.min(foreseen::SENT_BYTES) as u64, FILE_BYTES as u64),
        };
        // All of a request that has file data keeps to a bandwidth limit.
        let (bytes, each) = match self.most {
            Some(most) => {
                let patterns = self.prunes.map_or(0, crate::conn::patterns_size);
                let taken = taken + directories.len() * DIRECTORY_BYTES + patterns;
                (
                    bytes.min(most.saturating_sub(taken as u64)),
                    FILE_BYTES as u64,
                )
            }
            None => (bytes, each),
        };
        let mut chosen = Vec::new();
        let mut taken = 0u64;
        for (index, (source, entry)) in files.into_iter().filter(can_go) {
            taken = taken.saturating_add(entry.size + each);
            if taken > bytes || chosen.len() == FILES {
                // Workers send them, or some of them, after the plan.
                chosen.clear();
                break;
            }
            chosen.push(ChosenFile {
                index: index as u32,
                source: *source,
                entry: (*entry).clone(),
            });
        }
        Some(Chosen {
            files: chosen,
            wanted: ContentsAhead {
                bytes: bytes.min(u64::from(u32::MAX)) as u32,
                after_pause: 0,
                since: None,
                largest: u64::MAX,
                only_sources: false,
                one_link: false,
            },
            directories,
            finish,
            prunes: self.prunes.map(<[_]>::to_vec),
            new_target: self.new_target,
        })
    }

    /// The final metadata of the directories as the planner will ask for it, if
    /// they are there, and if they have to be made. If there was a copy before,
    /// only what has changed since can be new, and the sources themselves.
    fn directories(&self, entries: &[&Entry]) -> Vec<DirectoryAhead> {
        let of = |(index, entry): (usize, &&Entry)| {
            let last = |created| {
                planner::final_directory_metadata(self.opts, &entry.path, entry, None, created)
            };
            let (meta, there) = last(false);
            let is_kept = self.opts.preserve_existing_directory_metadata || there == 0;
            let is_new =
                entry.path.is_empty() || self.since < Some((entry.ctime, entry.ctime_nsec));
            // One that is made without owner access takes another mode.
            let new = Some(last(true)).filter(|(new, _)| is_new && *new == meta);
            DirectoryAhead {
                index: index as u32,
                meta,
                there: Some(there).filter(|_| !is_kept),
                new: new.map(|(_, flags)| flags),
            }
        };
        let all = entries.iter().enumerate().map(of);
        all.filter(|it| it.there.is_some() || it.new.is_some())
            .collect()
    }
}

impl Chosen {
    /// Read what goes along, and tell which files that was. None if there is nothing
    /// to send. An error if a source that is a file could not be read, as it may have
    /// gone away.
    pub(super) fn read(
        self,
        src: &mut dyn Conn,
        sources: &[RegisteredSourceRoot],
        opts: &Opts,
        goes_on: GoesOn,
    ) -> Result<Option<(SentAhead, SentFiles)>> {
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_READ_AHEAD_READY_FILE",
            "SYQ_TEST_READ_AHEAD_CONTINUE_FILE",
            "sources that are about to be read ahead",
        )?;
        let listed = self.files.iter();
        let listed: Vec<_> = listed
            .map(|file| (&sources[file.source].selection, &file.entry))
            .collect();
        let read = match listed.is_empty() {
            true => Vec::new(),
            // What fails here is reported when it is read in its turn.
            false => src.read_listed(&listed, &self.wanted).unwrap_or_default(),
        };
        let mut read = read.into_iter().peekable();
        let (mut files, mut sent) = (Vec::new(), Vec::new());
        for (place, ChosenFile { index, entry, .. }) in self.files.into_iter().enumerate() {
            // There can have been no time for it.
            let Some((_, block)) = read.next_if(|(read, _)| *read == place) else {
                continue;
            };
            let block = block.filter(|block| {
                block.data.len() as u64 == entry.size
                    && !opts.source_changed(&entry, block.source.as_ref())
            });
            let Some(block) = block else {
                ensure!(!entry.path.is_empty(), "a source was not read");
                continue;
            };
            let mut meta = opts.metadata_for(&entry.path, &entry);
            meta.mode = file_mode(opts, &entry.path, &entry);
            sent.push((index, entry.identity(), entry.size));
            files.push(FileAhead {
                index,
                data: block.data,
                hash: block.hash,
                meta,
            });
        }
        let makes = self.directories.iter().any(|it| it.new.is_some());
        let finishes = self.finish && (self.prunes.is_some() || !self.directories.is_empty());
        if files.is_empty() && !makes && !finishes {
            return Ok(None);
        }
        let ahead = SentAhead {
            copy_id: opts.copy_id,
            flags: publication_metadata_flags(opts.flags),
            files,
            directories: self.directories,
            finish: self.finish,
            prunes: self.prunes,
            several: sources.len() > 1,
            new_target: self.new_target,
            only_where_free: opts.only_where_free(),
            goes_on,
        };
        Ok(Some((ahead, sent)))
    }
}

/// The identity and size of each file that was `SentAhead`, by its place among the others.
pub(super) type SentFiles = Vec<(u32, FileIdentity, u64)>;

/// Its device, inode and change time.
type FileIdentity = (u64, u64, i64, u32);

/// What the sender remembers of what it has `SentAhead`.
pub(super) struct Told {
    pub directories: Vec<DirectoryAhead>,
    pub new_target: bool,
    pub files: SentFiles,
}

/// `ListedAhead`, by path.
#[derive(Debug)]
pub(super) enum Listed {
    Nothing,
    Others(HashMap<PathBytes, ListedEntries>, OwnNames),
}

/// The paths of the files and links that a copy has at the destination.
pub(super) type OwnNames = Vec<PathBytes>;

/// What the receiver has done already, by path.
#[derive(Default)]
pub(super) struct Done(std::sync::OnceLock<DoneByPath>);

/// Its source, and the inode that it got if the receiver was asked for it.
type DoneFile = (FileIdentity, Option<(u64, u64)>);

#[derive(Debug)]
struct DoneByPath {
    files: Mutex<HashMap<PathBytes, DoneFile>>,
    /// How many those were at first, and how much is in them.
    size: (usize, u64),
    /// The requests for the new directories. It has carried out those for a `target`
    /// that must be new if it has made that, and the others if they were `made`.
    making: Option<Making>,
    target: TargetAhead,
    made: bool,
    directories: HashMap<PathBytes, (Meta, u8, crate::proto::ApplyResult)>,
    /// What was at the place of each of these files, and the time of each
    /// directory that was there, which its files can have changed.
    files_before: HashMap<PathBytes, Option<Entry>>,
    times_before: HashMap<PathBytes, Option<(i64, u32)>>,
    /// What is in the directories of the sources, if the copy prunes.
    listed: Mutex<Option<Listed>>,
    /// How many requests the destination had been sent by then.
    sent: u64,
}

impl std::fmt::Debug for Done {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.get().fmt(f)
    }
}

impl Done {
    /// If the receiver `found` nothing at the names, there was at most an empty root.
    pub(super) fn keep(
        &self,
        names: &PlannedNames,
        directories: Directories<'_>,
        told: Told,
        done: DoneAhead,
        found: Option<&FoundEntries>,
        sent: u64,
    ) {
        let others = found.and_then(|found| found.others.as_ref());
        let files_before = done.files.iter().filter_map(|(index, _)| {
            let index = *index as usize;
            let before = others.and_then(|others| others.get(index)?.clone());
            Some((names.others.get(index)?.clone(), before))
        });
        let files_before = files_before.collect();
        let time = |(path, found): (&PathBytes, &Option<Entry>)| {
            let time = found.as_ref().map(|found| (found.mtime, found.mtime_nsec));
            (path.clone(), time)
        };
        // A root that was just created is looked at as it is.
        let is_there =
            |(path, _): &(&PathBytes, _)| !(directories.created && *path == directories.root);
        let before = directories.paths.iter().zip(&directories.found);
        let times_before = before.filter(is_there).map(time).collect();
        let sources = told.files.into_iter();
        let sources: HashMap<_, _> = sources.map(|(at, file, size)| (at, (file, size))).collect();
        let mut bytes = 0;
        let files = done.files.into_iter().filter_map(|(index, identity)| {
            let (source, size) = *sources.get(&index)?;
            bytes += size;
            Some((
                names.others.get(index as usize)?.clone(),
                (source, identity),
            ))
        });
        let files: HashMap<_, _> = files.collect();
        let last = directories.last(&told.directories).unwrap_or_default();
        let making = directories.making(&last, told.new_target);
        let last = last.into_iter().filter(|last| last.flags != 0);
        let finished = last
            .zip(done.directories.into_iter().flatten())
            .map(|(last, result)| {
                let path = directories.paths[last.index].clone();
                (path, (last.meta.clone(), last.flags, result))
            });
        let own = names.others.iter().zip(&names.sources);
        let own = own.filter(|(_, source)| **source != LeafSource::Nothing);
        let listed = done.listed.map(|listed| match listed {
            ListedAhead::Nothing => Listed::Nothing,
            ListedAhead::Others(others) => {
                let others = others.into_iter();
                let others = others.filter_map(|(index, found)| {
                    Some((directories.paths.get(index as usize)?.clone(), found))
                });
                Listed::Others(
                    others.collect(),
                    own.map(|(path, _)| path.clone()).collect(),
                )
            }
        });
        let _ = self.0.set(DoneByPath {
            size: (files.len(), bytes),
            files: Mutex::new(files),
            making,
            target: done.target,
            made: done.made,
            directories: finished.collect(),
            files_before,
            times_before,
            listed: Mutex::new(listed),
            sent,
        });
    }

    /// How many files the receiver has published already, and how much is in them.
    pub(super) fn size(&self) -> (usize, u64) {
        self.0.get().map_or((0, 0), |done| done.size)
    }

    /// Make what was `found` at `path` look as before all that.
    pub(super) fn hide(&self, path: &[u8], found: &mut LookedUp) {
        let Some(done) = self.0.get() else {
            return;
        };
        if let Some(before) = done.files_before.get(path) {
            *found = before.clone().into();
        }
        match done.times_before.get(path) {
            Some(None) => *found = LookedUp::Absent,
            Some(Some(time)) => {
                if let LookedUp::Found(found) = found {
                    (found.mtime, found.mtime_nsec) = *time;
                }
            }
            None => {}
        }
    }

    /// Whether the receiver has made these `missing` directories, and these
    /// `changes` of new ones.
    pub(super) fn has_made(&self, missing: &[Op], changes: &[Op]) -> bool {
        let done = self.0.get().filter(|done| done.made);
        let making = done.and_then(|done| done.making.as_ref());
        making.is_some_and(|making| making.missing == missing && making.changes == changes)
    }

    /// What has become of a target that must be new. If the receiver has made it, the
    /// same request, which these `ops` are, would fail.
    pub(super) fn made_target(&self, ops: &[Op]) -> TargetAhead {
        let Some(done) = self.0.get() else {
            return TargetAhead::NotMade;
        };
        debug_assert!(
            done.target == TargetAhead::NotMade
                || done.making.as_ref().is_some_and(|it| it.target == ops)
        );
        done.target
    }

    /// Whether the receiver has made a target that must be new, has done all of the copy
    /// and then found it still there, and nothing was `sent` to it since.
    pub(super) fn target_stayed(&self, sent: Option<u64>) -> bool {
        let done = self.0.get();
        done.is_some_and(|done| {
            matches!(done.target, TargetAhead::Stayed(_)) && sent == Some(done.sent)
        })
    }

    /// What is in the directories of the sources, if nothing was `sent` to the
    /// receiver since it has looked.
    pub(super) fn take_listed(&self, sent: Option<u64>) -> Option<Listed> {
        let done = self.0.get().filter(|done| sent == Some(done.sent))?;
        done.listed.lock().unwrap().take()
    }

    /// Whether the receiver has published this very `source` there already.
    pub(super) fn has(&self, dst: &[u8], source: &impl ScannedFile) -> bool {
        self.0.get().is_some_and(|done| {
            let files = done.files.lock().unwrap();
            let file = files.get(dst);
            file.is_some_and(|(sent, _)| *sent == source.identity())
        })
    }

    /// The same for the first attempt to copy it.
    pub(super) fn has_job(&self, job: &FileJobData) -> bool {
        self.0.get().is_some() && job.attempt == 0 && self.has(&job.dst(), &job.entry)
    }

    /// Take the inode that it got, if the receiver was asked for it.
    pub(super) fn take(&self, job: &WorkerJob) -> Option<Option<(u64, u64)>> {
        let mut files = self.0.get()?.files.lock().unwrap();
        let dst = job.dst();
        let (source, _) = files.get(&dst)?;
        if *source != job.entry.identity() {
            return None;
        }
        files.remove(&dst).map(|(_, inode)| inode)
    }

    /// Whether the receiver has given an existing directory this metadata.
    pub(super) fn has_given(&self, path: &[u8], meta: &Meta, flags: u8) -> bool {
        let done = self.0.get().and_then(|done| done.directories.get(path));
        done.is_some_and(|(done_meta, done_flags, result)| {
            done_meta == meta && *done_flags == flags && result.is_ok()
        })
    }

    /// What the receiver has changed of a directory already, as `flags`.
    pub(super) fn changed(&self, path: &[u8]) -> u8 {
        let done = self.0.get().and_then(|done| done.directories.get(path));
        match done {
            Some((.., Ok(crate::proto::Applied::Metadata(outcome)))) => outcome.changed,
            _ => 0,
        }
    }

    /// The reply to a request for just this metadata, if the receiver has given
    /// it to the directories, and nothing was `sent` to it since.
    pub(super) fn applied<'a>(
        &self,
        directories: impl ExactSizeIterator<Item = (&'a PathBytes, &'a Meta, u8)>,
        sent: Option<u64>,
    ) -> Option<Response> {
        let done = self.0.get()?;
        if done.directories.len() != directories.len() || sent != Some(done.sent) {
            return None;
        }
        let results = directories.map(|(path, meta, flags)| {
            let (done_meta, done_flags, result) = done.directories.get(path)?;
            (done_meta == meta && *done_flags == flags).then(|| result.clone())
        });
        Some(Response::Applied(results.collect::<Option<_>>()?))
    }
}
