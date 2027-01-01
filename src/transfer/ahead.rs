//! The sender's part of `fsops::ahead`: what goes along with the request that
//! prepares the destination of an upload, and what comes of it.
//!
//! An upload that was made before (`last_listing`) sends the files that have
//! changed since. One that was not probably goes to a new directory. Then it
//! sends all files if these are so few that the request takes no longer with
//! them, whatever is there. So does one that will have to send more later. Both
//! say what directories the receiver may have to make for them.
//!
//! If the server is far away and has a UDP listener already (`conn::early_udp`), the files
//! come over that, and can be many more (`Feed`). The request itself takes no longer with
//! them then, and as much leaves in the first round trip as a copy's workers would send in
//! the third. Whatever is there already has come in vain, but no more than that: the answer to
//! the request comes before the sender may send more.
//!
//! The plan is made as if nothing had been sent, whenever the planner looks at
//! the destination (`Done::hide`). For a file that the receiver has published
//! already there is just nothing left to do (`Way::Ahead`), and the same goes
//! for directories that it has made (`Done::has_made`) and for their final
//! metadata (`Planner::applied_ahead`).

use super::*;
use crate::conn::early_udp::{FilesAhead, WayAhead};
use crate::fsops::ahead::{Directories, Making};
use crate::proto::{
    ContentsAhead, DirectoryAhead, DoneAhead, FileAhead, FilesArriving, FoundEntries, GoesOn,
    ListedAhead, ListedEntries, NamesAhead, SentAhead, TargetAhead,
};
use std::collections::HashMap;

/// The most files that one worker would send over the control connection.
const FILES: usize = STARTUP_BATCH_FILES;
/// About what a file and a directory take besides contents and name.
const FILE_BYTES: usize = 64;
const DIRECTORY_BYTES: usize = 16;

/// The most files and bytes that go over UDP. One connection brings them, and one thread at
/// each end reads and publishes them, in place of a copy's workers. With more than this, what
/// several do at once saves as much as the round trips.
const FILES_OVER_UDP: usize = foreseen::ENTRIES;
const BYTES_OVER_UDP: u64 = 8 << 20;
/// How long the files wait for the request, which has to pass through ssh. Over a slow line, it
/// would otherwise have to wait for many of them, perhaps in vain.
const AFTER_REQUEST: std::time::Duration = std::time::Duration::from_millis(1);
/// Nothing shows how far the copy is until the request is answered. So over a slow line, only as
/// many go ahead as leave within this time. Workers send the others. To change over to them
/// takes as long as the round trips that were saved, so this is not for many copies.
const SEND_FOR: std::time::Duration = std::time::Duration::from_secs(5);
/// How much of them goes together.
const CHUNK_FILES: usize = 32;
const CHUNK_BYTES: u64 = 128 << 10;

/// What a copy may send along.
pub(super) struct Offer<'a> {
    pub opts: &'a Opts,
    /// The last change that the copy before has seen, if there was one.
    pub since: Option<last_listing::Time>,
    /// The most file data for that case.
    pub bytes: u64,
    /// If the files can go over UDP, how long a round trip takes.
    pub over_udp: Option<std::time::Duration>,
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
    /// As in `FilesArriving`.
    compared_above: u64,
    wanted: ContentsAhead,
    directories: Vec<DirectoryAhead>,
    finish: bool,
    prunes: Option<Vec<String>>,
    new_target: bool,
    over_udp: bool,
    names: NamesGo,
}

/// Where the names of a copy are whose files go over UDP.
#[derive(Clone, Copy, Debug, PartialEq)]
enum NamesGo {
    InRequest,
    BeforeFiles,
    /// The request has room for them, if not for all that the files need. So the receiver can
    /// look them up even if nothing else comes.
    Both,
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
        let can_go_up_to = |largest| {
            move |(index, (_, entry)): &(usize, &(usize, &Entry))| {
                let name = split_name(&names.others[*index]).1;
                entry.size <= largest && !is_partial_name(OsStr::from_bytes(name))
            }
        };
        let can_go = can_go_up_to(largest);
        // If this may be all that the copy sends, it can take as long as it would
        // later. If not, the others would have to wait for it. Without a copy
        // before, some of the files alone save nothing.
        let is_all = files.iter().all(&can_go);
        // Those that are there may stay, or be changed in place, or stop the copy, and
        // then nothing goes ahead (`SentAhead::only_where_free`).
        let replaces =
            !names.rule.keeps_all && !names.rule.in_place && !self.opts.only_where_free();
        let (bytes, each) = match (since.is_some() && replaces || self.is_new, is_all) {
            (true, true) => (self.bytes, 0),
            (false, false) => (0, FILE_BYTES as u64),
            _ => (room.min(foreseen::SENT_BYTES) as u64, FILE_BYTES as u64),
        };
        let in_all = files
            .iter()
            .map(|(_, (_, entry))| entry.size + FILE_BYTES as u64);
        let in_all = in_all.fold(0, u64::saturating_add);
        // Without a copy before, there is probably nothing to compare with. Parts of an even
        // larger file can be there already.
        let most_resent = match since {
            None => largest.max(crate::fsops::RESUMABLE_PARTIAL_MIN - 1),
            Some(_) => largest,
        };
        let can_go_over_udp = can_go_up_to(most_resent.min(fast_file_size_limit(self.opts, None)));
        // What the request can take with it needs no other way.
        let over_udp = self.over_udp.is_some()
            && files.iter().all(&can_go_over_udp)
            && self.most.is_none()
            && in_all > room.min(foreseen::SENT_BYTES) as u64
            && in_all <= BYTES_OVER_UDP
            && files.len() <= FILES_OVER_UDP;
        let (bytes, each, most_files) = match over_udp {
            true => (BYTES_OVER_UDP, FILE_BYTES as u64, FILES_OVER_UDP),
            false => (bytes, each, FILES),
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
        let goes = |file: &_| {
            if over_udp {
                can_go_over_udp(file)
            } else {
                can_go(file)
            }
        };
        for (index, (source, entry)) in files.into_iter().filter(goes) {
            taken = taken.saturating_add(entry.size + each);
            if taken > bytes || chosen.len() == most_files {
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
        // Those that may be of no use come last.
        chosen.sort_by_key(|file| file.entry.size > largest);
        Some(Chosen {
            files: chosen,
            compared_above: largest,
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
            over_udp,
            names: NamesGo::InRequest,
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
    /// Whether any files go along.
    pub(super) fn sends(&self) -> bool {
        !self.files.is_empty()
    }

    pub(super) fn takes_names(&self) -> bool {
        self.names != NamesGo::InRequest
    }

    /// The same if the names go along with the files, which must go over UDP for that. They
    /// may also `fit` into the request.
    pub(super) fn and_names(mut self, fit: bool) -> Option<Self> {
        self.names = match fit {
            true => NamesGo::Both,
            false => NamesGo::BeforeFiles,
        };
        Some(self).filter(|it| it.over_udp)
    }

    /// Read what goes along, and tell which files that was. None if there is nothing
    /// to send. An error if a source that is a file could not be read, as it may have
    /// gone away. What goes over UDP instead if there is a `way` is left to the `Feed`.
    pub(super) fn read(
        self,
        src: &mut dyn Conn,
        sources: &[RegisteredSourceRoot],
        opts: &Opts,
        goes_on: GoesOn,
        way: Option<WayAhead>,
    ) -> Result<Option<(SentAhead, SentFiles, Option<Feed>)>> {
        #[cfg(debug_assertions)]
        crate::fsops::test_race_barrier(
            "SYQ_TEST_READ_AHEAD_READY_FILE",
            "SYQ_TEST_READ_AHEAD_CONTINUE_FILE",
            "sources that are about to be read ahead",
        )?;
        let way = way.filter(|_| self.over_udp && !self.files.is_empty());
        let (mut files, mut sent, mut feed, mut arriving) = (Vec::new(), Vec::new(), None, None);
        if let Some(way) = way {
            arriving = Some(FilesArriving {
                files: self.files.len() as u32,
                names: self.names != NamesGo::InRequest,
                compared_above: self.compared_above,
                round_trip: way.round_trip,
            });
            let all = self.files.iter();
            sent.extend(all.map(|it| (it.index, it.entry.identity(), it.entry.size)));
            // Only the files within a source can be missing without any harm.
            let (named, within): (Vec<_>, Vec<_>) =
                (self.files.into_iter()).partition(|file| file.entry.path.is_empty());
            let mut read = Vec::new();
            for chunk in chunks(&named) {
                read.push(read_files(chunk, &self.wanted, src, sources, opts)?.0);
            }
            feed = Some(Feed {
                way,
                names_go: self.names,
                names: None,
                read,
                left: within,
                wanted: self.wanted,
            });
        } else {
            (files, _) = read_files(&self.files, &self.wanted, src, sources, opts)?;
            let entries = self.files.iter().map(|it| (it.index, &it.entry));
            let entries: HashMap<_, _> = entries.collect();
            let of = |file: &FileAhead| {
                let entry = entries[&file.index];
                (file.index, entry.identity(), entry.size)
            };
            sent.extend(files.iter().map(of));
        }
        let makes = self.directories.iter().any(|it| it.new.is_some());
        let finishes = self.finish && (self.prunes.is_some() || !self.directories.is_empty());
        if sent.is_empty() && !makes && !finishes {
            return Ok(None);
        }
        let ahead = SentAhead {
            copy_id: opts.copy_id,
            flags: publication_metadata_flags(opts.flags),
            files,
            arriving,
            directories: self.directories,
            finish: self.finish,
            prunes: self.prunes,
            several: sources.len() > 1,
            new_target: self.new_target,
            only_where_free: opts.only_where_free(),
            goes_on,
        };
        Ok(Some((ahead, sent, feed)))
    }
}

/// Read these, except what has changed or there was no time for. An error if a source that
/// is a file could not be read. Tells whether there was time for all of them.
fn read_files(
    chosen: &[ChosenFile],
    wanted: &ContentsAhead,
    src: &mut dyn Conn,
    sources: &[RegisteredSourceRoot],
    opts: &Opts,
) -> Result<(Vec<FileAhead>, bool)> {
    if chosen.is_empty() {
        return Ok((Vec::new(), true));
    }
    let listed = chosen.iter();
    let listed: Vec<_> = listed
        .map(|file| (&sources[file.source].selection, &file.entry))
        .collect();
    // What fails here is reported when it is read in its turn.
    let read = src.read_listed(&listed, wanted).unwrap_or_default();
    let is_complete = read.len() == chosen.len();
    let mut files = Vec::with_capacity(read.len());
    for (place, block) in read {
        let ChosenFile { index, entry, .. } = &chosen[place];
        let block = block.filter(|block| {
            block.data.len() as u64 == entry.size
                && !opts.source_changed(entry, block.source.as_ref())
        });
        let Some(block) = block else {
            ensure!(!entry.path.is_empty(), "a source was not read");
            continue;
        };
        let mut meta = opts.metadata_for(&entry.path, entry);
        meta.mode = file_mode(opts, &entry.path, entry);
        files.push(FileAhead {
            index: *index,
            data: block.data,
            hash: block.hash,
            meta,
        });
    }
    Ok((files, is_complete))
}

/// `files` in the order that they are in, as many at once as go together.
fn chunks(files: &[ChosenFile]) -> impl Iterator<Item = &[ChosenFile]> {
    let mut rest = files;
    std::iter::from_fn(move || {
        let mut bytes = 0;
        let fits = |file: &&ChosenFile| {
            bytes += file.entry.size;
            bytes <= CHUNK_BYTES
        };
        let count = rest.iter().take(CHUNK_FILES).take_while(fits).count();
        let (chunk, left) = rest.split_at(count.max(1).min(rest.len()));
        rest = left;
        (!chunk.is_empty()).then_some(chunk)
    })
}

/// The files that go over UDP while the request to which they belong is on its way.
pub(super) struct Feed {
    way: WayAhead,
    names_go: NamesGo,
    names: Option<NamesAhead>,
    /// Those that had to be read before.
    read: Vec<Vec<FileAhead>>,
    left: Vec<ChosenFile>,
    wanted: ContentsAhead,
}

impl Feed {
    /// Take what is to go before the files, and out of the request what has no room there.
    pub(super) fn take_names(
        &mut self,
        names: &mut Option<PlannedNames>,
        ahead: &mut Option<SentAhead>,
    ) {
        let taken = match self.names_go {
            NamesGo::InRequest => return,
            NamesGo::BeforeFiles => names.take(),
            NamesGo::Both => {
                let all = names.clone();
                // A lookup needs no more, and takes them in as little time.
                if let Some(names) = names {
                    names.sources = Vec::new();
                    (names.hashing, names.unchanged) = (None, None);
                }
                all
            }
        };
        let directories = ahead.as_mut().map(|ahead| &mut ahead.directories);
        let directories = directories.map(std::mem::take).unwrap_or_default();
        self.names = taken.map(|names| NamesAhead { names, directories });
    }

    /// Open the connection, so that it is there before the request.
    pub(super) fn open(self, spec: &crate::conn::RemoteSpec, compress: bool) -> Option<Feeding> {
        let read = self
            .read
            .iter()
            .flatten()
            .map(|file| file.data.len() as u64);
        let left = self.left.iter().map(|file| file.entry.size);
        let files = read.chain(left).map(|size| size + 2 * FILE_BYTES as u64);
        let names = self.names.iter().map(|it| &it.names);
        let names = names.flat_map(|names| names.directories.iter().chain(&names.others));
        let names = names.map(|name| (name.len() + FILE_BYTES) as u64);
        let bytes = files.sum::<u64>() + names.sum::<u64>();
        let connection = spec.send_files_ahead(self.way, bytes, compress);
        let connection = connection.inspect_err(|error| {
            if debug() {
                crate::output::diagnostic!("syq: cannot send files over UDP yet: {error:#}");
            }
        });
        Some(Feeding {
            connection: connection.ok()?,
            names: self.names,
            read: self.read,
            left: self.left,
            wanted: self.wanted,
        })
    }
}

/// A `Feed` on its way.
pub(super) struct Feeding {
    connection: FilesAhead,
    names: Option<NamesAhead>,
    read: Vec<Vec<FileAhead>>,
    left: Vec<ChosenFile>,
    wanted: ContentsAhead,
}

impl Feeding {
    /// For when the request is answered, whatever is still on its way then.
    pub(super) fn end(&self) -> impl FnOnce() + Send + 'static {
        self.connection.end()
    }

    /// Read and send the files. This returns once all of them are on their way, or nobody
    /// wants any more. The connection is open until the result is dropped.
    pub(super) fn run(
        mut self,
        src: &mut dyn Conn,
        sources: &[RegisteredSourceRoot],
        opts: &Opts,
    ) -> FilesAhead {
        let began = std::time::Instant::now();
        let mut send = || -> Result<()> {
            let wait = || std::thread::sleep(AFTER_REQUEST.saturating_sub(began.elapsed()));
            if let Some(names) = self.names.take() {
                wait();
                self.connection.tell(names)?;
            }
            for files in std::mem::take(&mut self.read) {
                wait();
                self.connection.send(files)?;
            }
            for chunk in chunks(&self.left) {
                let (files, is_complete) = read_files(chunk, &self.wanted, src, sources, opts)?;
                wait();
                if !files.is_empty() {
                    self.connection.send(files)?;
                }
                #[cfg(debug_assertions)]
                if crate::fsops::arriving::test_arrives().is_some_and(|how| how == "some") {
                    return Ok(());
                }
                // Several workers read faster where it takes this long.
                if !is_complete || began.elapsed() > SEND_FOR {
                    break;
                }
            }
            self.connection.send(Vec::new())
        };
        // The answer to the request tells what has come of this.
        let _ = send();
        self.connection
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
    pub over_udp: bool,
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
    /// They came over UDP.
    over_udp: bool,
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
            over_udp: told.over_udp,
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

    /// Whether these files went over UDP.
    pub(super) fn went_over_udp(&self) -> bool {
        self.0
            .get()
            .is_some_and(|done| done.over_udp && done.size.0 > 0)
    }

    /// Make what was `found` at `path` look as before all that.
    pub(super) fn hide(&self, path: &[u8], found: &mut Option<Entry>) {
        let Some(done) = self.0.get() else {
            return;
        };
        if let Some(before) = done.files_before.get(path) {
            found.clone_from(before);
        }
        match done.times_before.get(path) {
            Some(None) => *found = None,
            Some(Some(time)) => {
                if let Some(found) = found {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_go_together_up_to_a_number_and_a_size() {
        let of = |sizes: &[u64]| -> Vec<usize> {
            let file = |size: &u64| ChosenFile {
                index: 0,
                source: 0,
                entry: Entry {
                    size: *size,
                    ..entry()
                },
            };
            let files: Vec<_> = sizes.iter().map(file).collect();
            chunks(&files).map(<[_]>::len).collect()
        };
        assert_eq!(of(&[]), Vec::<usize>::new());
        assert_eq!(of(&[0; 70]), [32, 32, 6]);
        assert_eq!(of(&[50 << 10; 5]), [2, 2, 1]);
        // One that is larger goes by itself.
        assert_eq!(of(&[1, 1 << 20, 1 << 20, 1]), [1, 1, 1, 1]);
    }

    fn entry() -> Entry {
        let directory = crate::test_support::tempdir().unwrap();
        let metadata = directory.path().symlink_metadata().unwrap();
        crate::fsops::entry_from_meta(Vec::new(), directory.path(), &metadata)
    }
}
