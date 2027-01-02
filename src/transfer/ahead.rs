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
//! the third. Whatever is there already has come in vain, but as soon as the request is
//! answered, no more is sent.
//!
//! The plan is made as if nothing had been sent, whenever the planner looks at
//! the destination (`Done::hide`). For a file that the receiver has published
//! already there is just nothing left to do (`Way::Ahead`), and the same goes
//! for directories that it has made (`Done::has_made`) and for their final
//! metadata (`Planner::applied_ahead`).

use super::*;
use crate::conn::early_udp::{FilesAhead, WayAhead};
use crate::fsops::ahead::{Directories, Making};
use crate::fsops::arriving::{MOST_BYTES, MOST_FILES};
use crate::proto::{
    ContentsAhead, DirectoryAhead, DoneAhead, FileAhead, FilesArriving, FoundEntries, GoesOn,
    ListedAhead, ListedEntries, SentAhead, TargetAhead,
};
use std::collections::HashMap;

/// The most files that one worker would send over the control connection.
const FILES: usize = STARTUP_BATCH_FILES;
/// About what a file and a directory take besides contents and name.
const FILE_BYTES: usize = 64;
const DIRECTORY_BYTES: usize = 16;

/// How long the files wait for the request, which has to pass through ssh. Over a slow line, it
/// would otherwise have to wait for many of them, perhaps in vain.
const AFTER_REQUEST: std::time::Duration = std::time::Duration::from_millis(1);
/// UDP begins with about 240 KB. If the request or its answer does not fit into TCP's first round
/// trip, the rest waits behind these. So the files of such a copy go along only if a round trip
/// takes this long. A line with 50 Mbit/s carries them in less. Nearer by, little is saved.
const FAR: std::time::Duration = std::time::Duration::from_millis(40);
/// A network may hold back UDP more than other data, and only workers find that out. So after
/// this time, or after this many round trips if that takes longer, they are to send the others
/// if these would need more seconds than the last. Changing over costs more than a round trip.
const TRY_FOR: (std::time::Duration, u32) = (std::time::Duration::from_secs(1), 4);
const MOST_LEFT: f64 = 10.0;
/// What is on its way by then still arrives, unless that would need as many seconds as this.
const MOST_ON_ITS_WAY: f64 = 3.0;
/// What one reader may take for what goes together. With a slower source, up to so many others
/// read instead of it, as workers would.
const FAST_ENOUGH: std::time::Duration = std::time::Duration::from_millis(3);
const READERS: usize = 16;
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
}

/// How files go along with a request that has room for so many bytes without a further round
/// trip.
#[derive(Clone, Copy)]
pub(super) enum Goes {
    Within(usize),
    /// If it has no room for all of them.
    OverUdp(usize),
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
    /// source that each is in. The request has `taken` some bytes for these already.
    pub(super) fn choose(
        &self,
        entries: &[&Entry],
        others: &[(usize, &Entry)],
        names: &PlannedNames,
        taken: usize,
        goes: Goes,
    ) -> Option<Chosen> {
        let (room, over_udp) = match goes {
            Goes::Within(room) => (room, false),
            Goes::OverUdp(room) => (room, true),
        };
        let mut directories = self.directories(entries);
        // If there are too many to say how each would be made, most are there, or
        // nothing can go along.
        if directories.len() * DIRECTORY_BYTES > room && !over_udp {
            if self.is_new {
                return None;
            }
            let is_source = |it: &DirectoryAhead| entries[it.index as usize].path.is_empty();
            for directory in directories.iter_mut().filter(|it| !is_source(it)) {
                directory.new = None;
            }
            directories.retain(|it| it.there.is_some() || it.new.is_some());
        }
        let finish = directories.len() * DIRECTORY_BYTES <= room || over_udp;
        if !finish {
            // The receiver has to know these before it publishes a file.
            let first = flags::MODE | flags::RECEIVER_MODE | flags::GROUP;
            directories.retain(|directory| {
                directory.new.is_some() || directory.there.unwrap_or(0) & first != 0
            });
        }
        let room = match room.checked_sub(directories.len() * DIRECTORY_BYTES) {
            None if over_udp => 0,
            room => room?,
        };
        let block = match self.opts.reuses_blocks() {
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
        let largest = match (over_udp, since) {
            (false, _) => block,
            // Without a copy before, there is probably nothing whose blocks could be compared.
            // But a part of an even larger file can be there already.
            (true, None) => crate::fsops::RESUMABLE_PARTIAL_MIN - 1,
            (true, Some(_)) => block.min(crate::fsops::RESUMABLE_PARTIAL_MIN - 1),
        };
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
            _ if over_udp => {
                let sizes = files.iter().map(|(_, (_, entry))| entry.size);
                let bytes = sizes.fold(0, |sum: u64, size| {
                    sum.saturating_add(size + FILE_BYTES as u64)
                });
                // If only the contents tell what differs after an earlier copy, most is there.
                let is_there = self.since.is_some() && since.is_none();
                let request = taken + directories.len() * DIRECTORY_BYTES;
                let goes = (self.over_udp)
                    .is_some_and(|time| request <= foreseen::SENT_BYTES || time >= FAR)
                    && self.most.is_none()
                    && (replaces && !is_there || self.is_new)
                    && is_all
                    && bytes > room.min(foreseen::SENT_BYTES) as u64;
                if !goes || bytes > MOST_BYTES || files.len() > MOST_FILES {
                    return None;
                }
                (MOST_BYTES, FILE_BYTES as u64)
            }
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
        let most_files = if over_udp { MOST_FILES } else { FILES };
        for (index, (source, entry)) in files.into_iter().filter(can_go) {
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
        chosen.sort_by_key(|file| file.entry.size > block);
        Some(Chosen {
            files: chosen,
            compared_above: block,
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
        let way = way.filter(|_| self.over_udp);
        let (mut files, mut sent, mut feed, mut arriving) = (Vec::new(), Vec::new(), None, None);
        if let Some(way) = way {
            arriving = Some(FilesArriving {
                files: self.files.len() as u32,
                compared_above: self.compared_above,
                round_trip: way.round_trip,
            });
            let all = self.files.iter();
            sent.extend(all.map(|it| (it.index, it.entry.identity(), it.entry.size)));
            // Only the files within a source can be missing without any harm. But the request
            // waits for the others here, so this has little time.
            let (mut named, within): (Vec<_>, Vec<_>) =
                (self.files.into_iter()).partition(|file| file.entry.path.is_empty());
            let (mut read, began) = (Vec::new(), std::time::Instant::now());
            let mut count = 0;
            for chunk in chunks(&named) {
                let one = read_files(chunk, &self.wanted, src, sources, opts);
                ensure!(!one.lacks_source, "a source was not read");
                count += one.count;
                read.push(one.files);
                if one.count < chunk.len() || began.elapsed() > crate::fsops::LISTED_READING {
                    break;
                }
            }
            named.drain(..count);
            named.extend(within);
            feed = Some(Feed {
                way,
                read,
                left: named,
                wanted: self.wanted,
            });
        } else {
            let read = read_files(&self.files, &self.wanted, src, sources, opts);
            ensure!(!read.lacks_source, "a source was not read");
            files = read.files;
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

/// What was read of some files.
struct ReadFiles {
    files: Vec<FileAhead>,
    /// How many there was time for. What has changed is not among the files.
    count: usize,
    /// A source that is a file itself could not be read.
    lacks_source: bool,
}

fn read_files(
    chosen: &[ChosenFile],
    wanted: &ContentsAhead,
    src: &mut dyn Conn,
    sources: &[RegisteredSourceRoot],
    opts: &Opts,
) -> ReadFiles {
    let listed = chosen.iter();
    let listed: Vec<_> = listed
        .map(|file| (&sources[file.source].selection, &file.entry))
        .collect();
    // What fails here is reported when it is read in its turn.
    let read = match listed.is_empty() {
        true => Vec::new(),
        false => src.read_listed(&listed, wanted).unwrap_or_default(),
    };
    let mut all = ReadFiles {
        files: Vec::with_capacity(read.len()),
        count: read.last().map_or(0, |(place, _)| place + 1),
        lacks_source: false,
    };
    for (place, block) in read {
        let ChosenFile { index, entry, .. } = &chosen[place];
        let block = block.filter(|block| {
            block.data.len() as u64 == entry.size
                && !opts.source_changed(entry, block.source.as_ref())
        });
        let Some(block) = block else {
            all.lacks_source |= entry.path.is_empty();
            continue;
        };
        let mut meta = opts.metadata_for(&entry.path, entry);
        meta.mode = file_mode(opts, &entry.path, entry);
        all.files.push(FileAhead {
            index: *index,
            data: block.data,
            hash: block.hash,
            meta,
        });
    }
    all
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

/// Those who read instead of the control connection if the source is slow.
pub(super) struct Readers {
    /// How many workers the copy may have here.
    pub most: usize,
    pub connector: WorkerConnector,
}

/// What is left to read, for one or several who do that.
struct Reading<'a> {
    left: Mutex<std::collections::VecDeque<&'a [ChosenFile]>>,
    wanted: &'a ContentsAhead,
    sources: &'a [RegisteredSourceRoot],
    opts: &'a Opts,
    /// `Feeding::stop`.
    stop: &'a AtomicBool,
}

impl Reading<'_> {
    /// Divide what is left among so many readers. Returns how many of them have work.
    fn share_among(&self, readers: usize) -> usize {
        let mut left = self.left.lock().unwrap();
        let files: usize = left.iter().map(|chunk| chunk.len()).sum();
        let each = files.div_ceil(readers).clamp(1, CHUNK_FILES);
        *left = left.iter().flat_map(|chunk| chunk.chunks(each)).collect();
        left.len().min(readers)
    }

    /// Read what goes together next, or a part of it if that takes long. None at the end, or if
    /// nobody wants any more.
    fn next(&self, src: &mut dyn Conn) -> Option<Vec<FileAhead>> {
        if self.stop.load(Relaxed) {
            return None;
        }
        let chunk = self.left.lock().unwrap().pop_front()?;
        let read = read_files(chunk, self.wanted, src, self.sources, self.opts);
        if (1..chunk.len()).contains(&read.count) {
            self.left.lock().unwrap().push_front(&chunk[read.count..]);
        }
        Some(read.files)
    }
}

/// What has been written of the files.
#[derive(Default)]
struct Gone {
    /// What they took on the way after each write, and how much was in them.
    writes: Vec<(u64, u64)>,
    /// How much is in those that are being written.
    next: u64,
}

impl Gone {
    /// About how much so many `bytes` on the way are of what is in the files. Most take less on
    /// the way, but that is known only of those that are written.
    fn size(&self, bytes: u64) -> u64 {
        let place = self.writes.partition_point(|(took, _)| *took <= bytes);
        let (began, before) = match place {
            0 => (0, 0),
            place => self.writes[place - 1],
        };
        let more = bytes - began;
        before
            + match self.writes.get(place) {
                Some((took, size)) => {
                    let share = more as f64 / (took - began) as f64;
                    ((size - before) as f64 * share) as u64
                }
                None => more.min(self.next),
            }
    }
}

/// The files that go over UDP while the request to which they belong is on its way.
pub(super) struct Feed {
    way: WayAhead,
    /// Those that had to be read before.
    read: Vec<Vec<FileAhead>>,
    left: Vec<ChosenFile>,
    wanted: ContentsAhead,
}

impl Feed {
    /// Open the connection, so that it is there before the request. None if that fails.
    pub(super) fn open(self, spec: &crate::conn::RemoteSpec, compress: bool) -> Option<Feeding> {
        let read = self.read.iter().flatten();
        let read = read.map(|file| file.data.len() as u64);
        let left = self.left.iter().map(|file| file.entry.size);
        let bytes = read.chain(left).map(|size| size + 2 * FILE_BYTES as u64);
        let round_trip = self.way.round_trip;
        let connection = spec.send_files_ahead(self.way, bytes.sum(), compress);
        let connection = connection.inspect_err(|error| {
            if debug() {
                crate::output::diagnostic!("syq: cannot send files over UDP yet: {error:#}");
            }
        });
        Some(Feeding {
            connection: connection.ok()?,
            time_to_try: TRY_FOR.0.max(TRY_FOR.1 * round_trip),
            gone: Default::default(),
            stop: Default::default(),
            read: self.read,
            left: self.left,
            wanted: self.wanted,
        })
    }
}

/// A `Feed` on its way.
pub(super) struct Feeding {
    connection: FilesAhead,
    time_to_try: std::time::Duration,
    gone: std::sync::Arc<Mutex<Gone>>,
    /// No more are to follow, as the request is answered or the others would take too long.
    stop: std::sync::Arc<AtomicBool>,
    read: Vec<Vec<FileAhead>>,
    left: Vec<ChosenFile>,
    wanted: ContentsAhead,
}

impl Feeding {
    /// For when the request is answered, whatever is still on its way then. This also ends a
    /// write that waits.
    pub(super) fn end(&self) -> impl FnOnce() + Send + 'static {
        let (stop, end) = (self.stop.clone(), self.connection.end());
        move || {
            stop.store(true, Relaxed);
            end();
        }
    }

    /// How many files there are, and how much is in them.
    fn size(&self) -> (usize, u64) {
        let read = self.read.iter().flatten();
        let read = read.map(|file| file.data.len() as u64);
        let left = self.left.iter().map(|file| file.entry.size);
        read.chain(left)
            .fold((0, 0), |(count, sum), size| (count + 1, sum + size))
    }

    /// Show how much has arrived, as nothing else shows how far the copy is until the request is
    /// answered. And see to it that this does not go on for long (`TRY_FOR`), also while a
    /// write waits. Until the result is dropped.
    pub(super) fn watch<'a>(
        &self,
        progress: &'a Progress,
        scope: &'a std::thread::Scope<'a, '_>,
    ) -> Option<std::sync::mpsc::Sender<()>> {
        use std::sync::mpsc::RecvTimeoutError::Timeout;
        let (files, all) = self.size();
        let (traffic, mut end) = (self.connection.traffic(), Some(self.connection.end()));
        let (gone, stop) = (self.gone.clone(), self.stop.clone());
        let (began, time_to_try) = (std::time::Instant::now(), self.time_to_try);
        let (watched, ended) = std::sync::mpsc::channel();
        let watch = move || {
            while ended.recv_timeout(std::time::Duration::from_millis(100)) == Err(Timeout) {
                let (written, arrived) = traffic();
                let (written, arrived) = {
                    let gone = gone.lock().unwrap();
                    (gone.size(written), gone.size(arrived))
                };
                progress.draw_ahead(files, all, arrived);
                let time = began.elapsed();
                let takes = |bytes: u64| bytes as f64 * time.as_secs_f64() / arrived.max(1) as f64;
                if time > time_to_try && takes(all.saturating_sub(arrived)) > MOST_LEFT {
                    stop.store(true, Relaxed);
                    if takes(written.saturating_sub(arrived)) > MOST_ON_ITS_WAY {
                        end.take().into_iter().for_each(|end| end());
                    }
                }
            }
            progress.clear();
        };
        let watching = std::thread::Builder::new().spawn_scoped(scope, watch);
        watching.ok().map(|_| watched)
    }

    /// Read and send the files. This returns once all of them are on their way, or nobody
    /// wants any more. The connection is open until the result is dropped.
    pub(super) fn run(mut self, src: &mut dyn Conn, readers: &Readers) -> FilesAhead {
        let began = std::time::Instant::now();
        let (read, left) = (
            std::mem::take(&mut self.read),
            std::mem::take(&mut self.left),
        );
        let (wanted, stop) = (self.wanted.clone(), self.stop.clone());
        let reading = Reading {
            left: Mutex::new(chunks(&left).collect()),
            wanted: &wanted,
            sources: &readers.connector.sources,
            opts: &readers.connector.opts,
            stop: &stop,
        };
        let mut several = readers.most > 1;
        let send = || -> Result<()> {
            for files in read {
                self.send(files, began)?;
            }
            loop {
                let since = std::time::Instant::now();
                let Some(files) = reading.next(src) else {
                    return Ok(());
                };
                let is_fast = since.elapsed() <= FAST_ENOUGH;
                self.send(files, began)?;
                if !is_fast && std::mem::take(&mut several) {
                    self.send_read_by_several(&reading, readers, began)?;
                }
            }
        };
        // The answer to the request tells what has come of this.
        if send().is_ok() || stop.load(Relaxed) {
            let _ = self.connection.send(Vec::new());
        }
        self.connection
    }

    fn send_read_by_several(
        &mut self,
        reading: &Reading<'_>,
        readers: &Readers,
        began: std::time::Instant,
    ) -> Result<()> {
        std::thread::scope(|scope| {
            let most = readers.most.min(READERS);
            let (read, files) = std::sync::mpsc::sync_channel(most);
            let count = reading.share_among(most);
            #[cfg(debug_assertions)]
            let _ =
                crate::fsops::record_test_event("SYQ_TEST_READERS_AHEAD", format_args!("{count}"));
            for _ in 0..count {
                let read = read.clone();
                let reader = move || {
                    // Without any, the first one goes on.
                    let Ok(mut src) = readers.connector.configured_source() else {
                        return;
                    };
                    while let Some(files) = reading.next(&mut *src) {
                        if read.send(files).is_err() {
                            return;
                        }
                    }
                };
                if std::thread::Builder::new()
                    .spawn_scoped(scope, reader)
                    .is_err()
                {
                    break;
                }
            }
            drop(read);
            // They end once nobody takes what they have read.
            for files in files {
                self.send(files, began)?;
            }
            Ok(())
        })
    }

    /// An error if no more are to follow.
    fn send(&mut self, files: Vec<FileAhead>, began: std::time::Instant) -> Result<()> {
        ensure!(!self.stop.load(Relaxed), "nobody wants any more");
        // None would say that no more come.
        if files.is_empty() {
            return Ok(());
        }
        let size = files.iter().map(|file| file.data.len() as u64).sum();
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event("SYQ_TEST_CONTENTS_AHEAD", format_args!("{size}"));
        std::thread::sleep(AFTER_REQUEST.saturating_sub(began.elapsed()));
        self.gone.lock().unwrap().next = size;
        self.connection.send(files)?;
        let (took, _) = self.connection.traffic()();
        {
            let mut gone = self.gone.lock().unwrap();
            let before = gone.writes.last().map_or(0, |(_, size)| *size);
            gone.writes.push((took, before + size));
            gone.next = 0;
        }
        #[cfg(debug_assertions)]
        match crate::fsops::arriving::test_arrives() {
            Some(how) if how == "some" => bail!("no more arrive in this test"),
            Some(how) if how == "slowly" => std::thread::sleep(self.time_to_try),
            _ => {}
        }
        Ok(())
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

    #[test]
    fn nobody_reads_on_once_no_more_are_wanted() {
        let mut worker = super::super::tests::idle_worker();
        let wanted = ContentsAhead {
            bytes: u32::MAX,
            after_pause: u32::MAX,
            since: None,
            largest: u64::MAX,
            only_sources: false,
            one_link: false,
        };
        let stop = AtomicBool::new(false);
        let reading = Reading {
            left: Mutex::new([&[][..]; 3].into()),
            wanted: &wanted,
            sources: &[],
            opts: &worker.opts,
            stop: &stop,
        };
        // Nothing could be read of these, so that nobody is asked to send anything.
        assert!(reading.next(&mut *worker.src).unwrap().is_empty());
        stop.store(true, Relaxed);
        assert!(reading.next(&mut *worker.src).is_none());
        assert_eq!(reading.left.lock().unwrap().len(), 2);
    }

    #[test]
    fn what_has_arrived_is_no_more_than_what_was_sent() {
        let mut gone = Gone {
            writes: vec![(2 << 10, 128 << 10)],
            next: 900 << 10,
        };
        let sizes = |gone: &Gone| [0, 1, 2, 17, 2000].map(|bytes| gone.size(bytes << 10) >> 10);
        // Nothing tells yet how well the next ones compress.
        assert_eq!(sizes(&gone), [0, 64, 128, 143, 1028]);
        gone.writes.push((902 << 10, 1028 << 10));
        gone.next = 0;
        assert_eq!(sizes(&gone), [0, 64, 128, 143, 1028]);
        // Nor how well the first ones do.
        let first = Gone {
            next: 1000,
            ..Gone::default()
        };
        assert_eq!([0, 10, 2000].map(|bytes| first.size(bytes)), [0, 10, 1000]);
    }

    fn entry() -> Entry {
        let directory = crate::test_support::tempdir().unwrap();
        let metadata = directory.path().symlink_metadata().unwrap();
        crate::fsops::entry_from_meta(Vec::new(), directory.path(), &metadata).unwrap()
    }
}
