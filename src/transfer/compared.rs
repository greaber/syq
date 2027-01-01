//! The sender's part of `tree_digest`: an upload tells the receiver what it has read
//! of a larger source while that prepares the destination.
//!
//! The planner looks up batch by batch what is there (`early_lookups`), which takes
//! many round trips for a large folder to a distant server, as all its names go one
//! way and all its metadata the other. But mostly a folder that is copied again has
//! hardly changed. So the scan of the source begins before the destination is
//! prepared, and the request for that is followed by digests of the directories that
//! the scan has read by then. The receiver answers which of its own directories are
//! the same, and what is in the others (`ComparedGroups`).
//!
//! The planner plans all entries as ever. It only takes what it knows from here
//! instead of looking it up (`Planner::compared_entry`). An entry in a directory that
//! is the same then looks like its source. What the plan needs beyond that, such as
//! its inode, is not known, and there is nothing that it could be needed for: the
//! copy requests nothing for such an entry, nor for its directory.
//!
//! What a later request of the same copy changes is not in there, either. That doesn't
//! matter, since each request is about an entry that differs, and no such entry is in
//! a directory that is the same. Only a file with several names can be in both, so if
//! there are any, nothing counts any more once something else was requested
//! (`Compared::linked`), as with early lookups.

use super::*;
use crate::conn::PendingReply;
use crate::proto::{CompareRule, ComparedGroup, ComparedGroups, DirectoryGroup, ListedDirectory};
use crate::scan::{PeekedPart, Shown};
use crate::tree_digest::Digester;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// Directories are compared together until they have so many entries, so that the
/// digests of small ones take less than the names of these.
const GROUP: u32 = 128;
/// The entries that the first request is about. While others are unanswered, the next one
/// waits for four times as many as the one before, so that there are few.
const FIRST: usize = 2 * crate::scan::BATCH;
/// The most bytes of names in a request, about.
const REQUEST_BYTES: usize = 1 << 20;
/// The most entries that are read before the plan begins, which are held until then.
const MOST: usize = 1 << 17;
/// Entries that the planner looks up in one round trip.
const PER_ROUND_TRIP: usize = crate::scan::AHEAD * crate::scan::BATCH;
/// A server so near answers lookups about as fast as they are made.
const NEAR: Duration = Duration::from_millis(5);
const LOOK_EVERY: Duration = Duration::from_millis(1);

/// What a copy does with an entry of its source.
pub(super) enum Takes {
    It,
    /// The destination doesn't have it either, unless it has more than the source.
    Nothing,
    /// That depends on more than what is compared.
    OnlyByPlan,
}

/// What the copy does with this entry of the source at `root`.
pub(super) fn takes(opts: &Opts, root: &[u8], entry: &Entry) -> Takes {
    if entry.kind == Kind::Dir {
        return Takes::It;
    }
    match opts.selects(entry, root) {
        Ok(true) => {}
        Ok(false) => return Takes::Nothing,
        // The plan reports that.
        Err(_) => return Takes::OnlyByPlan,
    }
    let is_partial = is_partial_name(OsStr::from_bytes(split_name(&entry.path).1));
    match entry.kind {
        _ if opts.hardlinks && entry.nlink > 1 || is_partial => Takes::OnlyByPlan,
        Kind::File if opts.takes_size(entry.size) => Takes::It,
        Kind::Symlink if opts.links => Takes::It,
        Kind::File | Kind::Symlink | Kind::Other => Takes::Nothing,
        _ if opts.devices => Takes::OnlyByPlan,
        _ => Takes::Nothing,
    }
}

/// How a copy compares directories.
pub(super) struct Comparing<'a> {
    pub rule: CompareRule,
    /// Where the only source goes.
    pub target: &'a [u8],
    pub takes: &'a dyn Fn(&Entry) -> Takes,
}

/// A directory of the source.
struct Read {
    description: Digester,
    entries: u32,
    /// The scan comes back to it.
    more: bool,
    /// The plan has to look at it.
    special: bool,
}

/// Puts the entries of a scan together to directories, and these to groups.
struct Groups<'a> {
    how: &'a Comparing<'a>,
    /// Those that there can be more of.
    reading: BTreeMap<PathBytes, Read>,
    current: PathBytes,
    group: DirectoryGroup,
    digests: Vec<u8>,
    ready: Vec<DirectoryGroup>,
    ready_entries: usize,
    ready_bytes: usize,
    /// Entries of the directories that are told, and of those that the plan has to look at.
    told: usize,
    left: usize,
}

fn no_group() -> DirectoryGroup {
    DirectoryGroup {
        directories: Vec::new(),
        entries: 0,
        digest: Default::default(),
    }
}

impl<'a> Groups<'a> {
    fn new(how: &'a Comparing<'a>) -> Self {
        Self {
            how,
            reading: BTreeMap::new(),
            current: PathBytes::new(),
            group: no_group(),
            digests: Vec::new(),
            ready: Vec::new(),
            ready_entries: 0,
            ready_bytes: 0,
            told: 0,
            left: 0,
        }
    }

    /// Whether the planner has to ask about few entries after this.
    fn save_lookups(&self) -> bool {
        self.left <= self.told
    }

    /// Take the next entry of the scan, which shows a directory before what it holds.
    fn see(&mut self, entry: &Entry) {
        if !entry.path.is_empty() {
            let parent = super::directory_stream::parent_of(&entry.path).unwrap_or_default();
            if *parent != *self.current {
                self.leave_current();
                self.current = parent.to_vec();
            }
            let read = self.reading.get_mut(parent);
            let read = read.expect("the scan shows a directory once, and what it holds after it");
            read.more = false;
            match (self.how.takes)(entry) {
                Takes::It => {
                    read.entries += 1;
                    read.special |= !read.description.add(split_name(&entry.path).1, entry);
                }
                Takes::Nothing => {}
                Takes::OnlyByPlan => read.special = true,
            }
        }
        if entry.kind == Kind::Dir {
            let read = Read {
                description: Digester::new(self.how.rule, entry),
                entries: 0,
                more: false,
                special: false,
            };
            self.reading.insert(entry.path.clone(), read);
        }
    }

    fn has_more(&mut self, directory: &[u8]) {
        if let Some(read) = self.reading.get_mut(directory) {
            read.more = true;
        }
    }

    /// The scan goes on with another directory.
    fn leave_current(&mut self) {
        if self
            .reading
            .get(&self.current)
            .is_some_and(|read| !read.more)
        {
            let path = std::mem::take(&mut self.current);
            let read = self.reading.remove(&path).expect("it was there just now");
            self.tell(&path, read);
        }
    }

    /// The scan has shown everything.
    fn end(&mut self) {
        for (path, read) in std::mem::take(&mut self.reading) {
            self.tell(&path, read);
        }
        self.end_group();
    }

    fn tell(&mut self, path: &[u8], read: Read) {
        let entries = 1 + read.entries as usize;
        if read.special {
            self.left += entries;
            return;
        }
        self.told += entries;
        let path = join(self.how.target, path);
        self.ready_bytes += path.len();
        self.group.directories.push(path);
        self.group.entries += read.entries;
        self.digests.extend(read.description.finish());
        if self.group.entries + self.group.directories.len() as u32 >= GROUP {
            self.end_group();
        }
    }

    fn end_group(&mut self) {
        if self.group.directories.is_empty() {
            return;
        }
        let mut group = std::mem::replace(&mut self.group, no_group());
        group.digest = crate::tree_digest::of_all(&std::mem::take(&mut self.digests));
        self.ready_entries += group.entries as usize + group.directories.len();
        self.ready.push(group);
    }
}

/// What an upload has told the receiver of its source, until the planner takes the
/// answers.
#[derive(Default)]
pub(super) struct Told {
    unanswered: VecDeque<(Vec<DirectoryGroup>, PendingReply)>,
    found: HashMap<PathBytes, Found>,
    linked: bool,
    devices: HashSet<u64>,
    /// Groups that are the same, and all.
    same: (usize, usize),
    /// How many requests the destination had been sent by then.
    sent: Option<u64>,
}

enum Found {
    Same,
    Differs(ListedDirectory),
}

impl Told {
    fn send(
        &mut self,
        dst: &mut dyn Conn,
        groups: &mut Groups<'_>,
        rule: CompareRule,
    ) -> Result<()> {
        let ready = std::mem::take(&mut groups.ready);
        (groups.ready_entries, groups.ready_bytes) = (0, 0);
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_COMPARED_DIRECTORIES",
            format_args!(
                "told {}",
                ready.iter().map(|it| it.directories.len()).sum::<usize>()
            ),
        );
        let reply = dst.send_pending(Request::CompareDirectories {
            groups: ready.clone(),
            rule,
        })?;
        self.sent = dst.requests_sent();
        self.unanswered.push_back((ready, reply));
        Ok(())
    }

    /// Take the next answer. Without one, the planner looks everything up.
    fn take(&mut self, dst: &mut dyn Conn) -> Result<()> {
        let Some((told, reply)) = self.unanswered.pop_front() else {
            return Ok(());
        };
        self.same.1 += told.len();
        let Response::DirectoriesCompared(ComparedGroups {
            groups,
            linked,
            devices,
        }) = dst.take_reply(reply)?
        else {
            return Ok(());
        };
        ensure!(
            groups.len() == told.len(),
            "a comparison left out directories"
        );
        self.linked |= linked;
        self.devices.extend(devices);
        for (told, group) in told.into_iter().zip(groups) {
            let directories = told.directories.into_iter();
            match group {
                ComparedGroup::Same => {
                    self.same.0 += 1;
                    self.found
                        .extend(directories.map(|path| (path, Found::Same)));
                }
                ComparedGroup::Differs(listed) => {
                    ensure!(
                        listed.len() == directories.len(),
                        "a comparison left out directories"
                    );
                    let listed = listed.into_iter().map(Found::Differs);
                    self.found.extend(directories.zip(listed));
                }
                ComparedGroup::Unknown => {}
            }
        }
        Ok(())
    }

    /// Wait for the other answers, which takes no longer than a first lookup would.
    /// Of a preview, no request changes anything.
    pub(super) fn finish(mut self, dst: &mut dyn Conn, preview: bool) -> Result<Option<Compared>> {
        while !self.unanswered.is_empty() {
            self.take(dst)?;
        }
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_COMPARED_DIRECTORIES",
            format_args!("same {} of {}", self.same.0, self.same.1),
        );
        Ok(self.sent.map(|sent| Compared {
            found: self.found,
            linked: self.linked,
            devices: self.devices,
            sent: if preview { 0 } else { sent },
        }))
    }
}

/// What is known of the destination before the planner looks anything up.
pub(super) struct Compared {
    found: HashMap<PathBytes, Found>,
    /// A file that was found has other names, which the copy can change something by.
    linked: bool,
    pub(super) devices: HashSet<u64>,
    sent: u64,
}

impl Compared {
    /// What is at `dst`, where `source` goes, if that is known. `sent` is how many
    /// other requests the destination has been sent by now.
    pub(super) fn entry(
        &self,
        dst: &[u8],
        source: &Entry,
        takes: impl FnOnce() -> bool,
        sent: u64,
    ) -> Option<Option<Entry>> {
        if self.linked && sent != self.sent {
            return None;
        }
        if source.kind == Kind::Dir {
            return Some(match self.found.get(dst)? {
                Found::Same => Some(like(source)),
                Found::Differs(listed) => listed.directory.clone(),
            });
        }
        let parent = super::directory_stream::parent_of(dst).unwrap_or_default();
        Some(match self.found.get(parent)? {
            Found::Same => takes().then(|| like(source)),
            Found::Differs(listed) => {
                let name = split_name(dst).1;
                let entries = &listed.entries;
                let place = entries.binary_search_by(|entry| (*entry.path).cmp(name));
                place.ok().map(|place| Entry {
                    path: PathBytes::new(),
                    ..entries[place].clone()
                })
            }
        })
    }
}

/// The entry at the destination of `source` in a directory that is the same, as far
/// as the copy compares it. It has an identity that no other one has (`is_like`).
fn like(source: &Entry) -> Entry {
    Entry {
        path: PathBytes::new(),
        kind: source.kind,
        size: source.size,
        mtime: source.mtime,
        mtime_nsec: source.mtime_nsec,
        // The receiver has seen that the owner of a directory has access to it.
        mode: match source.kind {
            Kind::Dir => source.mode | 0o700,
            _ => source.mode,
        },
        uid: source.uid,
        gid: source.gid,
        rdev: source.rdev,
        dev: 0,
        ino: 0,
        nlink: 1,
        ctime: source.ctime,
        ctime_nsec: source.ctime_nsec,
        link: source.link.clone(),
        atime: source.atime,
        inode_metadata: None,
    }
}

/// Whether this entry was not looked up, but is known to look like its source.
pub(super) fn is_like(found: &Entry) -> bool {
    (found.dev, found.ino) == (0, 0)
}

/// Tell the receiver what the scan of the source reads (`Conn::scan_in_advance`) until
/// the destination is `prepared`, and take the reply to that. Go on after that while
/// it is faster than the lookups of the planner, which begins then.
pub(super) fn compare_ahead(
    src: &mut dyn Conn,
    dst: &mut dyn Conn,
    prepared: PendingReply,
    how: &Comparing<'_>,
) -> Result<(Response, Option<Told>)> {
    // Tests compare everything, however near the server is, or nothing.
    #[cfg(debug_assertions)]
    let all = match std::env::var("SYQ_TEST_COMPARE").as_deref() {
        Ok("none") => return Ok((dst.take_reply(prepared)?, None)),
        Ok("all") => true,
        _ => false,
    };
    #[cfg(not(debug_assertions))]
    let all = false;
    let began = Instant::now();
    let mut waiting = Some(prepared);
    let mut reply = None;
    let mut round_trip = Duration::ZERO;
    let (mut groups, mut told) = (Groups::new(how), Told::default());
    let (mut part, mut held) = (0, 0);
    // The reply about the destination is one of those that wait.
    let most = dst.reply_queue().unwrap_or(1).saturating_sub(1);
    let mut ended = false;
    loop {
        if let Some(pending) = waiting.take() {
            if dst.reply_has_arrived(&pending)? {
                let response = dst.take_reply(pending)?;
                round_trip = began.elapsed();
                let holds_something = holds_something(&response);
                reply = Some(response);
                if !holds_something {
                    return Ok((reply.expect("it is there"), None));
                }
            } else {
                waiting = Some(pending);
            }
        }
        while let Some((_, pending)) = told.unanswered.front() {
            if !dst.reply_has_arrived(pending)? {
                break;
            }
            told.take(dst)?;
        }
        if reply.is_some() {
            let pace = held as f64 * round_trip.as_secs_f64();
            let is_fast = pace > PER_ROUND_TRIP as f64 * began.elapsed().as_secs_f64();
            let (same, compared) = told.same;
            if !all && (!is_fast || same * 2 < compared) {
                break;
            }
        }
        if ended || held >= MOST {
            break;
        }
        match src.peek_scan_part(part, Instant::now() + LOOK_EVERY) {
            PeekedPart::Shown(shown, is_last) => {
                part += 1;
                held += shown.len();
                for it in shown {
                    match it {
                        Shown::Entry(entry) => groups.see(entry),
                        Shown::More(directory) => groups.has_more(directory),
                    }
                }
                if is_last {
                    ended = true;
                    groups.end();
                }
            }
            PeekedPart::NotYet => {}
            PeekedPart::No => break,
        }
        let enough = FIRST << (2 * told.unanswered.len());
        let is_enough = groups.ready_entries >= enough || groups.ready_bytes >= REQUEST_BYTES;
        if ended && !groups.save_lookups() {
            groups.ready.clear();
        }
        if told.unanswered.len() < most && !groups.ready.is_empty() && (ended || is_enough) {
            told.send(dst, &mut groups, how.rule)?;
        }
    }
    let reply = match reply {
        Some(reply) => reply,
        None => {
            let pending = waiting.take().expect("it was not taken");
            let response = dst.take_reply(pending)?;
            round_trip = began.elapsed();
            if !holds_something(&response) {
                return Ok((response, None));
            }
            response
        }
    };
    groups.end_group();
    let is_far = all || round_trip >= NEAR;
    if is_far && most > 0 && !groups.ready.is_empty() && groups.save_lookups() {
        while told.unanswered.len() >= most {
            told.take(dst)?;
        }
        told.send(dst, &mut groups, how.rule)?;
    }
    Ok((reply, told.sent.is_some().then_some(told)))
}

/// Whether the destination is a directory that was there, and not empty.
fn holds_something(response: &Response) -> bool {
    let Response::DestinationPrepared(prepared) = response else {
        return false;
    };
    let entry = prepared.entry.as_ref();
    let is_directory = entry.is_some_and(|entry| entry.kind == Kind::Dir);
    let selected = prepared.selected.as_ref().filter(|_| is_directory);
    selected.is_some_and(|it| it.ticket.is_some() && !it.holds_nothing(entry))
}
