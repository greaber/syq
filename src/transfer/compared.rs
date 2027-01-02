//! The sender's part of `tree_digest`: an upload tells the receiver what it has read
//! of a larger source while that prepares the destination.
//!
//! The planner looks up batch by batch what is there (`early_lookups`), which takes
//! many round trips for a large folder to a distant server, as all its names go one
//! way and all its metadata the other. But mostly a folder that is copied again has
//! hardly changed. So the scan of the source begins before the destination is
//! prepared, and the request for that is followed by digests of the directories that
//! the scan has read by then. The receiver only answers which of its own directories
//! are the same (`ComparedGroup`). One ordinary lookup then asks about what is in those
//! that differ, if that is not too much, before the plan begins (`Told::settle`).
//!
//! The planner plans all entries as ever. It only takes what it knows from here
//! instead of looking it up (`Planner::compared_entry`). An entry in a directory that
//! is the same then looks like its source. What the plan needs beyond that, such as
//! its inode, is not known, and there is nothing that it could be needed for: the
//! copy requests nothing for such an entry, nor for its directory.
//!
//! What a later request of the same copy changes is not in there, either. That does
//! not matter. Each request is about an entry that is planned then, and no other entry
//! depends on it: the lookup fails if anything could hide an entry from it, and no
//! entry that differs is in a directory that is the same. A file with several names is
//! never changed in place (`fsops::vouch`), so that another name keeps what it has. But
//! it has fewer names after that. So what was looked up of one counts only until
//! something else was requested, as with early lookups.
//!
//! Where only owners or groups differ, an entry looks like its source except for these.
//! Such a directory counts as the same if the receiver's account can set none of them
//! (`ComparedGroup::SameButOwner`).

use super::*;
use crate::conn::PendingReply;
use crate::proto::{CompareRule, ComparedGroup, DirectoryGroup};
use crate::scan::{PeekedPart, Shown};
use crate::tree_digest::{Digester, GroupDigester};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// Directories are compared together until they have so many entries, so that the
/// digests of small ones take less than the names of these.
const GROUP: usize = 128;
/// The entries that the first request is about, and the others, about. There can only be
/// a few at once (`Conn::reply_queue`).
const FIRST: usize = 2 * crate::scan::BATCH;
const NEXT: usize = 4 * FIRST;
/// The most bytes of names in a request, about. A group ends with as many, too.
const REQUEST_BYTES: usize = 1 << 20;
/// The most memory for what is read before the plan begins. What the scan has found
/// besides is not counted, so that a copy takes up to about 30 MiB more in all.
const MOST_BYTES: usize = 24 << 20;
/// Entries that the planner looks up in one round trip.
const PER_ROUND_TRIP: usize = crate::scan::AHEAD * crate::scan::BATCH;
/// A server so near answers lookups about as fast as they are made.
const NEAR: Duration = Duration::from_millis(5);
const LOOK_EVERY: Duration = Duration::from_millis(1);
/// How long a round trip may take if none has been timed yet. Nearer servers mostly have
/// answered before anything is told.
const UNKNOWN: Duration = Duration::from_millis(100);
/// Entries in directories that are not the same that are looked up before the plan
/// begins: as many as the planner would begin with.
const LOOKED_UP: usize = crate::scan::BATCH;
/// The same if most directories are the same. Then this is probably all.
const LOOKED_UP_AT_MOST: usize = 4 * crate::scan::BATCH;

/// What a copy does with an entry of its source.
pub(super) enum Takes {
    /// It certainly takes it, so the receiver learns its name in any case.
    It,
    /// The destination doesn't have it either, unless it has more than the source.
    Nothing,
    /// That depends on more than what is compared. The plan may leave it out.
    OnlyByPlan,
}

/// Tells what the copy does with an entry.
pub(super) type Judge<'a> = dyn Fn(&Entry) -> Takes + 'a;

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
        Kind::File => Takes::It,
        Kind::Symlink if opts.links => Takes::It,
        Kind::Symlink | Kind::Other => Takes::Nothing,
        _ if opts.devices => Takes::OnlyByPlan,
        _ => Takes::Nothing,
    }
}

/// How a copy compares directories.
pub(super) struct Comparing<'a> {
    pub rule: CompareRule,
    /// Where the only source goes.
    pub target: &'a [u8],
    pub takes: &'a Judge<'a>,
}

/// A directory of the source.
struct Read {
    description: Digester,
    /// See `DirectoryGroup::gids`.
    gids: Vec<u32>,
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
    group_bytes: usize,
    digests: GroupDigester,
    ready: VecDeque<DirectoryGroup>,
    ready_entries: usize,
    ready_bytes: usize,
    /// Entries of the directories that are told, and of those that the plan has to look at.
    told: usize,
    left: usize,
    /// A request has been made.
    began: bool,
}

fn no_group() -> DirectoryGroup {
    DirectoryGroup {
        directories: Vec::new(),
        entries: 0,
        digests: Default::default(),
        gids: Default::default(),
    }
}

impl<'a> Groups<'a> {
    fn new(how: &'a Comparing<'a>) -> Self {
        Self {
            how,
            reading: BTreeMap::new(),
            current: PathBytes::new(),
            group: no_group(),
            group_bytes: 0,
            digests: GroupDigester::default(),
            ready: VecDeque::new(),
            ready_entries: 0,
            ready_bytes: 0,
            told: 0,
            left: 0,
            began: false,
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
            let takes = (self.how.takes)(entry);
            if matches!(takes, Takes::It) && entry.kind != Kind::Dir {
                note_group(&mut read.gids, self.how.rule, entry);
            }
            read.entries += u32::from(matches!(takes, Takes::It | Takes::OnlyByPlan));
            read.special |= match takes {
                Takes::It => !read.description.add(split_name(&entry.path).1, entry),
                Takes::Nothing => false,
                Takes::OnlyByPlan => true,
            };
        }
        if entry.kind == Kind::Dir {
            let mut gids = Vec::new();
            note_group(&mut gids, self.how.rule, entry);
            let read = Read {
                description: Digester::new(self.how.rule, entry),
                gids,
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
        self.group_bytes += path.len();
        self.group.directories.push(path);
        self.group.entries += read.entries;
        for gid in read.gids {
            add_group(&mut self.group.gids, gid);
        }
        self.digests.add(read.description.finish());
        if group_entries(&self.group) >= GROUP || self.group_bytes >= REQUEST_BYTES {
            self.end_group();
        }
    }

    fn end_group(&mut self) {
        if self.group.directories.is_empty() {
            return;
        }
        let mut group = std::mem::replace(&mut self.group, no_group());
        group.digests = std::mem::take(&mut self.digests).finish();
        self.ready_entries += group_entries(&group);
        self.ready_bytes += std::mem::take(&mut self.group_bytes);
        self.ready.push_back(group);
    }

    /// Take what the next request is about, if there is enough for that or if this
    /// is `all` that comes.
    fn next_request(&mut self, all: bool) -> Option<Vec<DirectoryGroup>> {
        let enough = if self.began { NEXT } else { FIRST };
        let is_enough = self.ready_entries >= enough || self.ready_bytes >= REQUEST_BYTES;
        if self.ready.is_empty() || !self.save_lookups() || !(all || is_enough) {
            return None;
        }
        let (mut entries, mut bytes) = (0, 0);
        let mut next = Vec::new();
        while let Some(group) = self.ready.pop_front() {
            entries += group_entries(&group);
            bytes += group.directories.iter().map(Vec::len).sum::<usize>();
            next.push(group);
            if entries >= enough || bytes >= REQUEST_BYTES {
                break;
            }
        }
        self.ready_entries -= entries;
        self.ready_bytes -= bytes;
        self.began = true;
        Some(next)
    }
}

/// Remember the group of this entry if the receiver has to know it.
fn note_group(gids: &mut Vec<u32>, rule: CompareRule, entry: &Entry) {
    let compared = match entry.kind {
        Kind::Dir => rule.directory_flags,
        Kind::File => rule.file_flags,
        _ => rule.link_flags,
    };
    if rule.tells_owner && compared & flags::GROUP != 0 {
        add_group(gids, entry.gid);
    }
}

fn add_group(gids: &mut Vec<u32>, gid: u32) {
    if gids.len() <= DirectoryGroup::MOST_GIDS && !gids.contains(&gid) {
        gids.push(gid);
    }
}

fn group_entries(group: &DirectoryGroup) -> usize {
    group.entries as usize + group.directories.len()
}

/// What an upload has told the receiver of its source, until the plan begins.
#[derive(Default)]
pub(super) struct Told {
    /// The directories of each group in a request, and the reply to that.
    unanswered: VecDeque<(Vec<Vec<PathBytes>>, PendingReply)>,
    /// The directories that are the same, and those that may differ. Everything in one
    /// that is the same can have another user and group than in the source, which are
    /// these then.
    same: HashMap<PathBytes, Option<(u32, u32)>>,
    others: HashSet<PathBytes>,
    /// Groups that are the same, and all that were answered.
    groups: (usize, usize),
    /// How much of the scan was read.
    parts: usize,
}

impl Told {
    fn send(
        &mut self,
        dst: &mut dyn Conn,
        groups: Vec<DirectoryGroup>,
        (rule, round_trip): (CompareRule, Option<Duration>),
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_COMPARED_DIRECTORIES",
            format_args!(
                "told {}",
                groups.iter().map(|it| it.directories.len()).sum::<usize>()
            ),
        );
        // For so long the lookups of the planner would be no faster.
        let entries: usize = groups.iter().map(group_entries).sum();
        let round_trips = (entries as f64 / PER_ROUND_TRIP as f64).max(1.0);
        let told = groups.iter().map(|group| group.directories.clone());
        let told = told.collect();
        let reply = dst.send_pending(Request::CompareDirectories {
            groups,
            rule,
            most: round_trip.unwrap_or(UNKNOWN).mul_f64(round_trips),
        })?;
        self.unanswered.push_back((told, reply));
        Ok(())
    }

    /// Take the next answer.
    fn take(&mut self, dst: &mut dyn Conn) -> Result<()> {
        let Some((told, reply)) = self.unanswered.pop_front() else {
            return Ok(());
        };
        let groups = match ok(dst.take_reply(reply)?, "compare directories")? {
            Response::DirectoriesCompared(groups) if groups.len() == told.len() => groups,
            other => bail!("unexpected response {other:?}"),
        };
        self.groups.1 += groups.len();
        for (directories, group) in told.into_iter().zip(groups) {
            let owner = match group {
                ComparedGroup::Same => None,
                ComparedGroup::SameButOwner { uid, gid } => Some((uid, gid)),
                ComparedGroup::Differs => {
                    self.others.extend(directories);
                    continue;
                }
            };
            self.groups.0 += 1;
            let directories = directories.into_iter();
            self.same.extend(directories.map(|path| (path, owner)));
        }
        Ok(())
    }

    fn mostly_differs(&self) -> bool {
        self.groups.0 * 2 < self.groups.1
    }

    /// Nobody needs the answers.
    pub(super) fn discard(self, dst: &mut dyn Conn) {
        for (_, reply) in self.unanswered {
            dst.discard_reply(reply);
        }
    }

    /// Wait for the answers, which takes no longer than a first lookup would, and look up
    /// what the source `src` has of the directories that differ. It goes beneath `target`.
    /// The planner goes on with the others at once.
    pub(super) fn settle(
        mut self,
        src: &mut dyn Conn,
        dst: &mut dyn Conn,
        (target, takes): (&[u8], &Judge<'_>),
        preview: bool,
    ) -> Result<Compared> {
        while !self.unanswered.is_empty() {
            self.take(dst)?;
        }
        let (mut directories, mut others, mut bytes) = (Vec::new(), Vec::new(), 0);
        let most = match self.mostly_differs() {
            true => LOOKED_UP,
            false => LOOKED_UP_AT_MOST,
        };
        let parts = match self.others.is_empty() {
            true => 0,
            false => self.parts,
        };
        'parts: for part in 0..parts {
            let PeekedPart::Shown(shown, _) = src.peek_scan_part(part, Instant::now()) else {
                break;
            };
            for it in shown {
                let Shown::Entry(entry) = it else {
                    continue;
                };
                // The planner asks about anything else, as the receiver must not learn
                // the name of what the plan leaves out.
                if !matches!(takes(entry), Takes::It) {
                    continue;
                }
                let path = join(target, &entry.path);
                if !self.others.contains(directory_of(&path, entry)) {
                    continue;
                }
                bytes += path.len();
                match entry.kind {
                    Kind::Dir => directories.push(path),
                    _ => others.push(path),
                }
                if directories.len() + others.len() >= most || bytes > SOURCE_BATCH_PATH_BYTES {
                    break 'parts;
                }
            }
        }
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_COMPARED_DIRECTORIES",
            format_args!("same {} of {}", self.groups.0, self.groups.1),
        );
        let mut looked_up = HashMap::new();
        if !directories.is_empty() || !others.is_empty() {
            // It fails if something can't be inspected, as that can be there. A preview
            // asks for all in one way (`planner::batch_lookup`).
            if preview {
                directories.append(&mut others);
            }
            let request = Request::plan_batch(&directories, &others, true);
            let response = request.map(|request| dst.call(request)).transpose()?;
            match response {
                Some(Response::BatchPlan {
                    directories: found,
                    others: found_others,
                }) => {
                    let is_all = found_others
                        .as_ref()
                        .is_none_or(|it| it.len() == others.len());
                    ensure!(
                        found.len() == directories.len() && is_all,
                        "a lookup left out names"
                    );
                    let found = found.into_iter().chain(found_others.into_iter().flatten());
                    looked_up.extend(directories.into_iter().chain(others).zip(found));
                }
                // The planner asks itself, and reports what fails.
                None
                | Some(
                    Response::BatchPlanDeferred | Response::Err(_) | Response::EndpointError(_),
                ) => {}
                Some(other) => bail!("unexpected response {other:?}"),
            }
        }
        Ok(Compared {
            same: self.same,
            looked_up,
            sent: dst.requests_sent().unwrap_or_default(),
        })
    }
}

/// What is known of the destination before the planner looks anything up.
pub(super) struct Compared {
    same: HashMap<PathBytes, Option<(u32, u32)>>,
    looked_up: HashMap<PathBytes, Option<Entry>>,
    /// How many requests the destination had been sent by then.
    sent: u64,
}

impl Compared {
    /// Everything that was looked up and found.
    pub(super) fn found(&self) -> impl Iterator<Item = &Entry> {
        self.looked_up.values().flatten()
    }

    /// What is at `dst`, where `source` goes, if that is known. `sent` is how many
    /// other requests the destination has been sent by now, unless these change nothing.
    pub(super) fn known(&self, dst: &[u8], source: &Entry, sent: Option<u64>) -> Option<Known<'_>> {
        if let Some(owner) = self.same.get(directory_of(dst, source)) {
            return Some(Known::Like(*owner));
        }
        let found = self.looked_up.get(dst)?.as_ref();
        let has_names = found.is_some_and(|it| it.kind != Kind::Dir && it.nlink > 1);
        let counts = !has_names || sent.is_none_or(|sent| sent == self.sent);
        counts.then_some(Known::LookedUp(found))
    }
}

/// What is known of a place at the destination.
pub(super) enum Known<'c> {
    /// It looks like its source, but can have this user and group instead.
    Like(Option<(u32, u32)>),
    LookedUp(Option<&'c Entry>),
}

/// The directory whose comparison tells of this entry. One that is a directory is told
/// by itself.
fn directory_of<'p>(path: &'p [u8], source: &Entry) -> &'p [u8] {
    match source.kind {
        Kind::Dir => path,
        _ => super::directory_stream::parent_of(path).unwrap_or_default(),
    }
}

/// The entry at the destination of `source` in a directory that is the same, as far
/// as the copy compares it, with this user and group if they are others. It has an
/// identity that no other one has (`is_like`).
pub(super) fn like(source: &Entry, owner: Option<(u32, u32)>) -> Entry {
    let (uid, gid) = owner.unwrap_or((source.uid, source.gid));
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
        uid,
        gid,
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

/// Whether this entry was not looked up, but is known to look like its source, except
/// for an owner and a group that stay.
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
    // That is mostly known by now from an earlier reply.
    let is_near = |round_trip| round_trip < NEAR;
    if !all && dst.timed_round_trip().is_some_and(is_near) {
        return Ok((dst.take_reply(prepared)?, None));
    }
    // Nor does it matter to them how long the receiver takes.
    let time_for = |round_trip| match all {
        true => Some(Duration::from_secs(60)),
        false => round_trip,
    };
    let began = Instant::now();
    let (mut groups, mut told) = (Groups::new(how), Told::default());
    // The reply about the destination is one of those that wait.
    let places = dst.reply_queue().unwrap_or(1).saturating_sub(1);
    if places == 0 {
        return Ok((dst.take_reply(prepared)?, None));
    }
    let mut waiting = Some(prepared);
    let mut reply = None;
    let mut round_trip = None;
    let (mut entries, mut bytes) = (0, 0);
    // Nothing more is read, as that was all or as it takes too much memory.
    let (mut done, mut is_full) = (false, false);
    // There is nothing to do until the next reply.
    let mut waits = false;
    loop {
        if let Some(pending) = waiting.take() {
            if std::mem::take(&mut waits) || dst.reply_has_arrived(&pending)? {
                let response = dst.take_reply(pending)?;
                round_trip = Some(began.elapsed());
                if !holds_something(&response) {
                    told.discard(dst);
                    return Ok((response, None));
                }
                reply = Some(response);
            } else {
                waiting = Some(pending);
            }
        }
        while let Some((_, pending)) = told.unanswered.front() {
            if !std::mem::take(&mut waits) && !dst.reply_has_arrived(pending)? {
                break;
            }
            told.take(dst)?;
        }
        // The plan waits for each answer, and could look up about as many in that time. So
        // a few entries are not worth a request of their own, unless they are all there is.
        let costs_time = round_trip.is_some() || is_full;
        let is_alone = told.groups.1 == 0 && told.unanswered.is_empty();
        let is_little = !all && costs_time && is_alone && groups.ready_entries <= LOOKED_UP;
        while told.unanswered.len() < places && !is_little {
            let Some(next) = groups.next_request(done) else {
                break;
            };
            told.send(dst, next, (how.rule, time_for(round_trip)))?;
        }
        if done && (groups.ready.is_empty() || !groups.save_lookups() || is_little) {
            break;
        }
        if let Some(round_trip) = round_trip.filter(|_| !all) {
            let pace = entries as f64 * round_trip.as_secs_f64();
            let is_fast = pace > PER_ROUND_TRIP as f64 * began.elapsed().as_secs_f64();
            if is_near(round_trip) || !is_fast || told.mostly_differs() {
                break;
            }
        }
        if done {
            // There is no room for the next request.
            waits = true;
            continue;
        }
        match src.peek_scan_part(told.parts, Instant::now() + LOOK_EVERY) {
            PeekedPart::Shown(shown, is_last) => {
                told.parts += 1;
                let mut left = HashMap::new();
                for it in shown {
                    match it {
                        Shown::Entry(entry) => {
                            entries += 1;
                            bytes += entry.size_hint();
                            if entry.kind == Kind::Dir {
                                bytes += how.target.len() + entry.path.len();
                            }
                            groups.see(entry);
                        }
                        Shown::More(directory, names) => {
                            groups.has_more(directory);
                            left.insert(directory, names);
                        }
                    }
                }
                // Without room for what is left of large directories, which comes next,
                // no other one will be complete, either.
                let left = left.into_values().sum::<usize>() * (bytes / entries.max(1));
                is_full = !is_last && bytes + left >= MOST_BYTES;
                if is_last {
                    groups.end();
                } else if is_full {
                    groups.end_group();
                }
                done = is_last || is_full;
            }
            PeekedPart::NotYet => {}
            PeekedPart::No => break,
        }
    }
    let reply = match (reply, waiting) {
        (Some(reply), _) => reply,
        (None, pending) => {
            let response = dst.take_reply(pending.expect("it was not taken"))?;
            if !holds_something(&response) {
                told.discard(dst);
                return Ok((response, None));
            }
            response
        }
    };
    let has_told = told.groups.1 > 0 || !told.unanswered.is_empty();
    Ok((reply, has_told.then_some(told)))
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

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: CompareRule = CompareRule {
        file_flags: 0,
        link_flags: 0,
        directory_flags: 0,
        nanoseconds: false,
        tells_owner: false,
    };

    fn entry(path: &str, kind: Kind) -> Entry {
        let mut entry = crate::scan::tests::entry();
        (entry.path, entry.kind, entry.ino) = (path.into(), kind, 5);
        entry
    }

    /// A receiver that answers with what comes next, and a source that has been scanned.
    #[derive(Default)]
    struct Peer {
        next: VecDeque<Response>,
        scan: Vec<Entry>,
        requests: Vec<Request>,
        taken: usize,
        /// Entries in a part of the scan, how often a reply has not arrived yet, and how
        /// many can wait.
        part: usize,
        late: usize,
        places: usize,
        /// Of this directory the first part announces more, twice.
        more: Option<(PathBytes, usize)>,
    }

    impl Conn for Peer {
        fn send(&mut self, _: Request) -> Result<()> {
            unreachable!()
        }
        fn recv(&mut self) -> Result<Response> {
            unreachable!()
        }
        fn call(&mut self, request: Request) -> Result<Response> {
            let pending = self.send_pending(request)?;
            self.take_reply(pending)
        }
        fn send_pending(&mut self, request: Request) -> Result<PendingReply> {
            self.requests.push(request);
            Ok(PendingReply::Ready(self.next.pop_front().unwrap()))
        }
        fn take_reply(&mut self, pending: PendingReply) -> Result<Response> {
            self.taken += 1;
            match pending {
                PendingReply::Ready(response) => Ok(response),
                _ => unreachable!(),
            }
        }
        fn requests_sent(&self) -> Option<u64> {
            Some(self.requests.len() as u64)
        }
        fn reply_has_arrived(&mut self, _: &PendingReply) -> Result<bool> {
            self.late = self.late.saturating_sub(1);
            Ok(self.late == 0)
        }
        fn reply_queue(&self) -> Option<usize> {
            Some(self.places)
        }
        fn peek_scan_part(&mut self, number: usize, _: Instant) -> PeekedPart<'_> {
            let mut parts = self.scan.chunks(self.part.max(4)).skip(number);
            let Some(shown) = parts.next() else {
                return PeekedPart::NotYet;
            };
            let more = self.more.iter().filter(|_| number == 0);
            let more = more.map(|(path, names)| Shown::More(path, *names));
            let more = more.flat_map(|it| [it.clone(), it]);
            PeekedPart::Shown(shown.iter().map(Shown::Entry).chain(more).collect(), false)
        }
        fn scan(
            &mut self,
            _: &[u8],
            _: Option<&RegisteredPath>,
            _: bool,
            _: &[String],
            _: bool,
            _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
            _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
            _: &mut dyn FnMut(crate::proto::ScanWarning),
        ) -> Result<u64> {
            unreachable!()
        }
        fn native_remove(
            &mut self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            _: &[NativeRemoveSelection],
            _: bool,
            _: bool,
            _: usize,
            _: &mut dyn FnMut(Vec<String>) -> Result<()>,
            _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
        ) -> Result<()> {
            unreachable!()
        }
    }

    /// What is in a directory whose owners stay keeps what the receiver has told.
    #[test]
    fn owners_that_stay_are_known() {
        let answers = [
            ComparedGroup::SameButOwner { uid: 7, gid: 8 },
            ComparedGroup::Differs,
            ComparedGroup::Same,
        ];
        let answers = answers.map(|group| Response::DirectoriesCompared(vec![group]));
        let found = Response::BatchPlan {
            directories: vec![Some(entry("", Kind::Dir))],
            others: Some(vec![None; 2]),
        };
        let (settled, dst) = settled_with(answers.into(), found);
        assert_eq!(looked_up(&dst), ["to/b", "to/b/one", "to/b/two"]);
        let compared = settled.unwrap();
        let (directory, file) = (entry("", Kind::Dir), entry("", Kind::File));
        for (path, source, owner) in [
            ("to/a", &directory, Some(Some((7, 8)))),
            ("to/a/one", &file, Some(Some((7, 8)))),
            ("to/b", &directory, None),
            ("to/b/one", &file, None),
            ("to/c/one", &file, Some(None)),
        ] {
            let known = compared.known(path.as_bytes(), source, Some(4)).unwrap();
            let found = match known {
                Known::Like(owner) => Some(owner),
                Known::LookedUp(_) => None,
            };
            assert_eq!(found, owner, "{path}");
        }
    }

    /// The receiver learns which groups it would have to set, and of no others.
    #[test]
    fn the_groups_of_what_the_copy_takes_are_told() {
        let rule = |flags, tells_owner| CompareRule {
            file_flags: flags,
            link_flags: flags,
            tells_owner,
            ..RULE
        };
        let takes = |entry: &Entry| match entry.path.ends_with(b"left-out") {
            true => Takes::Nothing,
            false => Takes::It,
        };
        for (flags, tells_owner, expected) in [
            (flags::GROUP, true, &[3, 4][..]),
            (flags::GROUP, false, &[]),
            (flags::OWNER, true, &[]),
        ] {
            let how = Comparing {
                rule: rule(flags, tells_owner),
                target: b"to",
                takes: &takes,
            };
            let mut groups = Groups::new(&how);
            for (path, kind, gid) in [
                ("", Kind::Dir, 1),
                ("a", Kind::Dir, 2),
                ("one", Kind::File, 3),
                ("a/left-out", Kind::File, 5),
                ("a/two", Kind::File, 4),
                ("a/zwei", Kind::File, 4),
            ] {
                groups.see(&Entry {
                    gid,
                    ..entry(path, kind)
                });
            }
            groups.end();
            let told = groups.next_request(true).unwrap();
            assert_eq!(told.len(), 1);
            assert!(told[0].gids.iter().eq(expected), "{:?}", told[0].gids);
        }
        // There is an end to it, and the receiver sees that it has come.
        let mut gids = Vec::new();
        (0..1000).for_each(|gid| add_group(&mut gids, gid));
        assert_eq!(gids.len(), DirectoryGroup::MOST_GIDS + 1);
    }

    fn compared(same: &[bool]) -> Response {
        let group = |same: &bool| match same {
            true => ComparedGroup::Same,
            false => ComparedGroup::Differs,
        };
        Response::DirectoriesCompared(same.iter().map(group).collect())
    }

    /// Settle what was told of `to/a`, `to/b` and `to/c`, each in a request of its own.
    fn settled(answers: Vec<Response>) -> (Result<Compared>, Peer) {
        let mut src = Peer::default();
        src.scan.push(entry("", Kind::Dir));
        for directory in ["a", "b", "c"] {
            src.scan.push(entry(directory, Kind::Dir));
            let file = |name| entry(&format!("{directory}/{name}"), Kind::File);
            src.scan
                .extend([file("one"), file("two"), file("left-out")]);
        }
        let mut dst = Peer {
            next: answers.into(),
            ..Default::default()
        };
        let mut told = Told {
            parts: src.scan.chunks(4).count(),
            ..Default::default()
        };
        for directory in ["to/a", "to/b", "to/c"] {
            let group = DirectoryGroup {
                directories: vec![directory.into()],
                ..no_group()
            };
            told.send(&mut dst, vec![group], (RULE, None)).unwrap();
        }
        let takes = |entry: &Entry| match entry.path.ends_with(b"left-out") {
            true => Takes::Nothing,
            false => Takes::It,
        };
        let settled = told.settle(&mut src, &mut dst, (b"to", &takes), false);
        (settled, dst)
    }

    fn looked_up(dst: &Peer) -> Vec<String> {
        let Some(Request::PlanBatch {
            directories,
            others,
            strict_metadata: true,
        }) = dst.requests.last()
        else {
            panic!("nothing was looked up strictly");
        };
        let paths = directories.iter().chain(others);
        paths
            .map(|path| String::from_utf8(path.clone()).unwrap())
            .collect()
    }

    #[test]
    fn one_lookup_asks_about_what_is_in_directories_that_differ() {
        let (twice, file) = (entry("", Kind::File), entry("", Kind::File));
        let twice = Entry { nlink: 2, ..twice };
        let (settled, dst) = settled(vec![
            compared(&[true]),
            compared(&[false]),
            compared(&[true]),
            Response::BatchPlan {
                directories: vec![None],
                others: Some(vec![Some(twice), Some(file)]),
            },
        ]);
        assert_eq!(looked_up(&dst), ["to/b", "to/b/one", "to/b/two"]);
        let compared = settled.unwrap();
        assert_eq!(compared.found().count(), 2);
        let find = |path: &str, kind, sent| {
            let known = compared.known(path.as_bytes(), &entry("", kind), sent);
            known.map(|known| match known {
                Known::Like(_) => Some(true),
                Known::LookedUp(found) => found.map(|_| false),
            })
        };
        let same = Some(Some(true));
        let differs = Some(Some(false));
        // Until something else is requested, in a preview, and after that.
        for (sent, counts) in [(Some(4), true), (None, true), (Some(5), false)] {
            assert_eq!(find("to/a", Kind::Dir, sent), same);
            assert_eq!(find("to/a/one", Kind::File, sent), same);
            assert_eq!(find("to/b", Kind::Dir, sent), Some(None));
            assert_eq!(find("to/b/two", Kind::File, sent), differs);
            // This one has other names.
            assert_eq!(
                find("to/b/one", Kind::File, sent),
                differs.filter(|_| counts)
            );
            assert_eq!(find("to/c/one", Kind::File, sent), same);
            // Nobody was asked about these. The first was not told, as something in it is
            // not compared, or there is more of it.
            assert_eq!(find("to", Kind::Dir, sent), None);
            assert_eq!(find("to/b/three", Kind::File, sent), None);
            assert_eq!(find("elsewhere/one", Kind::File, sent), None);
        }
    }

    /// Where most has changed, no more is looked up than the planner would begin with.
    #[test]
    fn more_is_looked_up_if_most_directories_are_the_same() {
        for (same, most) in [(1, LOOKED_UP_AT_MOST), (0, LOOKED_UP)] {
            let mut src = Peer::default();
            src.scan.push(entry("", Kind::Dir));
            let names = (0..LOOKED_UP_AT_MOST + 10).map(|index| format!("{index:06}"));
            src.scan.extend(names.map(|name| entry(&name, Kind::File)));
            let mut told = Told {
                groups: (same, 2),
                parts: src.scan.chunks(4).count(),
                ..Default::default()
            };
            told.same.insert("elsewhere".into(), None);
            told.others.insert("to".into());
            let mut dst = Peer {
                next: [Response::BatchPlanDeferred].into(),
                ..Default::default()
            };
            let takes = |_: &Entry| Takes::It;
            told.settle(&mut src, &mut dst, (b"to", &takes), false)
                .unwrap();
            assert_eq!(looked_up(&dst).len(), most);
        }
    }

    #[test]
    fn the_planner_asks_what_the_lookup_cannot_tell() {
        let all = || vec![compared(&[true]), compared(&[false]), compared(&[false])];
        for failed in [
            Response::Err("denied".into()),
            Response::BatchPlanDeferred,
            // A directory can't be searched.
            Response::BatchPlan {
                directories: vec![None; 2],
                others: None,
            },
        ] {
            let (settled, _) = settled_with(all(), failed);
            let settled = settled.unwrap();
            let file = entry("", Kind::File);
            let known = |path: &[u8]| settled.known(path, &file, Some(4)).is_some();
            assert!(!known(b"to/b/one") && known(b"to/a/one"));
        }
    }

    fn settled_with(mut answers: Vec<Response>, last: Response) -> (Result<Compared>, Peer) {
        answers.push(last);
        settled(answers)
    }

    /// A receiver that breaks the protocol ends the copy, whichever answer it is.
    #[test]
    fn an_answer_about_other_groups_is_an_error() {
        for wrong in [
            compared(&[]),
            compared(&[false, false]),
            Response::Ok,
            Response::Err("no".into()),
        ] {
            for place in 0..2 {
                let mut answers = vec![compared(&[true]); 3];
                answers[place] = wrong.clone();
                let (settled, _) = settled(answers);
                assert!(settled.is_err(), "{wrong:?} at {place}");
            }
        }
        let short = |directories: usize, others: usize| Response::BatchPlan {
            directories: vec![None; directories],
            others: Some(vec![None; others]),
        };
        for (answer, is_right) in [
            (short(1, 2), true),
            (short(0, 3), false),
            (short(1, 1), false),
            (Response::Ok, false),
            (compared(&[]), false),
        ] {
            let answers = vec![compared(&[true]), compared(&[true]), compared(&[false])];
            assert_eq!(settled_with(answers, answer).0.is_ok(), is_right);
        }
    }

    /// What a receiver answers about a destination that holds something.
    fn prepared() -> Response {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("something"), b"").unwrap();
        crate::fsops::FsOps::new().handle(&Request::PrepareDestination {
            root: temp.path().as_os_str().as_bytes().to_vec(),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: false,
            create: None,
            names: None,
            ahead: None,
        })
    }

    /// The first answer comes when more is read than one request is about, but too
    /// little for the time that has passed. Then the planner asks about the rest.
    #[test]
    fn nothing_more_is_compared_once_lookups_are_faster() {
        let directories = FIRST / GROUP + 20;
        let mut src = Peer {
            part: FIRST + 10 * GROUP + directories,
            ..Default::default()
        };
        src.scan.push(entry("", Kind::Dir));
        let name = |directory| format!("{directory:03}");
        src.scan
            .extend((0..directories).map(|it| entry(&name(it), Kind::Dir)));
        for directory in (0..directories).map(name) {
            let files = (0..GROUP - 1).map(|file| format!("{directory}/{file}"));
            src.scan.extend(files.map(|file| entry(&file, Kind::File)));
        }
        for (late, places) in [(3, 4), (3, 1)] {
            let comparing = Comparing {
                rule: RULE,
                target: b"to",
                takes: &|_| Takes::It,
            };
            let mut dst = Peer {
                late,
                places,
                next: [compared(&[true; FIRST / GROUP])].into(),
                ..Default::default()
            };
            let prepared = PendingReply::Ready(prepared());
            let (reply, told) = compare_ahead(&mut src, &mut dst, prepared, &comparing).unwrap();
            assert!(matches!(reply, Response::DestinationPrepared(_)));
            // Without room for more than one reply nothing can be told meanwhile.
            let requests = if places == 1 { 0 } else { 1 };
            assert_eq!(dst.requests.len(), requests);
            assert_eq!(told.is_some(), places > 1);
        }
    }

    /// Only the root is complete, and the plan has to look up most of the source anyway.
    #[test]
    fn a_few_directories_of_a_source_that_is_too_large_are_not_compared() {
        let comparing = Comparing {
            rule: RULE,
            target: b"to",
            takes: &|_| Takes::It,
        };
        let mut src = Peer::default();
        src.scan
            .extend([entry("", Kind::Dir), entry("a", Kind::Dir)]);
        let long = "x".repeat(MOST_BYTES / 8);
        let files = (0..10).map(|index| entry(&format!("a/{index}{long}"), Kind::File));
        src.scan.extend(files);
        let mut dst = Peer {
            late: 100,
            places: 4,
            ..Default::default()
        };
        let prepared = PendingReply::Ready(prepared());
        let (_, told) = compare_ahead(&mut src, &mut dst, prepared, &comparing).unwrap();
        assert!(told.is_none() && dst.requests.is_empty());
    }

    /// A large directory is announced after each part of it, and what is left of it counts
    /// once.
    #[test]
    fn what_is_left_of_a_directory_counts_once() {
        let comparing = Comparing {
            rule: RULE,
            target: b"to",
            takes: &|_| Takes::It,
        };
        let directories = FIRST / GROUP + 1;
        let mut src = Peer {
            part: 2,
            // There is room for these, but not for twice as many.
            more: Some((PathBytes::new(), MOST_BYTES * 2 / 3 / Entry::FIXED_SIZE)),
            ..Default::default()
        };
        src.scan.push(entry("", Kind::Dir));
        let name = |directory| format!("{directory:03}");
        src.scan
            .extend((0..directories).map(|it| entry(&name(it), Kind::Dir)));
        for directory in (0..directories).map(name) {
            let files = (0..GROUP - 1).map(|file| format!("{directory}/{file}"));
            src.scan.extend(files.map(|file| entry(&file, Kind::File)));
        }
        let mut dst = Peer {
            late: 100_000,
            places: 4,
            next: [compared(&[true; FIRST / GROUP])].into(),
            ..Default::default()
        };
        // It goes on until the reply comes.
        let prepared = PendingReply::Ready(prepared());
        let (_, told) = compare_ahead(&mut src, &mut dst, prepared, &comparing).unwrap();
        assert!(told.is_some());
        assert_eq!(dst.requests.len(), 1);
    }

    /// The names of directories count as what the scan has read, and so they do in a
    /// group, which goes in one message.
    #[test]
    fn a_group_ends_before_its_names_take_too_much() {
        let comparing = Comparing {
            rule: RULE,
            target: &vec![b'x'; REQUEST_BYTES / 4],
            takes: &|_| Takes::It,
        };
        let mut groups = Groups::new(&comparing);
        for name in ["", "a", "b", "c", "d", "e", "f"] {
            groups.see(&entry(name, Kind::Dir));
        }
        groups.end();
        let sizes = groups.ready.iter().map(|group| group.directories.len());
        assert_eq!(sizes.collect::<Vec<_>>(), [4, 3]);
        assert!(groups.ready_bytes > 7 * REQUEST_BYTES / 4);
    }

    /// However many directories a scan finds, each is told once, in requests that fit
    /// into a message.
    #[test]
    fn many_directories_with_long_names_are_told_in_several_requests() {
        let comparing = Comparing {
            rule: RULE,
            target: b"to",
            takes: &|_| Takes::It,
        };
        let mut groups = Groups::new(&comparing);
        groups.see(&entry("", Kind::Dir));
        let count = 30_000;
        for index in 0..count {
            groups.see(&entry(&format!("{index:05}{}", "x".repeat(245)), Kind::Dir));
        }
        groups.end();
        let mut seen = std::collections::HashSet::new();
        let mut requests = 0;
        while let Some(next) = groups.next_request(true) {
            requests += 1;
            let directories = next.iter().flat_map(|group| group.directories.clone());
            assert!(directories.clone().map(|path| path.len()).sum::<usize>() < 2 * REQUEST_BYTES);
            assert!(next.iter().map(group_entries).sum::<usize>() < NEXT + 2 * count);
            directories.for_each(|path| assert!(seen.insert(path)));
        }
        assert!(requests > 5, "{requests}");
        assert_eq!(seen.len(), count + 1);
        assert_eq!((groups.ready_entries, groups.ready_bytes), (0, 0));
    }

    /// A directory with something that only the plan can compare is not told, and if
    /// that is most of a source, nothing is.
    #[test]
    fn what_only_the_plan_can_compare_is_left_to_it() {
        for (names, told) in [
            (&["a/fifo", "b/1", "b/2"][..], Some(vec!["to", "to/b"])),
            (&["a/fifo", "a/1", "a/2", "a/3", "a/4", "b/1"], None),
        ] {
            let comparing = Comparing {
                rule: RULE,
                target: b"to",
                takes: &|entry| match entry.path.ends_with(b"fifo") {
                    true => Takes::OnlyByPlan,
                    false => Takes::It,
                },
            };
            let mut groups = Groups::new(&comparing);
            for directory in ["", "a", "b"] {
                groups.see(&entry(directory, Kind::Dir));
            }
            names
                .iter()
                .for_each(|name| groups.see(&entry(name, Kind::File)));
            groups.end();
            let next = groups.next_request(true);
            let paths = |groups: Vec<DirectoryGroup>| {
                let paths = groups.into_iter().flat_map(|group| group.directories);
                let mut paths: Vec<_> = paths.map(|it| String::from_utf8(it).unwrap()).collect();
                paths.sort();
                paths
            };
            let told = told.map(|told| told.into_iter().map(String::from).collect());
            assert_eq!(next.map(paths), told);
        }
    }
}
