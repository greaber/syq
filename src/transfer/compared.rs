//! The sender's part of `tree_digest`: an upload tells the receiver what it has read
//! of a larger source while that prepares the destination.
//!
//! The planner looks up batch by batch what is there (`early_lookups`), which takes
//! many round trips for a large folder to a distant server, as all its names go one
//! way and all its metadata the other. But mostly a folder that is copied again has
//! hardly changed. So the scan of the source begins before the destination is
//! prepared, and the request for that is followed by digests of the directories that
//! the scan has read by then. The receiver answers which of its own directories are
//! the same, and what is in the others (`ComparedGroups`). The planner begins with
//! the first answer and waits for each when it comes to the directories in it, as
//! slow storage there can take long to read all of them.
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
use crate::conn::{PendingReply, COMPARISONS};
use crate::proto::{CompareRule, ComparedGroup, ComparedGroups, DirectoryGroup, ListedDirectory};
use crate::scan::{PeekedPart, Shown};
use crate::tree_digest::Digester;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Directories are compared together until they have so many entries, so that the
/// digests of small ones take less than the names of these.
const GROUP: u32 = 128;
/// The entries that the first request is about, and the others, about. The planner waits
/// for the first one, and there can only be `COMPARISONS` at once.
const FIRST: usize = 2 * crate::scan::BATCH;
const NEXT: usize = 4 * FIRST;
/// The most bytes of names in a request, about.
const REQUEST_BYTES: usize = 1 << 20;
/// About the most memory for entries that are read before the plan begins.
const MOST_BYTES: usize = 32 << 20;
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
    ready: VecDeque<DirectoryGroup>,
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
            ready: VecDeque::new(),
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
            let takes = (self.how.takes)(entry);
            read.entries += u32::from(!matches!(takes, Takes::Nothing));
            read.special |= match takes {
                Takes::It => !read.description.add(split_name(&entry.path).1, entry),
                Takes::Nothing => false,
                Takes::OnlyByPlan => true,
            };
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
        self.ready_entries += group_entries(&group);
        self.ready.push_back(group);
    }

    /// Take what the next request is about, if there is enough for that or if this
    /// is `all` that comes.
    fn next_request(&mut self, is_first: bool, all: bool) -> Option<Vec<DirectoryGroup>> {
        let enough = if is_first { FIRST } else { NEXT };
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
        Some(next)
    }
}

fn group_entries(group: &DirectoryGroup) -> usize {
    group.entries as usize + group.directories.len()
}

/// What an upload has told the receiver of its source, and what that has answered.
#[derive(Default)]
pub(super) struct Compared {
    found: HashMap<PathBytes, Found>,
    unanswered: VecDeque<(Vec<DirectoryGroup>, PendingReply)>,
    /// Groups that are the same, and all that were answered.
    same: (usize, usize),
    /// A file that was found has other names, which the copy can change something by.
    linked: bool,
    /// Those that were found since the planner has noted them.
    devices: Vec<u64>,
    /// How many requests the destination had been sent with the last of these.
    sent: u64,
}

enum Found {
    /// The answer is still to come.
    Asked,
    Same,
    Differs(ListedDirectory),
}

impl Compared {
    fn send(
        &mut self,
        dst: &mut dyn Conn,
        groups: Vec<DirectoryGroup>,
        rule: CompareRule,
    ) -> Result<()> {
        let directories = groups.iter().flat_map(|group| &group.directories);
        let asked = directories.map(|path| (path.clone(), Found::Asked));
        self.found.extend(asked);
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_COMPARED_DIRECTORIES",
            format_args!(
                "told {}",
                groups.iter().map(|it| it.directories.len()).sum::<usize>()
            ),
        );
        let reply = dst.send_pending(Request::CompareDirectories {
            groups: groups.clone(),
            rule,
        })?;
        self.sent = dst.requests_sent().unwrap_or_default();
        self.unanswered.push_back((groups, reply));
        Ok(())
    }

    /// Take the next answer.
    fn take(&mut self, dst: &mut dyn Conn) -> Result<()> {
        let Some((told, reply)) = self.unanswered.pop_front() else {
            return Ok(());
        };
        let compared = match dst.take_reply(reply)? {
            Response::DirectoriesCompared(compared) => compared,
            // Then the planner looks everything up.
            _ => ComparedGroups {
                groups: vec![ComparedGroup::Unknown; told.len()],
                ..Default::default()
            },
        };
        ensure!(
            compared.groups.len() == told.len(),
            "a comparison left out directories"
        );
        self.linked |= compared.linked;
        self.devices.extend(compared.devices);
        self.same.1 += told.len();
        #[cfg(debug_assertions)]
        let before = self.same.0;
        for (told, group) in told.into_iter().zip(compared.groups) {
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
                ComparedGroup::Unknown => directories.for_each(|path| {
                    self.found.remove(&path);
                }),
            }
        }
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_COMPARED_DIRECTORIES",
            format_args!("same {}", self.same.0 - before),
        );
        Ok(())
    }

    /// Wait for the answers about these entries of the source, which go to these paths.
    /// Return the devices of what was found.
    pub(super) fn wait_for<'e>(
        &mut self,
        dst: &mut dyn Conn,
        entries: impl Iterator<Item = (&'e PathBytes, &'e Entry)>,
    ) -> Result<Vec<u64>> {
        for (path, source) in entries {
            if self.unanswered.is_empty() {
                break;
            }
            while matches!(
                self.found.get(directory_of(path, source)),
                Some(Found::Asked)
            ) {
                self.take(dst)?;
            }
        }
        Ok(std::mem::take(&mut self.devices))
    }

    /// What is at `dst`, where `source` goes, if that is known. `sent` is how many
    /// other requests the destination has been sent by now.
    pub(super) fn entry(
        &self,
        dst: &[u8],
        source: &Entry,
        takes: impl FnOnce() -> bool,
        sent: Option<u64>,
    ) -> Option<Option<Entry>> {
        if self.linked && sent.is_some_and(|sent| sent != self.sent) {
            return None;
        }
        let found = self.found.get(directory_of(dst, source))?;
        let listed = match found {
            Found::Asked => return None,
            Found::Same => {
                return Some((source.kind == Kind::Dir || takes()).then(|| like(source)));
            }
            Found::Differs(listed) => listed,
        };
        if source.kind == Kind::Dir {
            return Some(listed.directory.clone());
        }
        let name = split_name(dst).1;
        let place = listed
            .entries
            .binary_search_by(|entry| (*entry.path).cmp(name));
        Some(place.ok().map(|place| Entry {
            path: PathBytes::new(),
            ..listed.entries[place].clone()
        }))
    }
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
) -> Result<(Response, Option<Compared>)> {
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
    let began = Instant::now();
    let (mut groups, mut compared) = (Groups::new(how), Compared::default());
    let mut waiting = Some(prepared);
    let mut reply = None;
    let mut round_trip = Duration::ZERO;
    let (mut part, mut entries, mut bytes) = (0, 0, 0);
    // Nothing more is read.
    let mut done = false;
    loop {
        if let Some(pending) = waiting.take() {
            if dst.reply_has_arrived(&pending)? {
                let response = dst.take_reply(pending)?;
                round_trip = began.elapsed();
                if !holds_something(&response) {
                    return Ok((response, None));
                }
                reply = Some(response);
            } else {
                waiting = Some(pending);
            }
        }
        while let Some((_, pending)) = compared.unanswered.front() {
            if !dst.reply_has_arrived(pending)? {
                break;
            }
            compared.take(dst)?;
        }
        while compared.unanswered.len() < COMPARISONS {
            let is_first = compared.found.is_empty();
            let Some(next) = groups.next_request(is_first, done) else {
                break;
            };
            compared.send(dst, next, how.rule)?;
        }
        if done && (groups.ready.is_empty() || !groups.save_lookups()) {
            break;
        }
        if reply.is_some() && !all {
            let pace = entries as f64 * round_trip.as_secs_f64();
            let is_fast = pace > PER_ROUND_TRIP as f64 * began.elapsed().as_secs_f64();
            let (same, answered) = compared.same;
            if !is_fast || same * 2 < answered {
                break;
            }
        }
        if done {
            // Until there is room for the next request.
            std::thread::sleep(LOOK_EVERY);
            continue;
        }
        match src.peek_scan_part(part, Instant::now() + LOOK_EVERY) {
            PeekedPart::Shown(shown, is_last) => {
                part += 1;
                for it in shown {
                    match it {
                        Shown::Entry(entry) => {
                            entries += 1;
                            bytes += entry.size_hint();
                            groups.see(entry);
                        }
                        Shown::More(directory) => groups.has_more(directory),
                    }
                }
                if is_last {
                    groups.end();
                } else if bytes >= MOST_BYTES {
                    groups.end_group();
                }
                done = is_last || bytes >= MOST_BYTES;
            }
            PeekedPart::NotYet => {}
            PeekedPart::No => break,
        }
    }
    let reply = match (reply, waiting) {
        (Some(reply), _) => reply,
        (None, pending) => {
            let response = dst.take_reply(pending.expect("it was not taken"))?;
            round_trip = began.elapsed();
            if !holds_something(&response) {
                return Ok((response, None));
            }
            response
        }
    };
    groups.end_group();
    if all || !is_near(round_trip) {
        while compared.unanswered.len() < COMPARISONS {
            let is_first = compared.found.is_empty();
            let Some(next) = groups.next_request(is_first, true) else {
                break;
            };
            compared.send(dst, next, how.rule)?;
        }
    }
    let has_told = !compared.found.is_empty();
    Ok((reply, has_told.then_some(compared)))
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
        flags: 0,
        directory_flags: 0,
        nanoseconds: false,
    };

    fn entry(path: &str, kind: Kind) -> Entry {
        let mut entry = crate::scan::tests::entry();
        (entry.path, entry.kind, entry.ino) = (path.into(), kind, 5);
        entry
    }

    /// Answers each comparison with what comes next.
    #[derive(Default)]
    struct Answers {
        next: VecDeque<ComparedGroups>,
        sent: u64,
        taken: usize,
    }

    impl Conn for Answers {
        fn send(&mut self, _: Request) -> Result<()> {
            unreachable!()
        }
        fn recv(&mut self) -> Result<Response> {
            unreachable!()
        }
        fn send_pending(&mut self, request: Request) -> Result<PendingReply> {
            assert!(matches!(request, Request::CompareDirectories { .. }));
            self.sent += 1;
            let answer = self.next.pop_front().unwrap();
            Ok(PendingReply::Ready(Response::DirectoriesCompared(answer)))
        }
        fn take_reply(&mut self, pending: PendingReply) -> Result<Response> {
            self.taken += 1;
            match pending {
                PendingReply::Ready(response) => Ok(response),
                _ => unreachable!(),
            }
        }
        fn requests_sent(&self) -> Option<u64> {
            Some(self.sent)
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

    fn told(directory: &str) -> Vec<DirectoryGroup> {
        vec![DirectoryGroup {
            directories: vec![directory.into()],
            ..no_group()
        }]
    }

    #[test]
    fn the_planner_waits_for_no_more_than_it_needs() {
        let answer = |group| ComparedGroups {
            groups: vec![group],
            ..Default::default()
        };
        let listed = ListedDirectory {
            directory: Some(entry("", Kind::Dir)),
            entries: vec![entry("a", Kind::File), entry("c", Kind::File)],
        };
        let mut dst = Answers {
            next: [
                answer(ComparedGroup::Same),
                answer(ComparedGroup::Differs(vec![listed])),
                answer(ComparedGroup::Unknown),
                answer(ComparedGroup::Same),
            ]
            .into(),
            ..Default::default()
        };
        let mut compared = Compared::default();
        for directory in ["to/same", "to/other", "to/unknown", "to/last"] {
            compared.send(&mut dst, told(directory), RULE).unwrap();
        }
        let mut find = |path: &str, kind| {
            let (path, source) = (PathBytes::from(path), entry("", kind));
            let waited = compared.wait_for(&mut dst, [(&path, &source)].into_iter());
            assert!(waited.unwrap().is_empty());
            let found = compared.entry(&path, &source, || true, Some(4));
            (found.map(|found| found.map(|it| is_like(&it))), dst.taken)
        };
        // Nobody was asked about these.
        assert_eq!(find("to/new/file", Kind::File), (None, 0));
        assert_eq!(find("to", Kind::Dir), (None, 0));
        assert_eq!(find("to/same/file", Kind::File), (Some(Some(true)), 1));
        assert_eq!(find("to/same", Kind::Dir), (Some(Some(true)), 1));
        assert_eq!(find("to/other/c", Kind::File), (Some(Some(false)), 2));
        assert_eq!(find("to/other/b", Kind::File), (Some(None), 2));
        assert_eq!(find("to/other", Kind::Dir), (Some(Some(false)), 2));
        assert_eq!(find("to/unknown/file", Kind::File), (None, 3));
        assert_eq!(find("to/other/a", Kind::File), (Some(Some(false)), 3));
        assert_eq!(find("to/last/file", Kind::File), (Some(Some(true)), 4));
    }

    #[test]
    fn files_with_several_names_count_until_something_is_changed() {
        for linked in [false, true] {
            let answer = ComparedGroups {
                groups: vec![ComparedGroup::Same],
                linked,
                devices: vec![7],
            };
            let mut dst = Answers {
                next: [answer].into(),
                ..Default::default()
            };
            let mut compared = Compared::default();
            compared.send(&mut dst, told("to"), RULE).unwrap();
            let (path, source) = (PathBytes::from("to/file"), entry("", Kind::File));
            let waited = compared.wait_for(&mut dst, [(&path, &source)].into_iter());
            assert_eq!(waited.unwrap(), [7]);
            let is_known = |sent| compared.entry(&path, &source, || true, sent).is_some();
            assert!(is_known(Some(1)) && is_known(None));
            assert_eq!(is_known(Some(2)), !linked);
            // One that the copy doesn't take for its size isn't there.
            assert!(compared
                .entry(&path, &source, || false, Some(1))
                .unwrap()
                .is_none());
        }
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
        while let Some(next) = groups.next_request(requests == 0, true) {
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
            let next = groups.next_request(true, true);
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
