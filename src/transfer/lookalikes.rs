//! Names in a move that can be one entry at the destination.
//!
//! Many file systems take names for one that differ only in case, or in how an
//! accented letter is composed. Then one file replaces the other, and a move
//! would go on to remove both. Which file systems do that cannot be asked: it
//! can differ between two directories of one, and a server does not tell. So a
//! move compares the names that it puts into each directory, which asks nothing.
//! Only if some look alike does it see at its end where they lead.

use super::planner::Planner;
use super::spelling::{Alike, Way};
use super::{join, ok, source_request_bytes, SOURCE_BATCH_PATH_BYTES};
use crate::conn::Conn;
use crate::output::display_name;
use crate::progress::Progress;
use crate::proto::{NameVerdict, PathBytes, Request, Response};
use anyhow::{bail, Context, Result};
use std::collections::{hash_map, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::JoinHandle;

/// A scan takes several directories in turns, and large ones in parts. So a directory
/// has all its names once names went to this many others since.
const IN_TURNS: usize = 2 * crate::scan::TOGETHER;

/// From how many names on it is worth starting a thread.
const MANY: usize = 1024;

/// How many bytes to write before they are compared: what is in the cache of a
/// processor is written much faster.
const PORTION: usize = 128 << 10;

/// How many portions can wait for the thread.
const WAITING: usize = 16;

/// Finds those destinations of a move that look alike. The planner, which the copy
/// can wait for, only writes them down. A thread compares them.
pub(super) struct Lookalikes {
    /// No directory gets names from several sources.
    one_source: bool,
    written: Written,
    comparing: Comparing,
}

/// Paths one after the other.
#[derive(Default)]
struct Written {
    paths: Vec<u8>,
    /// Twice where each ends, and one more if it is a directory.
    ends: Vec<usize>,
}

/// Who compares the names.
enum Comparing {
    /// There are only few yet.
    Later,
    Thread {
        thread: JoinHandle<Vec<Look>>,
        /// None once there are no more.
        written: Option<SyncSender<Written>>,
        /// What has been compared comes back to be written again. To get new memory
        /// each time would take longer than to write.
        compared: Receiver<Written>,
    },
    /// There can be no more threads.
    Here(Box<Names>),
}

/// Paths that must not be one entry, or else others are.
#[derive(Debug, PartialEq)]
pub(crate) struct Look {
    paths: Vec<PathBytes>,
    /// Those others: the same names in directories that `paths` are.
    /// Empty if it is about `paths` themselves.
    beneath: PathBytes,
    /// How the names differ, if this can answer for others that do so.
    way: Option<Way>,
    /// How many more this answers for.
    more: usize,
    /// What to look at if it turns out not to: for each of them what is `beneath` and
    /// the paths, all with a NUL after them, and one more.
    others: Vec<u8>,
}

/// Names that went to a move's destination.
struct Names {
    alike: Alike,
    one_source: bool,
    now: Now,
    turns: usize,
    /// Directories of a single source that can still get names, those in them, and up
    /// to `most` in all.
    recent: HashMap<PathBytes, Recent>,
    most: usize,
    spare: Vec<Table>,
    /// Directories to keep to the end, with their places in `kept` and their numbers:
    /// with several sources all, and otherwise those that look alike and all in them.
    lasting: HashMap<PathBytes, (u32, u64)>,
    kept: Table,
    /// Those of a single source, even if no names went there yet.
    watched: HashSet<PathBytes>,
    looks: Looks,
}

/// The directory that names go to.
#[derive(Default)]
struct Now {
    path: PathBytes,
    number: u64,
    /// Its place if it is a lasting one, which has no names here.
    lasting: Option<u32>,
    names: Table,
}

struct Recent {
    number: u64,
    /// The last turn in which names went there.
    turn: usize,
    names: Table,
}

/// Names by their numbers.
#[derive(Default)]
struct Table {
    /// Each name between the place of its directory and what it is: a slash if it is a
    /// directory too, and otherwise NUL.
    names: Vec<u8>,
    /// Where in `names` the first one with a number is.
    first: HashMap<u64, usize, BuildHasherDefault<Numbered>>,
    /// Where the others are, each after where the first one with its number is.
    others: Vec<(usize, usize)>,
}

/// A name in a table.
#[derive(Clone, Copy, PartialEq)]
struct Name<'a> {
    directory: u32,
    name: &'a [u8],
    is_directory: bool,
}

/// What to look at in the end.
#[derive(Default)]
struct Looks {
    looks: Vec<Look>,
    /// Which of them is about the names in a directory that differ in one way, and which
    /// about some directories.
    known: HashMap<(PathBytes, Option<Way>), usize>,
}

/// Takes what is already a good hash for one.
#[derive(Default)]
struct Numbered(u64);

impl Hasher for Numbered {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only numbers are hashed")
    }

    fn write_u64(&mut self, number: u64) {
        self.0 = number;
    }
}

/// What to look at if a move puts something at `paths`, each with whether that is a
/// directory.
pub(crate) fn among<'a>(paths: impl Iterator<Item = (&'a [u8], bool)>) -> Vec<Look> {
    let mut names = Names::new(false);
    paths.for_each(|(path, is_directory)| names.add(path, is_directory));
    names.finish()
}

/// Leave one look for each way in which names differ. That is enough in directories
/// that the copy created: they treat names as the one does that they were created in.
fn leave_one_for_each_way(looks: &mut Vec<Look>) {
    let mut first = HashMap::new();
    for look in std::mem::take(looks) {
        let known = look.way.map(|way| first.entry(way).or_insert(looks.len()));
        match known.and_then(|place| looks.get_mut(*place)) {
            Some(first) => {
                first.more += 1 + look.more;
                first.answer_for(
                    &look.beneath,
                    look.paths.iter().map(|path| [&path[..], b""]),
                );
                first.others.extend_from_slice(&look.others);
            }
            None => looks.push(look),
        }
    }
}

/// Have `judge` tell about the paths of `looks` beneath `root`, of which it also gets how
/// many each has, and fail the copy if two names are one entry.
pub(crate) fn settle(
    mut looks: Vec<Look>,
    root: &[u8],
    progress: &Progress,
    mut judge: impl FnMut(Vec<PathBytes>, &[u32]) -> Result<Vec<NameVerdict>>,
) -> Result<()> {
    while !looks.is_empty() {
        let paths = looks.iter().flat_map(|look| &look.paths);
        let paths = paths.map(|path| join(root, path)).collect();
        let sizes: Vec<_> = looks.iter().map(|look| look.paths.len() as u32).collect();
        let verdicts = judge(paths, &sizes)?;
        report_conflicts(&looks, &verdicts, root, progress)?;
        let alone = looks.iter().zip(&verdicts);
        let alone = alone.filter(|(_, verdict)| **verdict == NameVerdict::Alone);
        looks = alone.flat_map(|(look, _)| look.others()).collect();
    }
    Ok(())
}

/// Fail the copy if the `verdicts` about `looks` beneath `root` are that two names are one
/// entry, or that one is missing: then one source is not there, and a move that fails
/// removes none.
fn report_conflicts(
    looks: &[Look],
    verdicts: &[NameVerdict],
    root: &[u8],
    progress: &Progress,
) -> Result<()> {
    let failed = progress.errors.load(Relaxed) > 0;
    for (look, verdict) in looks.iter().zip(verdicts) {
        let shown = |at: u32| {
            let path = look.paths.get(at as usize).context("no such name")?;
            let path = join(root, &[&path[..], &look.beneath].concat());
            anyhow::Ok(display_name(&path).into_owned())
        };
        let (one, other) = match *verdict {
            NameVerdict::Apart | NameVerdict::Alone => continue,
            // That it was not copied has been said.
            NameVerdict::Missing(_) if failed => continue,
            NameVerdict::Missing(at) => bail!("{} is not there", shown(at)?),
            NameVerdict::One(one, other) | NameVerdict::Unsure(one, other) => {
                (shown(one)?, shown(other)?)
            }
        };
        let more = match look.more {
            0 => String::new(),
            1 => " (one more name differs in the same way)".into(),
            more => format!(" ({more} more names differ in the same way)"),
        };
        let message = match verdict {
            NameVerdict::Unsure(..) => format!(
                "syq: cannot tell whether {one} and {other} are one entry at the destination, as with file systems that take such names for the same; rename one to move both{more}",
            ),
            _ => format!(
                "syq: {one} and {other} are one entry at the destination, which takes such names for the same, so only one of the two is there; rename one to move both{more}",
            ),
        };
        progress.error_classified(&message, Some("conflict"), None);
    }
    Ok(())
}

impl Lookalikes {
    pub(super) fn new(one_source: bool) -> Self {
        Self {
            one_source,
            written: Written::default(),
            comparing: Comparing::Later,
        }
    }

    /// Something goes to `path`.
    #[inline]
    pub(super) fn note(&mut self, path: &[u8], is_directory: bool) {
        self.written.paths.extend_from_slice(path);
        let end = 2 * self.written.paths.len() + usize::from(is_directory);
        self.written.ends.push(end);
        if self.written.paths.len() >= PORTION {
            self.compare();
        }
    }

    /// Have what was noted compared, if it is much.
    pub(super) fn compare(&mut self) {
        if self.written.ends.len() < MANY {
            return;
        }
        if let Comparing::Later = self.comparing {
            self.comparing = Comparing::start(self.one_source);
        }
        self.comparing.take(&mut self.written);
    }

    /// There are no more, so a thread can end.
    pub(super) fn close(&mut self) {
        if let Comparing::Thread { .. } = self.comparing {
            self.comparing.take(&mut self.written);
        }
        if let Comparing::Thread { written, .. } = &mut self.comparing {
            *written = None;
        }
    }

    fn finish(mut self) -> Result<Vec<Look>> {
        self.close();
        let mut names = match self.comparing {
            Comparing::Later => Box::new(Names::new(self.one_source)),
            Comparing::Here(names) => names,
            Comparing::Thread { thread, .. } => {
                let looks = thread.join().ok();
                let looks = looks.filter(|_| self.written.ends.is_empty());
                return looks.context("the names were not compared");
            }
        };
        names.compare(&self.written);
        Ok(names.finish())
    }
}

impl Comparing {
    fn start(one_source: bool) -> Self {
        let (written, more) = mpsc::sync_channel::<Written>(WAITING);
        let (back, compared) = mpsc::channel();
        let compare = move || {
            let mut names = Names::new(one_source);
            for mut written in more {
                names.compare(&written);
                written.clear();
                let _ = back.send(written);
            }
            names.finish()
        };
        let thread = std::thread::Builder::new().name("syq-lookalikes".into());
        match thread.spawn(compare) {
            Ok(thread) => Self::Thread {
                thread,
                written: Some(written),
                compared,
            },
            Err(_) => Self::Here(Box::new(Names::new(one_source))),
        }
    }

    /// Compare what is `written`, which is empty then.
    fn take(&mut self, written: &mut Written) {
        match self {
            Self::Later => {}
            Self::Here(names) => {
                names.compare(written);
                written.clear();
            }
            Self::Thread {
                written: thread,
                compared,
                ..
            } => {
                if let Some(thread) = thread {
                    let empty = compared.try_recv().unwrap_or_default();
                    // It only fails if the thread has, which `finish` notices.
                    let _ = thread.send(std::mem::replace(written, empty));
                }
            }
        }
    }
}

impl Written {
    fn clear(&mut self) {
        self.paths.clear();
        self.ends.clear();
    }
}

impl Names {
    fn new(one_source: bool) -> Self {
        let mut names = Self {
            alike: Alike::new(),
            one_source,
            now: Now::default(),
            turns: 0,
            recent: HashMap::new(),
            most: 2 * IN_TURNS,
            spare: Vec::new(),
            lasting: HashMap::new(),
            kept: Table::default(),
            watched: HashSet::new(),
            looks: Looks::default(),
        };
        names.turn_to(b"");
        names
    }

    fn compare(&mut self, written: &Written) {
        let mut start = 0;
        for end in &written.ends {
            self.add(&written.paths[start..end / 2], end % 2 == 1);
            start = end / 2;
        }
    }

    fn add(&mut self, path: &[u8], is_directory: bool) {
        let name = path.strip_prefix(&self.now.path[..]);
        let name = name.filter(|name| !name.contains(&b'/'));
        let name = name.unwrap_or_else(|| {
            let slash = path.iter().rposition(|byte| *byte == b'/');
            let (parent, name) = path.split_at(slash.map_or(0, |at| at + 1));
            self.turn_to(parent);
            name
        });
        let number = self.alike.number(self.now.number, name);
        let name = Name {
            directory: self.now.lasting.unwrap_or(0),
            name,
            is_directory,
        };
        if self.now.lasting.is_some() {
            self.kept.add(number, name);
            if self.one_source && is_directory {
                self.watched.insert([path, b"/"].concat());
            }
            return;
        }
        let Some(first) = self.now.names.add(number, name) else {
            return;
        };
        // What is in directories that look alike can be one entry too.
        let path = |name: &[u8]| [&self.now.path, name, b"/"].concat();
        let first = first.is_directory.then(|| path(first.name));
        let this = is_directory.then(|| path(name.name));
        for path in first.into_iter().chain(this) {
            self.watch(path);
        }
    }

    /// Keep all names in the directory at `path`: those to come, and those that went
    /// there before all names in its parent were known.
    fn watch(&mut self, path: PathBytes) {
        let mut paths = vec![path];
        while let Some(path) = paths.pop() {
            if let Some(directory) = self.recent.remove(&path) {
                let place = self.keep(&path, directory.number);
                for name in directory.names.all() {
                    let number = self.alike.number(directory.number, name.name);
                    self.kept.add(
                        number,
                        Name {
                            directory: place,
                            ..name
                        },
                    );
                    if name.is_directory {
                        paths.push([&path, name.name, b"/"].concat());
                    }
                }
            }
            self.watched.insert(path);
        }
    }

    /// Returns the place of a directory whose names are to be kept.
    fn keep(&mut self, path: &[u8], number: u64) -> u32 {
        let place = u32::try_from(self.lasting.len()).expect("memory for fewer");
        self.lasting.insert(path.to_vec(), (place, number));
        place
    }

    /// From now on names go to the directory at `path`, which ends with a slash.
    fn turn_to(&mut self, path: &[u8]) {
        let before = std::mem::take(&mut self.now);
        if before.lasting.is_none() {
            let recent = Recent {
                number: before.number,
                turn: self.turns,
                names: before.names,
            };
            self.recent.insert(before.path, recent);
        }
        self.turns += 1;
        self.now.path = path.to_vec();
        if !self.one_source || self.watched.contains(path) {
            let known = self.lasting.get(path).copied();
            let (place, number) = known.unwrap_or_else(|| {
                let number = self.alike.path(path);
                (self.keep(path, number), number)
            });
            (self.now.lasting, self.now.number) = (Some(place), number);
        } else if let Some(recent) = self.recent.remove(path) {
            (self.now.number, self.now.names) = (recent.number, recent.names);
        } else {
            if self.recent.len() >= self.most {
                self.let_go();
            }
            self.now.number = self.alike.path(path);
            self.now.names = self.spare.pop().unwrap_or_default();
        }
    }

    /// Take up what looks alike in the directories that get no more names, unless one
    /// above them can: it can turn out to look like another.
    fn let_go(&mut self) {
        let in_turn = |path: &[u8]| {
            let recent = self.recent.get(path);
            recent.is_some_and(|recent| recent.turn + IN_TURNS > self.turns)
        };
        let old = self.recent.keys().filter(|path| {
            let slashes = path.iter().enumerate().filter(|(_, byte)| **byte == b'/');
            let mut above = slashes.map(|(at, _)| &path[..=at]);
            !in_turn(b"") && !above.any(in_turn)
        });
        for path in old.cloned().collect::<Vec<_>>() {
            let Some(mut old) = self.recent.remove(&path) else {
                continue;
            };
            self.looks.add_all(&old.names, |_| &path);
            // To empty a large one would take longer than to get another.
            if old.names.first.capacity() <= 1024 {
                old.names.clear();
                self.spare.push(old.names);
            }
        }
        self.most = 2 * self.recent.len().max(IN_TURNS);
    }

    fn finish(mut self) -> Vec<Look> {
        self.turn_to(b"");
        self.looks.add_all(&self.now.names, |_| b"");
        for (path, recent) in &self.recent {
            self.looks.add_all(&recent.names, |_| path);
        }
        let mut paths = vec![&[][..]; self.lasting.len()];
        for (path, (place, _)) in &self.lasting {
            paths[*place as usize] = path;
        }
        let path = |place| paths[place as usize];
        self.looks.add_all(&self.kept, path);
        let mut looks = self.looks.looks;
        looks.sort_unstable_by(|one, other| one.paths.cmp(&other.paths));
        looks
    }
}

impl Table {
    /// Returns the first name with this number, if that is another one.
    #[inline]
    fn add(&mut self, number: u64, name: Name) -> Option<Name<'_>> {
        let place = self.names.len();
        let first = match self.first.entry(number) {
            hash_map::Entry::Vacant(first) => {
                first.insert(place);
                None
            }
            hash_map::Entry::Occupied(first) => Some(*first.get()),
        };
        if let Some(first) = first {
            let found = self.at(first);
            if (found.directory, found.name) == (name.directory, name.name) {
                return None;
            }
            self.others.push((first, place));
        }
        self.names.extend_from_slice(&name.directory.to_le_bytes());
        self.names.extend_from_slice(name.name);
        self.names.push(if name.is_directory { b'/' } else { 0 });
        first.map(|first| self.at(first))
    }

    fn all(&self) -> impl Iterator<Item = Name<'_>> {
        let mut place = 0;
        std::iter::from_fn(move || {
            let name = (place < self.names.len()).then(|| self.at(place))?;
            place += size_of::<u32>() + name.name.len() + 1;
            Some(name)
        })
    }

    fn at(&self, place: usize) -> Name<'_> {
        let start = place + size_of::<u32>();
        let directory = self.names[place..start].try_into();
        let name = &self.names[start..];
        let end = name.iter().position(|byte| matches!(byte, b'/' | 0));
        let end = end.expect("a name has an end");
        Name {
            directory: u32::from_le_bytes(directory.expect("as many bytes as it has")),
            name: &name[..end],
            is_directory: name[end] == b'/',
        }
    }

    fn clear(&mut self) {
        self.names.clear();
        self.first.clear();
        self.others.clear();
    }
}

impl Looks {
    /// Take up all names in `table` that look alike. `path` is that of a directory.
    fn add_all<'a>(&mut self, table: &Table, path: impl Fn(u32) -> &'a [u8]) {
        let mut others = table.others.clone();
        others.sort_unstable();
        // Most are pairs, and one look answers for many of them.
        let mut pairs = HashMap::new();
        for others in others.chunk_by(|one, other| one.0 == other.0) {
            let pair = match others {
                [(first, other)] => PairOf::names(table.at(*first), table.at(*other)),
                _ => None,
            };
            if let Some(look) = pair.and_then(|pair| pairs.get(&pair)) {
                let look: &mut Look = &mut self.looks[*look];
                look.more += 1;
                if let (Some(PairOf::Names(..)), [(first, other)]) = (pair, others) {
                    let names = [first, other].map(|place| table.at(*place));
                    look.answer_for(b"", names.map(|name| [path(name.directory), name.name]));
                }
                continue;
            }
            let places = std::iter::once(others[0].0).chain(others.iter().map(|(_, at)| *at));
            // Directories that are one get what both hold, and the copy fails if a file
            // is one with a directory.
            let files = places
                .map(|place| table.at(place))
                .filter(|name| !name.is_directory);
            let mut paths: Vec<_> = files
                .map(|name| [path(name.directory), name.name].concat())
                .collect();
            paths.sort_unstable();
            paths.dedup();
            if paths.len() > 1 {
                let look = self.add(paths);
                if let Some(pair) = pair {
                    pairs.insert(pair, look);
                }
            }
        }
    }

    /// `paths` look alike, and are in order. Returns which look is about them.
    fn add(&mut self, mut paths: Vec<PathBytes>) -> usize {
        let split = |path: &PathBytes| {
            let slash = path.iter().rposition(|byte| *byte == b'/');
            slash.map_or((0, 0), |at| (at, at + 1))
        };
        let (directory, name) = split(&paths[0]);
        let (directory, name) = (paths[0][..directory].to_vec(), paths[0][name..].to_vec());
        let (about, look) = if paths.iter().all(|path| path[split(path).1..] == name) {
            // They are different entries only if their directories are.
            for path in &mut paths {
                path.truncate(split(path).0);
            }
            let way = Way::among(&paths.iter().map(|path| &path[..]).collect::<Vec<_>>());
            let beneath = [b"/", &name[..]].concat();
            (Some(paths.join(&0)), Look::new(paths, beneath, way))
        } else if paths.iter().all(|path| path[..split(path).0] == directory) {
            let names: Vec<_> = paths.iter().map(|path| &path[split(path).1..]).collect();
            let way = Way::among(&names);
            // One look can tell about all names in the directory that differ in this way.
            (way.map(|_| directory), Look::new(paths, Vec::new(), way))
        } else {
            (None, Look::new(paths, Vec::new(), None))
        };
        let next = self.looks.len();
        let known = about.map(|about| *self.known.entry((about, look.way)).or_insert(next));
        match known.filter(|known| *known < next) {
            Some(known) => {
                let known = &mut self.looks[known];
                known.more += 1;
                if look.beneath.is_empty() {
                    known.answer_for(b"", look.paths.iter().map(|path| [&path[..], b""]));
                }
            }
            None => self.looks.push(look),
        }
        known.unwrap_or(next)
    }
}

/// Which files a pair of them is like, so that one look answers for all.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PairOf {
    /// They are in one directory, and their names differ in one way.
    Names(u32, Way),
    /// They have the same name in two directories.
    Directories(u32, u32),
}

impl PairOf {
    fn names(one: Name, other: Name) -> Option<Self> {
        if one.is_directory || other.is_directory {
            return None;
        }
        if one.directory == other.directory {
            let way = Way::between(one.name, other.name)?;
            return Some(Self::Names(one.directory, way));
        }
        let same = one.name == other.name;
        same.then_some(Self::Directories(one.directory, other.directory))
    }
}

impl Look {
    fn new(paths: Vec<PathBytes>, beneath: PathBytes, way: Option<Way>) -> Self {
        Self {
            paths,
            beneath,
            way,
            more: 0,
            others: Vec::new(),
        }
    }

    /// Take the part of another look. Its paths are given in two pieces each.
    fn answer_for<'a>(
        &mut self,
        beneath: &'a [u8],
        paths: impl IntoIterator<Item = [&'a [u8]; 2]>,
    ) {
        for [one, other] in [[beneath, b""]].into_iter().chain(paths) {
            self.others.extend_from_slice(one);
            self.others.extend_from_slice(other);
            self.others.push(0);
        }
        self.others.push(0);
    }

    /// The looks whose part this has taken.
    fn others(&self) -> impl Iterator<Item = Look> + '_ {
        let mut parts = self.others.split(|byte| *byte == 0);
        std::iter::from_fn(move || {
            let beneath = parts.next()?.to_vec();
            let paths = parts.by_ref().take_while(|path| !path.is_empty());
            let paths: Vec<_> = paths.map(<[u8]>::to_vec).collect();
            (!paths.is_empty()).then(|| Look::new(paths, beneath, None))
        })
    }
}

impl Planner<'_> {
    /// Look where names in a move lead that look alike.
    pub(super) fn refuse_lookalikes(&mut self) -> Result<()> {
        let Some(lookalikes) = self.lookalikes.take() else {
            return Ok(());
        };
        let mut looks = lookalikes.finish()?;
        if self.all_directories_new {
            leave_one_for_each_way(&mut looks);
        }
        settle(looks, &self.dst_root, self.progress, |paths, sizes| {
            judge_names(&mut *self.dst, paths, sizes)
        })
    }
}

/// Whether any of these `places` lead to one directory there, as `judge` tells.
/// Each of its names can have an inode number of its own, as in an SSHFS mount.
pub(crate) fn any_are_one<'a>(
    places: impl Iterator<Item = &'a PathBytes>,
    mut judge: impl FnMut(Vec<PathBytes>) -> Result<NameVerdict>,
) -> Result<bool> {
    let mut alike = Alike::new();
    let mut groups = HashMap::<_, Vec<_>>::new();
    for place in places {
        groups.entry(alike.path(place)).or_default().push(place);
    }
    for mut names in groups.into_values() {
        while names.len() > 1 {
            match judge(names.iter().copied().cloned().collect())? {
                NameVerdict::Missing(at) => drop(names.remove(at as usize)),
                NameVerdict::One(..) | NameVerdict::Unsure(..) => return Ok(true),
                NameVerdict::Apart | NameVerdict::Alone => break,
            }
        }
    }
    Ok(false)
}

/// Ask what became of groups of `paths`, which have `sizes`.
pub(super) fn judge_names(
    conn: &mut dyn Conn,
    paths: Vec<PathBytes>,
    sizes: &[u32],
) -> Result<Vec<NameVerdict>> {
    let mut paths = paths.into_iter();
    let mut sizes = sizes.iter().copied().peekable();
    let mut verdicts = Vec::new();
    while sizes.peek().is_some() {
        let (mut batch, mut groups, mut bytes) = (Vec::new(), Vec::new(), 0);
        while let Some(size) = sizes.next_if(|_| bytes < SOURCE_BATCH_PATH_BYTES) {
            for path in paths.by_ref().take(size as usize) {
                bytes += source_request_bytes(&path, None);
                batch.push(path);
            }
            groups.push(size);
        }
        let count = groups.len();
        let request = Request::JudgeNames {
            paths: batch,
            groups,
        };
        match ok(conn.call(request)?, "judge the moved names")? {
            Response::NamesJudged(judged) if judged.len() == count => verdicts.extend(judged),
            other => bail!("unexpected response {other:?}"),
        }
    }
    Ok(verdicts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_one_if_two_that_are_there_may_be() {
        use NameVerdict::{Alone, Apart, Missing, One, Unsure};
        let cases: [(&[&str], &[NameVerdict], bool); 7] = [
            (&["d/a", "d/b", "e/a"], &[], false),
            (&["d/a", "d/b", "d/B"], &[One(0, 1)], true),
            (&["d/a", "d/A"], &[Unsure(0, 1)], true),
            (&["d/a", "d/A"], &[Apart], false),
            (&["d/a", "d/A"], &[Alone], false),
            // One that a preview would create says nothing about the others.
            (&["d/ab", "d/Ab", "d/AB"], &[Missing(1), One(0, 1)], true),
            (&["d/ab", "d/Ab", "d/AB"], &[Missing(0), Missing(1)], false),
        ];
        for (places, verdicts, expected) in cases {
            let places: Vec<_> = places
                .iter()
                .map(|place| place.as_bytes().to_vec())
                .collect();
            let (mut verdicts, mut left) = (verdicts.iter(), Vec::new());
            let one = any_are_one(places.iter(), |names| {
                left.push(names.len());
                Ok(*verdicts.next().expect("another question"))
            });
            assert_eq!(one.unwrap(), expected, "{places:?}");
            assert!(verdicts.next().is_none(), "{places:?}");
            assert!(left.is_sorted_by(|a, b| a > b), "{left:?}");
        }
    }

    /// What a move of `paths` looks at. Those that end with a slash are directories.
    fn looks(one_source: bool, batch: usize, paths: &[String]) -> Vec<Look> {
        looks_of(Lookalikes::new(one_source), batch, paths)
    }

    /// What to look at if a move puts something at `paths`, but for `Look::others`.
    fn among<'a>(paths: impl Iterator<Item = (&'a [u8], bool)>) -> Vec<Look> {
        without_others(super::among(paths))
    }

    fn without_others(mut looks: Vec<Look>) -> Vec<Look> {
        for look in &mut looks {
            look.others.clear();
        }
        looks
    }

    fn looks_of(mut lookalikes: Lookalikes, batch: usize, paths: &[String]) -> Vec<Look> {
        for paths in paths.chunks(batch) {
            for path in paths {
                let name = path.strip_suffix('/');
                lookalikes.note(name.unwrap_or(path).as_bytes(), name.is_some());
            }
            lookalikes.compare();
        }
        without_others(lookalikes.finish().unwrap())
    }

    const CASE: Option<Way> = Some(Way::Case(1));

    fn look(paths: &[&str], beneath: &str, way: Option<Way>, more: usize) -> Look {
        Look {
            paths: paths.iter().map(|path| path.as_bytes().to_vec()).collect(),
            beneath: beneath.into(),
            way,
            more,
            others: Vec::new(),
        }
    }

    fn strings(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| path.to_string()).collect()
    }

    /// Names are found that are far apart, with a thread and without, and in
    /// directories that are listed in turns.
    #[test]
    fn names_that_look_alike_are_found_however_they_come() {
        for count in [10, 5000] {
            for batch in [7, 4096] {
                // As many large directories as a scan lists together, in parts.
                let mut paths = strings(&["d/", "d/NAME", "d/3/Name"]);
                for number in 0..count {
                    let directory = number / 3 % crate::scan::TOGETHER;
                    paths.push(format!("d/{directory}/n{number}"));
                }
                // The same name elsewhere is another one.
                paths.push("d/3/name".into());
                for one_source in [true, false] {
                    let expected = [look(&["d/3/Name", "d/3/name"], "", CASE, 0)];
                    assert_eq!(looks(one_source, batch, &paths), expected);
                    let mut no_thread = Lookalikes::new(one_source);
                    no_thread.comparing = Comparing::Here(Box::new(Names::new(one_source)));
                    assert_eq!(looks_of(no_thread, batch, &paths), expected);
                }
            }
        }
        // Several sources can go to one directory at any time.
        let mut paths = strings(&["top/A"]);
        paths.extend((0..100).map(|number| format!("{number}/x")));
        paths.push("top/a".into());
        assert_eq!(
            looks(false, 9, &paths),
            [look(&["top/A", "top/a"], "", CASE, 0)]
        );
        assert_eq!(looks(true, 9, &paths), []);
    }

    /// All names that look alike are looked at, not only each with the first.
    #[test]
    fn three_names_are_looked_at_together() {
        let paths = strings(&["d/\u{ff21}", "d/A", "d/a", "d/b", "e/\u{e9}a", "e/e\u{e1}"]);
        for one_source in [true, false] {
            let expected = [
                look(&["d/A", "d/a", "d/\u{ff21}"], "", None, 0),
                look(&["e/e\u{e1}", "e/\u{e9}a"], "", None, 0),
            ];
            assert_eq!(looks(one_source, 9, &paths), expected);
        }
    }

    /// One look tells about all names in a directory that differ in the same way.
    #[test]
    fn one_look_answers_for_many() {
        let mut paths = Vec::new();
        for number in 0..50 {
            paths.extend(["a", "A"].map(|name| format!("d/{name}{number}")));
            paths.extend(["\u{e9}", "e\u{301}"].map(|name| format!("d/{name}{number}")));
        }
        // Not those elsewhere, in another way, or in several.
        paths.extend(strings(&[
            "e/x",
            "e/X",
            "e/y.",
            "e/y",
            "e/z",
            "e/Z",
            "e/\u{ff3a}",
        ]));
        let composition = Some(Way::Composition);
        let expected = [
            look(&["d/A0", "d/a0"], "", CASE, 49),
            look(&["d/e\u{301}0", "d/\u{e9}0"], "", composition, 49),
            look(&["e/X", "e/x"], "", CASE, 0),
            look(&["e/Z", "e/z", "e/\u{ff3a}"], "", None, 0),
            look(&["e/y", "e/y."], "", None, 0),
        ];
        for one_source in [true, false] {
            assert_eq!(looks(one_source, 4096, &paths), expected);
        }
        // Where all directories are new, not even the one tells anything else.
        let mut found = looks(true, 4096, &paths);
        leave_one_for_each_way(&mut found);
        let found = without_others(found);
        let [mut case, composed, _, compatible, dot] = expected;
        case.more += 1;
        assert_eq!(found, [case, composed, compatible, dot]);
    }

    /// Directories that look alike are only looked at if what they hold does too,
    /// whether that comes before or after the second of them.
    #[test]
    fn directories_that_look_alike_can_hold_one_entry() {
        let before = ["d/", "d/A/", "d/A/s/", "d/A/s/x", "d/A/s/y", "d/A/z"];
        for others in [0, 2 * IN_TURNS] {
            // The first of them has long been listed, while its parent has not.
            let mut paths = strings(&before);
            for number in 0..others {
                paths.push(format!("d/{number}/"));
                paths.push(format!("d/{number}/x"));
            }
            for (inside, expected) in [
                ("s/x", vec![look(&["d/A/s", "d/a/s"], "/x", CASE, 0)]),
                ("s/X", vec![look(&["d/A/s/x", "d/a/s/X"], "", None, 0)]),
                ("s/v", vec![]),
            ] {
                let mut paths = paths.clone();
                paths.extend(strings(&["d/a/", "d/a/s/"]));
                paths.push(format!("d/a/{inside}"));
                for one_source in [true, false] {
                    assert_eq!(looks(one_source, 9, &paths), expected, "{inside}");
                }
            }
        }
        // Without entries for them, as for objects.
        let paths = ["A/b/x", "a/b/x", "a/b/y", "A/b/y", "a/z"].map(str::as_bytes);
        let expected = [look(&["A/b", "a/b"], "/x", CASE, 1)];
        assert_eq!(among(paths.map(|path| (path, false)).into_iter()), expected);
        let markers = [&b"A"[..], b"a", b"A/b", b"a/b"].map(|path| (path, true));
        let files = [&b"A/x"[..], b"a/y"].map(|path| (path, false));
        assert_eq!(among(markers.into_iter().chain(files)), []);
    }

    /// Samba can have two names from elsewhere, and still take two new ones for the same.
    /// Then what a look was to answer for is looked at itself.
    #[test]
    fn others_are_looked_at_if_a_look_does_not_tell_about_them() {
        let paths = [
            "d/A", "d/B", "d/C", "d/a", "d/b", "d/c", "e/A", "e/B", "e/a", "e/b",
        ];
        let looks = super::among(paths.map(|path| (path.as_bytes(), false)).into_iter());
        let progress = Progress::new(false, false, None);
        let mut asked = Vec::new();
        let judge = |paths: Vec<PathBytes>, sizes: &[u32]| {
            assert_eq!(sizes, vec![2; paths.len() / 2]);
            let verdicts = paths.chunks(2).map(|pair| match &pair[0][..] {
                b"root/d/A" | b"root/d/C" => NameVerdict::Alone,
                b"root/d/B" => NameVerdict::One(0, 1),
                _ => NameVerdict::Apart,
            });
            let verdicts = verdicts.collect();
            asked.push(paths.join(&b' '));
            Ok(verdicts)
        };
        settle(looks, b"root", &progress, judge).unwrap();
        let expected = [
            &b"root/d/A root/d/a root/e/A root/e/a"[..],
            b"root/d/B root/d/b root/d/C root/d/c",
        ];
        assert_eq!(asked, expected);
        assert_eq!(progress.errors.load(Relaxed), 1);
    }

    /// One look for a whole tree keeps what it was to answer for, with what is beneath.
    #[test]
    fn the_look_that_is_left_keeps_all_others() {
        let paths = ["B/A", "B/C", "B/a", "B/c", "D/x", "d/x"];
        let mut looks = super::among(paths.map(|path| (path.as_bytes(), false)).into_iter());
        leave_one_for_each_way(&mut looks);
        let [left] = &looks[..] else {
            panic!("more than one is left: {looks:?}")
        };
        let others: Vec<_> = left.others().collect();
        let expected = [
            look(&["B/C", "B/c"], "", None, 0),
            look(&["D", "d"], "/x", None, 0),
        ];
        assert_eq!((left.more, others), (2, expected.into()));
    }

    /// Names that are two entries tell nothing about directories: one can be mounted in
    /// two places.
    #[test]
    fn directories_are_looked_at_themselves() {
        let paths = ["A/x", "A/y", "B", "a/x", "a/y", "b", "\u{ff21}/y"];
        let paths = paths.map(|path| (path.as_bytes(), false));
        let expected = [
            look(&["A", "a"], "/x", CASE, 0),
            look(&["A", "a", "\u{ff21}"], "/y", None, 0),
            look(&["B", "b"], "", CASE, 0),
        ];
        assert_eq!(among(paths.into_iter()), expected);
    }

    /// Only what can still turn out to matter is remembered.
    #[test]
    fn names_are_let_go() {
        let mut names = Names::new(true);
        names.add(b"d", true);
        for number in 0..2000 {
            names.add(format!("d/{number}").as_bytes(), true);
        }
        for number in 0..2000 {
            names.add(format!("d/{number}/x").as_bytes(), false);
            assert!(names.recent.len() <= 4 * IN_TURNS, "{}", names.recent.len());
        }
        assert_eq!(names.lasting.len() + names.watched.len(), 0);
    }
}
