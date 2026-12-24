//! Names in a move that can be one entry at the destination.
//!
//! Many file systems take names for one that differ only in case, or in how an
//! accented letter is composed. Then one file replaces the other, and a move
//! would go on to remove both. Which file systems do that cannot be asked: it
//! can differ between two directories of one, and a server does not tell. So a
//! move compares the names that it puts into each directory, which asks nothing.
//! Only if some look alike does it see at its end where they lead.

use super::planner::Planner;
use super::spelling::Alike;
use crate::output::display_name;
use crate::progress::Progress;
use crate::proto::{Entry, Kind, PathBytes};
use anyhow::{Context, Result};
use std::collections::{hash_map, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;

/// Large directories are scanned in parts, and some of them in turns. So names
/// can go to one again after as many others as are scanned together, twice.
const IN_TURNS: usize = 2 * crate::scan::TOGETHER;

/// From how many names on it is worth starting a thread.
const MANY: usize = 1024;

/// How many bytes to write before they are compared: what is in the cache of a
/// processor is written much faster.
const PORTION: usize = 128 << 10;

/// Finds those destinations of a move that look alike. The planner, which the copy
/// can wait for, only writes them down. A thread compares them.
pub(super) struct Lookalikes {
    /// No directory gets names from several sources.
    one_source: bool,
    written: Written,
    /// Once there are many names.
    thread: Option<Comparing>,
}

/// Paths one after the other.
#[derive(Default)]
struct Written {
    paths: Vec<u8>,
    ends: Vec<usize>,
    /// The device and inode of sources with several hard links, and where in `ends`
    /// they are.
    links: Vec<(usize, (u64, u64))>,
}

/// The names that went into each directory lately.
struct Directories {
    alike: Alike,
    /// How many directories to know the names of.
    most: usize,
    known: Vec<Directory>,
    /// Where in `known` the one with a number is.
    places: HashMap<u64, usize, BuildHasherDefault<Numbered>>,
    last: usize,
    turns: u64,
    /// The sources with several links, by the number of the name.
    links: HashMap<u64, (u64, u64), BuildHasherDefault<Numbered>>,
    found: Vec<Pair>,
}

struct Directory {
    number: u64,
    path: PathBytes,
    /// The last turn in which a name went to it.
    turn: u64,
    /// Each name, and a slash.
    names: Vec<u8>,
    /// Where in `names` the one with a number is.
    seen: HashMap<u64, usize, BuildHasherDefault<Numbered>>,
    /// Two names here differ only in the case of ASCII letters. Whether that makes
    /// them one entry holds for all others of that kind.
    differs_in_case: bool,
}

/// Two destinations that look alike.
#[derive(Debug, PartialEq)]
pub(crate) struct Pair {
    pub(crate) one: PathBytes,
    pub(crate) other: PathBytes,
    /// Both come from one source file, by two hard links.
    linked: bool,
}

/// What is found at a destination: its device and inode, and its number of links.
pub(crate) type Found = (u64, u64, u64);

impl Pair {
    /// Whether both names lead to one entry.
    fn is_one_entry(&self, one: Found, other: Found) -> bool {
        // Two hard links of one file are two entries, unless it has only one.
        let links = self.linked && one.2 > 1;
        (one.0, one.1) == (other.0, other.1) && !links
    }

    /// Fail the copy if so: then one source is not there, and a move that fails
    /// removes none.
    pub(crate) fn report_conflict(&self, one: Found, other: Found, progress: &Progress) {
        if self.is_one_entry(one, other) {
            let message = format!(
                "syq: {} and {} are one entry at the destination, which takes such names for the same, so only one of the two is there; rename one to move both",
                display_name(&self.one),
                display_name(&self.other),
            );
            progress.error_classified(&message, Some("conflict"), None);
        }
    }
}

/// Those of `paths` that look alike.
pub(crate) fn among<'a>(paths: impl Iterator<Item = &'a [u8]>) -> Vec<Pair> {
    let mut directories = Directories::new(false);
    paths.for_each(|path| directories.add(path, None));
    directories.found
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

impl Lookalikes {
    pub(super) fn new(one_source: bool) -> Self {
        Self {
            one_source,
            written: Written::default(),
            thread: None,
        }
    }

    /// `source` goes to `path`.
    #[inline]
    pub(super) fn note(&mut self, path: &[u8], source: &Entry) {
        if source.nlink > 1 && source.kind != Kind::Dir {
            let at = self.written.ends.len();
            self.written.links.push((at, (source.dev, source.ino)));
        }
        self.written.paths.extend_from_slice(path);
        self.written.ends.push(self.written.paths.len());
        if self.written.paths.len() >= PORTION {
            self.compare();
        }
    }

    /// Have what was noted compared, if it is much.
    pub(super) fn compare(&mut self) {
        if self.written.ends.len() < MANY {
            return;
        }
        if self.thread.is_none() {
            // If there can be no more threads, all are compared at the end.
            self.thread = Comparing::start(Directories::new(self.one_source)).ok();
        }
        if let Some(thread) = &self.thread {
            let empty = thread.compared.try_recv().unwrap_or_default();
            let written = std::mem::replace(&mut self.written, empty);
            let _ = thread.written.send(written);
        }
    }

    /// All that look alike, or None if that could not be found out.
    fn finish(self) -> Option<Vec<Pair>> {
        let Some(thread) = self.thread else {
            let mut directories = Directories::new(self.one_source);
            directories.compare(&self.written);
            return Some(directories.found);
        };
        thread.written.send(self.written).ok()?;
        drop(thread.written);
        thread.thread.join().ok()
    }
}

/// The thread that compares names.
struct Comparing {
    thread: JoinHandle<Vec<Pair>>,
    written: Sender<Written>,
    /// What has been compared comes back to be written again. To get new memory each
    /// time would take longer than to write.
    compared: Receiver<Written>,
}

impl Comparing {
    fn start(mut directories: Directories) -> std::io::Result<Self> {
        let (written, more) = mpsc::channel::<Written>();
        let (back, compared) = mpsc::channel();
        let compare = move || {
            for mut written in more {
                directories.compare(&written);
                written.paths.clear();
                written.ends.clear();
                written.links.clear();
                let _ = back.send(written);
            }
            directories.found
        };
        let thread = std::thread::Builder::new().name("syq-lookalikes".into());
        Ok(Self {
            thread: thread.spawn(compare)?,
            written,
            compared,
        })
    }
}

impl Directories {
    fn new(one_source: bool) -> Self {
        Self {
            alike: Alike::new(),
            most: if one_source { IN_TURNS } else { usize::MAX },
            known: Vec::new(),
            places: HashMap::default(),
            last: 0,
            turns: 0,
            links: HashMap::default(),
            found: Vec::new(),
        }
    }

    fn compare(&mut self, written: &Written) {
        let mut links = written.links.iter().peekable();
        let mut start = 0;
        for (index, &end) in written.ends.iter().enumerate() {
            let link = links.next_if(|(at, _)| *at == index).map(|(_, id)| *id);
            self.add(&written.paths[start..end], link);
            start = end;
        }
    }

    /// Something goes to `path`: if it has several hard links, that of `link`.
    fn add(&mut self, path: &[u8], link: Option<(u64, u64)>) {
        let name = self.known.get(self.last).and_then(|last| {
            let name = path.strip_prefix(&last.path[..])?;
            (!name.contains(&b'/')).then_some(name)
        });
        let name = name.unwrap_or_else(|| {
            let slash = path.iter().rposition(|byte| *byte == b'/');
            let (parent, name) = path.split_at(slash.map_or(0, |at| at + 1));
            self.last = self.turn_to(parent);
            name
        });
        let directory = &mut self.known[self.last];
        let number = self.alike.number(directory.number, name);
        let linked = link.is_some_and(|link| self.links.insert(number, link) == Some(link));
        match directory.seen.entry(number) {
            hash_map::Entry::Vacant(place) => {
                place.insert(directory.names.len());
                directory.names.extend_from_slice(name);
                directory.names.push(b'/');
            }
            hash_map::Entry::Occupied(place) => {
                let rest = &directory.names[*place.get()..];
                let end = rest.iter().position(|byte| *byte == b'/');
                let other = &rest[..end.expect("a name ends with a slash")];
                let in_case = other.eq_ignore_ascii_case(name);
                if other == name || in_case && directory.differs_in_case {
                    return;
                }
                directory.differs_in_case |= in_case && !linked;
                self.found.push(Pair {
                    one: [&directory.path, other].concat(),
                    other: path.to_vec(),
                    linked,
                });
            }
        }
    }

    /// Where in `known` the directory at `path` is, which can be a new one.
    fn turn_to(&mut self, path: &[u8]) -> usize {
        self.turns += 1;
        let number = self.alike.number(0, path);
        let known = self.places.get(&number).copied();
        let place = known.unwrap_or_else(|| {
            let mut directory = Directory {
                number,
                path: path.to_vec(),
                turn: 0,
                names: Vec::new(),
                seen: HashMap::default(),
                differs_in_case: false,
            };
            let place = if self.known.len() < self.most {
                self.known.push(directory);
                self.known.len() - 1
            } else {
                let turns = self.known.iter().map(|directory| directory.turn);
                let oldest = turns.enumerate().min_by_key(|(_, turn)| *turn);
                let place = oldest.map_or(0, |(place, _)| place);
                let old = &mut self.known[place];
                self.places.remove(&old.number);
                // Emptying this takes as long as it is large, which is too long for
                // each of many small directories after a huge one.
                if old.seen.capacity() <= 1024 {
                    old.seen.clear();
                    old.names.clear();
                    std::mem::swap(&mut old.seen, &mut directory.seen);
                    std::mem::swap(&mut old.names, &mut directory.names);
                }
                *old = directory;
                place
            };
            self.places.insert(number, place);
            place
        });
        self.known[place].turn = self.turns;
        place
    }
}

impl Planner<'_> {
    /// Look where names in a move lead that look alike.
    pub(super) fn refuse_lookalikes(&mut self) -> Result<()> {
        let Some(lookalikes) = self.lookalikes.take() else {
            return Ok(());
        };
        let pairs = lookalikes.finish().context("compare the names")?;
        if pairs.is_empty() {
            return Ok(());
        }
        let both = pairs.iter().flat_map(|pair| [&pair.one, &pair.other]);
        let found = super::stat_many(&mut *self.dst, both.cloned().collect(), false)?;
        for (pair, found) in pairs.iter().zip(found.chunks(2)) {
            if let [Some(one), Some(other)] = found {
                let [one, other] = [one, other].map(|entry| (entry.dev, entry.ino, entry.nlink));
                pair.report_conflict(one, other, self.progress);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ino: u64, nlink: u64) -> Entry {
        let directory = crate::test_support::tempdir().unwrap();
        let mut entry = crate::fsops::lstat_entry(Vec::new(), directory.path()).unwrap();
        (entry.kind, entry.dev, entry.ino, entry.nlink) = (Kind::File, 1, ino, nlink);
        entry
    }

    fn found(mut lookalikes: Lookalikes, paths: &[String], batch: usize) -> Vec<(String, String)> {
        let file = entry(1, 1);
        for paths in paths.chunks(batch) {
            paths
                .iter()
                .for_each(|path| lookalikes.note(path.as_bytes(), &file));
            lookalikes.compare();
        }
        let text = |path: PathBytes| String::from_utf8(path).unwrap();
        let pairs = lookalikes.finish().unwrap().into_iter();
        pairs
            .map(|pair| (text(pair.one), text(pair.other)))
            .collect()
    }

    /// Names are found that are far apart, with a thread and without, and in
    /// directories that are listed in turns.
    #[test]
    fn names_that_look_alike_are_found_however_they_come() {
        let pair = |one: &str, other: &str| (one.to_owned(), other.to_owned());
        for count in [10, 5000] {
            for batch in [7, 4096] {
                // As many large directories as a scan lists together, in parts.
                let mut paths = Vec::new();
                for number in 0..count {
                    let directory = number / 3 % crate::scan::TOGETHER;
                    paths.push(format!("d/{directory}/n{number}"));
                }
                paths.insert(0, "d/3/Name".into());
                paths.push("d/3/name".into());
                // The same name elsewhere is another one.
                paths.push("d/NAME".into());
                let expected = [pair("d/3/Name", "d/3/name")];
                assert_eq!(found(Lookalikes::new(true), &paths, batch), expected);
                assert_eq!(found(Lookalikes::new(false), &paths, batch), expected);
            }
        }
        // Several sources can go to one directory at any time.
        let mut paths: Vec<_> = (0..100).map(|number| format!("{number}/x")).collect();
        paths.insert(0, "top/A".into());
        paths.push("top/a".into());
        assert_eq!(
            found(Lookalikes::new(false), &paths, 9),
            [pair("top/A", "top/a")]
        );
        assert_eq!(found(Lookalikes::new(true), &paths, 9), []);
    }

    /// If one pair in a directory shows that case counts there, others need no look.
    #[test]
    fn one_pair_stands_for_all_that_differ_in_case() {
        let mut paths: Vec<_> = (0..50).map(|number| format!("d/a{number}")).collect();
        paths.extend((0..50).map(|number| format!("d/A{number}")));
        paths.extend(["e/x", "e/X", "d/\u{e9}", "d/e\u{301}"].map(String::from));
        let pairs = found(Lookalikes::new(true), &paths, 4096);
        let pairs: Vec<_> = pairs.iter().map(|(one, _)| one.as_str()).collect();
        assert_eq!(pairs, ["d/a0", "e/x", "d/\u{e9}"]);
    }

    #[test]
    fn two_names_are_one_entry_unless_they_are_hard_links() {
        let links = |two: u64, nlink| {
            let mut lookalikes = Lookalikes::new(true);
            lookalikes.note(b"a", &entry(5, nlink));
            lookalikes.note(b"A", &entry(two, nlink));
            lookalikes.finish().unwrap().remove(0)
        };
        for (pair, one, other, conflict) in [
            (links(6, 1), (1, 10, 1), (1, 11, 1), false),
            (links(6, 1), (1, 10, 1), (1, 10, 1), true),
            (links(6, 1), (1, 10, 1), (2, 10, 1), false),
            // Both names of one file, and only one of them.
            (links(5, 2), (1, 10, 2), (1, 10, 2), false),
            (links(5, 2), (1, 10, 1), (1, 10, 1), true),
            // Each has other links, so what is there has them too.
            (links(6, 2), (1, 10, 2), (1, 10, 2), true),
        ] {
            assert_eq!(pair.is_one_entry(one, other), conflict, "{pair:?}");
        }
    }
}
