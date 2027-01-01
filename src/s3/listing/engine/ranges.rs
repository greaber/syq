//! Listing everything under a prefix in many ranges of keys at the same time.
//!
//! A page of a listing names a thousand keys and the token of the next page,
//! so one listing of a large directory takes a round trip for every thousand
//! keys. Here several listings of the same prefix run at once. Each starts
//! after another string (`StartAfter`), goes on with its tokens, and ends at
//! the key that the next one started with.
//!
//! This relies on one thing: a listing that starts after a string returns the
//! rest of what the whole listing returns, from some key on. The order of the
//! keys does not matter, and neither does where the ranges start. A range only
//! ends where it has seen a key that the next range began with, so what the
//! two return joins without a gap. Backblaze B2, Cloudflare R2, Google Cloud
//! Storage, Tigris and AWS all behave like that, though R2 lists `a-1` before
//! `a`. Where a range does not find such a key, the listing fails with
//! [`Unordered`], and the caller lists the prefix one page after another.
//!
//! Where to start ranges is guessed from the names listed so far
//! ([`Ranges::ahead`]), and from pages that name directories. A guess that
//! has nothing of its own costs a request and no more. Wasted guesses may at
//! most be as many as the pages that brought keys, and a few more.
//!
//! The keys are not reported in order. But a download can begin meanwhile, and
//! a directory's marker can make it private, so the marker of a directory is
//! reported before anything in it. For that, no range starts within a
//! directory before the listing has passed its marker: a guess only goes on
//! from directories around a key that is listed, and one from the name of a
//! directory leaves out the slash, so that its range begins with the marker.
//! In an order other than bytes that can fail. The caller sees from the pages
//! that they are out of order.
use super::{read, read_after, Entry, Page, Store, Unordered};
use anyhow::{ensure, Result};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{
    collections::{BTreeSet, HashMap},
    ops::Bound::{Excluded, Unbounded},
    ops::RangeInclusive,
};

/// Keys in a full page.
const PAGE: usize = 1000;
/// Guesses that may be open at the start. Each that proves right allows more.
const GUESSES: usize = 8;
const MORE_GUESSES: usize = 4;
/// Keys that a guess should find, if the listing can send enough requests.
/// More than a page, since the last page of a range is rarely full.
const PART: f64 = 1.5 * PAGE as f64;
/// Keys to a directory, on average, that make a request for its neighbours
/// worthwhile.
const DENSE: u32 = 50;
/// The first keys of a range, by which the one before knows its end. One would
/// do, unless it is deleted meanwhile.
const FIRST_KEYS: usize = 16;
/// Bytes looked at after what all names of a page share.
const DEPTH: usize = 64;

/// A set of bytes.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Bytes([u64; 4]);

impl Bytes {
    fn has(&self, byte: u8) -> bool {
        self.0[usize::from(byte >> 6)] >> (byte & 63) & 1 == 1
    }
    fn add(&mut self, byte: u8) {
        self.0[usize::from(byte >> 6)] |= 1 << (byte & 63);
    }
    fn add_all(&mut self, bytes: RangeInclusive<u8>) {
        bytes.for_each(|byte| self.add(byte));
    }
    fn join(&mut self, other: &Self) {
        for (mine, theirs) in self.0.iter_mut().zip(other.0) {
            *mine |= theirs;
        }
    }
    fn len(&self) -> u32 {
        self.0.iter().map(|word| word.count_ones()).sum()
    }
    fn iter(&self) -> impl Iterator<Item = u8> + '_ {
        (0..=u8::MAX).filter(|&byte| self.has(byte))
    }
    fn below(&self, byte: u8) -> u32 {
        (0..byte).filter(|&byte| self.has(byte)).count() as u32
    }
    fn count(&self, bytes: RangeInclusive<u8>) -> usize {
        bytes.filter(|&byte| self.has(byte)).count()
    }
}

const DIGITS: RangeInclusive<u8> = b'0'..=b'9';
const LOWER: RangeInclusive<u8> = b'a'..=b'z';
const UPPER: RangeInclusive<u8> = b'A'..=b'Z';

/// Whether two bytes next to each other belong to one word or one number.
fn alike(a: u8, b: u8) -> bool {
    [DIGITS, LOWER, UPPER]
        .iter()
        .any(|kind| kind.contains(&a) && kind.contains(&b))
}

/// The length of what two keys share at the start.
fn shared(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(a, b)| a == b).count()
}

/// The start of the name in its directory that `key[..end]` ends in.
fn name_start(key: &str, end: usize) -> usize {
    let slash = key.as_bytes()[..end].iter().rposition(|&byte| byte == b'/');
    slash.map_or(0, |slash| slash + 1)
}

/// What a page shows of how its names are made.
struct Sample {
    first: String,
    last: String,
    keys: usize,
    /// The bytes that all its names share.
    same: usize,
    /// The bytes that they have at each place after those.
    places: Vec<Bytes>,
    /// For each place of the last name: the names that share what is before
    /// it, and how many different bytes those have there.
    steps: Vec<(u32, u32)>,
    /// For each directory of the last name, where its own name starts: the
    /// names in the directory around it, and how many directories or objects
    /// of that one they are in.
    directories: Vec<(usize, u32, u32)>,
}

impl Sample {
    /// From keys in byte order, of which there is at least one.
    fn new(keys: &[&str]) -> Self {
        let (first, last) = (keys[0], keys[keys.len() - 1]);
        let same = shared(first, last);
        let mut places = Vec::new();
        // Some of them show as much as all.
        let some = keys.iter().step_by((keys.len() / 128).max(1));
        for key in some.chain([&last]) {
            let rest = &key.as_bytes()[same..];
            let rest = &rest[..rest.len().min(DEPTH)];
            if places.len() < rest.len() {
                places.resize(rest.len(), Bytes::default());
            }
            for (place, &byte) in places.iter_mut().zip(rest) {
                place.add(byte);
            }
        }
        let mut steps = vec![(1, 1); last.len().min(same + DEPTH)];
        let mut with_last = last.len();
        for pair in keys.windows(2).rev() {
            let with_next = shared(pair[0], pair[1]);
            let differs = with_next <= with_last;
            with_last = with_last.min(with_next);
            for step in steps.iter_mut().take(with_last + 1) {
                step.0 += 1;
            }
            if let Some(step) = steps.get_mut(with_last).filter(|_| differs) {
                step.1 += 1;
            }
        }
        let mut directories = Vec::new();
        let mut start = 0;
        for (slash, _) in last.match_indices('/') {
            let (mut inside, mut children) = (0, 0);
            let mut child = None;
            let around = keys.iter().rev();
            for key in around.take_while(|key| key.starts_with(&last[..start])) {
                inside += 1;
                if !child.is_some_and(|child| key[start..].starts_with(child)) {
                    children += 1;
                    let end = key[start..]
                        .find('/')
                        .map_or(key.len(), |at| start + at + 1);
                    child = Some(&key[start..end]);
                }
            }
            directories.push((start, inside, children));
            start = slash + 1;
        }
        Self {
            first: first.to_owned(),
            last: last.to_owned(),
            keys: keys.len(),
            same,
            places,
            steps,
            directories,
        }
    }

    /// The bytes that names can have at each place from `at` on: those that
    /// the page shows, and others of their kind. A number can have any digit
    /// where it has one, and a hexadecimal or random name any of its bytes.
    fn alphabet(&self, at: usize) -> Vec<Bytes> {
        let same = self.first.as_bytes()[at.min(self.same)..self.same].iter();
        let mut places: Vec<Bytes> = same
            .map(|&byte| {
                let mut one = Bytes::default();
                one.add(byte);
                one
            })
            .collect();
        let skip = at.saturating_sub(self.same).min(self.places.len());
        places.extend_from_slice(&self.places[skip..]);
        let named = |place: &Bytes| {
            place
                .iter()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
        };
        for run in places.chunk_by_mut(|a, b| named(a) && named(b)) {
            if !named(&run[0]) {
                continue;
            }
            let mut all = Bytes::default();
            for place in run.iter().filter(|place| place.len() > 1) {
                all.join(place);
            }
            let digits = all.count(DIGITS);
            let (lower, upper) = (all.count(LOWER), all.count(UPPER));
            let hex = |letters, others| letters >= 3 && digits >= 3 && all.count(others) == 0;
            let hex_lower = hex(lower, b'g'..=b'z');
            let hex_upper = hex(upper, b'G'..=b'Z');
            let random = digits >= 3 && lower + upper >= 12;
            let mut any = Bytes::default();
            if hex_lower || hex_upper || random {
                any.add_all(DIGITS);
                match (hex_lower, lower >= 6) {
                    (true, _) => any.add_all(b'a'..=b'f'),
                    (_, true) => any.add_all(LOWER),
                    _ => {}
                }
                match (hex_upper, upper >= 6) {
                    (true, _) => any.add_all(b'A'..=b'F'),
                    (_, true) => any.add_all(UPPER),
                    _ => {}
                }
            }
            // A place where all names of the page have the same byte, such as
            // the zeros that a number starts with, is like the one after it if
            // that can have this byte too.
            let mut after: Option<Bytes> = None;
            for place in run.iter_mut().rev() {
                if place.len() > 1 {
                    place.join(&any);
                    if place.count(DIGITS) > 0 {
                        place.add_all(DIGITS);
                    }
                    if place.count(LOWER) > 0 && !hex_lower {
                        place.add_all(LOWER);
                    }
                    if place.count(UPPER) > 0 && !hex_upper {
                        place.add_all(UPPER);
                    }
                    after = Some(*place);
                } else {
                    after = after.filter(|after| place.iter().all(|byte| after.has(byte)));
                    *place = after.unwrap_or(*place);
                }
            }
        }
        places
    }
}

/// Names that can follow a key and share its start.
struct Level {
    start: String,
    /// The bytes that they can go on with.
    bytes: Vec<u8>,
    /// The names that each of those stands for.
    each: f64,
    /// What they can have at the places after that.
    rest: Vec<Bytes>,
}

impl Level {
    fn keys(&self) -> f64 {
        self.each * self.bytes.len() as f64
    }
    /// Strings that divide these names into `parts` of about one size. The first
    /// is where they start.
    fn divide(&self, parts: usize) -> impl Iterator<Item = String> + '_ {
        let size = self.bytes.len() as f64 / parts as f64;
        (0..parts).filter_map(move |part| {
            let along = part as f64 * size;
            let mut string = self.start.clone();
            string.push(char::from(*self.bytes.get(along as usize)?));
            // How far along the next place to go, and how many of its bytes a
            // part has. A few are fine enough.
            let (mut rest, mut fine) = (along.fract(), size);
            for place in self.rest.iter().take_while(|_| size < 1.0) {
                if fine > 8.0 || rest <= 0.0 {
                    break;
                }
                let bytes = f64::from(place.len());
                (rest, fine) = (rest * bytes, fine * bytes);
                match place.iter().nth(rest as usize) {
                    Some(byte) if byte.is_ascii() && byte != b'/' => string.push(char::from(byte)),
                    _ => break,
                }
                rest = rest.fract();
            }
            Some(string)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Asked,
    /// Goes on with its token.
    Ready,
    /// Has come to where the next range can begin, and waits for its first page.
    Held,
    Done,
}

/// The keys from after a string to where the next range begins.
struct Range {
    id: usize,
    after: Option<String>,
    state: State,
    token: Option<String>,
    /// The first keys of its first page, once that has come.
    first: Option<Vec<String>>,
    /// The last key that it reported.
    last: String,
    /// The latest page that reported any.
    sample: Option<Sample>,
    /// Keys that may be the next range's.
    held: Vec<Entry>,
    /// Keys expected before the next range, and those expected in this one when
    /// it was made.
    left: f64,
    hoped: f64,
}

impl Range {
    fn new(id: usize, after: Option<String>, hoped: f64) -> Self {
        Self {
            id,
            after,
            state: State::Asked,
            token: None,
            first: None,
            last: String::new(),
            sample: None,
            held: Vec::new(),
            left: 0.0,
            hoped,
        }
    }
    /// Whether another range can start between this one and the next.
    fn divisible(&self) -> bool {
        matches!(self.state, State::Asked | State::Ready) && self.sample.is_some()
    }
    /// Report these keys, which are not in byte order if `calm` is false.
    fn report(&mut self, entries: Vec<Entry>, calm: bool, found: &mut Vec<Entry>) {
        let Some(last) = entries.last() else {
            return;
        };
        self.last.clone_from(&last.key);
        let mut keys: Vec<&str> = entries.iter().map(|entry| entry.key.as_str()).collect();
        if !calm {
            keys.sort_unstable();
        }
        self.sample = Some(Sample::new(&keys));
        found.extend(entries);
    }
}

/// How far the directories in a directory are known.
enum Known {
    All,
    /// Up to this one. The others go on at the token.
    UpTo(String, String),
    /// A request for them is on its way, or failed.
    Nothing,
}

#[derive(Debug)]
struct Request {
    id: usize,
    /// The directory whose directories are asked for, rather than keys.
    directory: Option<String>,
    after: Option<String>,
    token: Option<String>,
}

struct Ranges {
    prefix: String,
    /// The most requests at a time.
    most: usize,
    /// In the order of what they start after.
    ranges: Vec<Range>,
    ids: usize,
    active: usize,
    /// A string that no key is after.
    end: Option<String>,
    /// Requests for directories, what is known for each directory around
    /// them, and their names without the slash.
    asked: HashMap<usize, String>,
    known: HashMap<String, Known>,
    directories: BTreeSet<String>,
    /// Pages that brought keys, and guesses that did and that did not.
    pages: usize,
    right: usize,
    wrong: usize,
    /// The bytes at each place of the keys that ranges began with.
    places: Vec<Bytes>,
    /// Keys that guesses should have brought lately, and those that came.
    hoped: f64,
    came: f64,
}

impl Ranges {
    fn new(prefix: &str, most: usize) -> Self {
        let mut all = Range::new(0, None, 0.0);
        all.state = State::Ready;
        Self {
            prefix: prefix.to_owned(),
            most,
            ranges: vec![all],
            ids: 1,
            active: 0,
            end: None,
            asked: HashMap::new(),
            known: HashMap::new(),
            directories: BTreeSet::new(),
            pages: 0,
            right: 0,
            wrong: 0,
            places: Vec::new(),
            hoped: 0.0,
            came: 0.0,
        }
    }

    fn id(&mut self) -> usize {
        self.ids += 1;
        self.ids - 1
    }

    fn done(&self) -> bool {
        self.ranges.iter().all(|range| range.state == State::Done)
    }

    /// What the next range starts after, or nothing is after.
    fn stop(&self, at: usize) -> Option<&str> {
        let next = self.ranges.get(at + 1).map(|next| &next.after);
        next.unwrap_or(&self.end).as_deref()
    }

    /// Take a page of a range, and add the keys to `found` that are known to
    /// be its own.
    fn page(&mut self, id: usize, page: Page, found: &mut Vec<Entry>) -> Result<()> {
        self.active -= 1;
        // A range that starts after the last key is given up, and the one before
        // it goes on to the end.
        let Some(at) = self.ranges.iter().position(|range| range.id == id) else {
            return Ok(());
        };
        let mut entries = page.entries;
        let range = &mut self.ranges[at];
        range.token = page.next;
        if entries.is_empty() && range.token.is_some() {
            range.state = State::Ready;
            return Ok(());
        }
        if range.first.is_none() {
            if entries.is_empty() && at > 0 {
                return self.nothing_after(at, found);
            }
            range.last = range.after.clone().unwrap_or_default();
            // Only if it starts later in byte order, the range before has not
            // reported the first key itself. Then one of the others will do.
            let later = entries.first().is_some_and(|first| first.key > range.last);
            let first = entries.iter().take(if later { FIRST_KEYS } else { 1 });
            range.first = Some(first.map(|entry| entry.key.clone()).collect());
            if let Some(first) = entries.first() {
                for (place, &byte) in first.key.as_bytes().iter().enumerate() {
                    if self.places.len() == place {
                        self.places.push(Bytes::default());
                    }
                    self.places[place].add(byte);
                }
            }
        }
        // Without a key after it, nothing says that the range has ended.
        let calm = entries.is_sorted_by(|a, b| a.key < b.key)
            && entries
                .first()
                .is_none_or(|first| first.key > self.ranges[at].last);
        let own = match self.ranges.get(at + 1).map(|next| &next.after) {
            Some(Some(stop)) if calm => entries.partition_point(|entry| entry.key <= *stop),
            Some(_) => 0,
            None => entries.len(),
        };
        let range = &mut self.ranges[at];
        let held = entries.split_off(own);
        let goes_on = held.is_empty() && range.token.is_some();
        if range.hoped > 0.0 {
            let came = if goes_on { range.hoped } else { own as f64 };
            self.hoped = self.hoped * 0.99 + range.hoped;
            self.came = self.came * 0.99 + came.min(range.hoped);
            range.hoped = 0.0;
            match own > 0 || !calm {
                true => self.right += 1,
                false => self.wrong += 1,
            }
        }
        self.pages += usize::from(own > 0 || !calm);
        range.held = held;
        range.state = if goes_on { State::Ready } else { State::Held };
        range.report(entries, calm, found);
        self.resolve(at, found)?;
        if at > 0 {
            self.resolve(at - 1, found)?;
            self.expect(at - 1);
        }
        self.expect(at);
        Ok(())
    }

    /// The range `at` has nothing, so no key is after the string it starts after.
    fn nothing_after(&mut self, at: usize, found: &mut Vec<Entry>) -> Result<()> {
        self.wrong += 1;
        ensure!(
            self.ranges[at..].iter().all(|range| range.first.is_none()),
            Unordered
        );
        self.end = self.ranges[at].after.take();
        self.ranges.truncate(at);
        self.resolve(at - 1, found)?;
        self.expect(at - 1);
        Ok(())
    }

    /// End the held range `at` where the next one begins, once that is known.
    fn resolve(&mut self, at: usize, found: &mut Vec<Entry>) -> Result<()> {
        if self.ranges[at].state != State::Held {
            return Ok(());
        }
        let next = match self.ranges.get(at + 1) {
            Some(next) => match &next.first {
                Some(first) => Some(first.clone()),
                None => return Ok(()),
            },
            None => None,
        };
        let range = &mut self.ranges[at];
        let mut held = std::mem::take(&mut range.held);
        let calm = held.is_sorted_by(|a, b| a.key < b.key);
        let end = match &next {
            Some(first) => held.iter().position(|entry| first.contains(&entry.key)),
            None => None,
        };
        if let Some(end) = end {
            held.truncate(end);
            range.token = None;
        } else if let Some(first) = &next {
            // It goes on if the next one's keys can still come.
            let last = first.last().map_or("", |last| last.as_str());
            let past = |entry: &Entry| entry.key.as_str() > last && !entry.key.starts_with(last);
            ensure!(range.token.is_some() && !held.iter().any(past), Unordered);
        }
        range.state = match range.token {
            Some(_) => State::Ready,
            None => State::Done,
        };
        range.report(held, calm, found);
        Ok(())
    }

    /// Take the directories that a page with a delimiter names, or note that
    /// the request failed. They only say where ranges can start.
    fn named(&mut self, id: usize, page: Option<Page>) {
        self.active -= 1;
        let (Some(directory), Some(page)) = (self.asked.remove(&id), page) else {
            return;
        };
        let known = match (page.next, page.prefixes.last()) {
            (Some(token), Some(last)) => Known::UpTo(last.clone(), token),
            (Some(_), None) => Known::Nothing,
            (None, _) => Known::All,
        };
        self.known.insert(directory, known);
        let names = page.prefixes.into_iter();
        // `P` comes before `P/`, the marker of this directory.
        self.directories
            .extend(names.map(|name| name.trim_end_matches('/').to_owned()));
        for at in 0..self.ranges.len() {
            self.expect(at);
        }
    }

    /// The directories known between the last key of the range `at` and the next
    /// range.
    fn starts(&self, at: usize) -> impl Iterator<Item = &String> {
        let last = self.ranges[at].last.as_str();
        let stop = self.stop(at).filter(|stop| *stop > last);
        self.directories
            .range::<str, _>((Excluded(last), stop.map_or(Unbounded, Excluded)))
    }

    /// Note how many keys are expected between the last key of the range `at` and
    /// the next range.
    fn expect(&mut self, at: usize) {
        let range = &self.ranges[at];
        let Some(sample) = range.sample.as_ref().filter(|_| range.divisible()) else {
            return;
        };
        let starts = self.starts(at).count();
        self.ranges[at].left = if starts == 0 {
            self.ahead(at).0.iter().map(Level::keys).sum()
        } else {
            // As many in each directory as in those on the page.
            let page = (
                Excluded(sample.first.as_str()),
                Excluded(sample.last.as_str()),
            );
            let passed = self.directories.range::<str, _>(page).count().max(1);
            (starts as f64 + 0.5) * sample.keys as f64 / passed as f64
        };
    }

    /// What can come between the last key of the range `at` and the next range,
    /// and strings to feel whether anything does.
    ///
    /// At each place of the key, others can go on with a later byte. Where the names
    /// of the page differ, it shows how many names one such step stands for.
    /// Before that, each step should have at least as many names as the page, if
    /// there are any. Names of other ranges that differ there show that. If there
    /// are none, the smallest step is worth a guess.
    fn ahead(&self, at: usize) -> (Vec<Level>, Vec<String>) {
        let (mut levels, mut feelers) = (Vec::new(), Vec::new());
        let Some(sample) = &self.ranges[at].sample else {
            return (levels, feelers);
        };
        let key = sample.last.as_str();
        let bytes = key.as_bytes();
        let stop = self.stop(at);
        let split = stop.map_or(self.prefix.len(), |stop| shared(key, stop));
        let alphabet = sample.alphabet(split);
        // Where the neighbours of a directory are known or asked for, only what
        // is in this directory is in question.
        let named = self.directory_named(key);
        let first_of = |range: Option<&Range>| {
            let first = range.and_then(|range| range.first.as_ref()?.first());
            first.map(|first| shared(first, key))
        };
        let beside = [
            first_of(at.checked_sub(1).map(|before| &self.ranges[before])),
            first_of(self.ranges.get(at + 1)),
        ];
        let mut each = 0.0;
        for place in (split..bytes.len().min(split + alphabet.len())).rev() {
            let (byte, here) = (bytes[place], &alphabet[place - split]);
            let rest = &alphabet[place + 1 - split..];
            let (keys, kinds) = sample.steps.get(place).copied().unwrap_or((1, 1));
            each = if place >= sample.same {
                // The page shows these from the first on, or from where it starts.
                let first = sample.first.as_bytes().get(place);
                let from = first.filter(|_| place == sample.same);
                let passed =
                    here.below(byte) - from.map_or(0, |&b| here.below(b).min(here.below(byte)));
                f64::from(keys) / (f64::from(passed) + 0.5)
            } else {
                let next = rest.first().map_or(1.0, |next| f64::from(next.len()));
                (each * next).max(sample.keys as f64)
            };
            if place < named || !byte.is_ascii() || (place > sample.same && keys < 16) {
                continue;
            }
            let end = stop.filter(|_| place == split);
            let end = end.and_then(|stop| stop.as_bytes().get(place).copied());
            let end = end.unwrap_or(0x7f).min(0x7f);
            let varies = kinds > 1
                || beside.contains(&Some(place))
                || self
                    .places
                    .get(place)
                    .is_some_and(|seen| seen.iter().filter(|&byte| here.has(byte)).count() > 1);
            if here.len() > 1 && varies {
                let later = (byte + 1..end).filter(|&byte| here.has(byte) && byte != b'/');
                let bytes: Vec<u8> = later.collect();
                if !bytes.is_empty() {
                    levels.push(Level {
                        start: key[..place].to_owned(),
                        bytes,
                        each,
                        rest: rest.to_vec(),
                    });
                }
            } else if place < sample.same {
                // The next number, the next word, or what comes after this one.
                let starts = place == 0 || !alike(bytes[place - 1], byte);
                let ends = bytes.get(place + 1).is_none_or(|&next| !alike(byte, next));
                let worth = here.len() > 1 || ends || (starts && byte.is_ascii_alphabetic());
                if worth && byte + 1 < end && byte + 1 != b'/' {
                    feelers.push(format!("{}{}", &key[..place], char::from(byte + 1)));
                }
            }
        }
        (levels, feelers)
    }

    /// What is asked for to learn about the directories next to the one of `key`
    /// whose name starts at `start`: its parent, or the prefix within that.
    fn around<'a>(&self, key: &'a str, start: usize) -> &'a str {
        &key[..start.max(self.prefix.len())]
    }

    /// The length of the innermost directory of `key` whose neighbours are known
    /// or asked for.
    fn directory_named(&self, key: &str) -> usize {
        let ends = key.match_indices('/').map(|(slash, _)| slash + 1);
        let within = ends.filter(|&end| end > self.prefix.len());
        let named = within.filter(|&end| {
            let around = self.around(key, name_start(key, end - 1));
            match self.known.get(around) {
                Some(Known::All) => true,
                Some(Known::UpTo(last, _)) => key[..end] <= **last,
                Some(Known::Nothing) => self.asked.values().any(|asked| asked == around),
                None => false,
            }
        });
        named.last().unwrap_or(0)
    }

    /// The directories around the last key of the range `at` whose own directories
    /// are worth asking for, with the token where those go on that are not known.
    fn unknown(&self, at: usize) -> Vec<(String, Option<String>)> {
        let range = &self.ranges[at];
        let Some(sample) = range.sample.as_ref().filter(|_| range.divisible()) else {
            return Vec::new();
        };
        let key = sample.last.as_str();
        // Those that the next range is in too have no more to show before it.
        let stop = self.stop(at).map_or(0, |stop| shared(key, stop));
        let from = name_start(key, stop.max(self.prefix.len()));
        let around = sample.directories.iter();
        let worth =
            around.filter(|(start, keys, children)| *start >= from && *keys >= children * DENSE);
        worth
            .filter_map(|&(start, _, _)| {
                let end = start + key[start..].find('/')? + 1;
                let around = self.around(key, start);
                match self.known.get(around) {
                    None => Some((around.to_owned(), None)),
                    Some(Known::UpTo(last, token)) if key[..end] > **last => {
                        Some((around.to_owned(), Some(token.clone())))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// The requests there is room for.
    fn requests(&mut self) -> Vec<Request> {
        let mut requests = Vec::new();
        for range in &mut self.ranges {
            if self.active == self.most {
                return requests;
            }
            if range.state == State::Ready {
                range.state = State::Asked;
                self.active += 1;
                requests.push(Request {
                    id: range.id,
                    directory: None,
                    after: None,
                    token: range.token.take(),
                });
            }
        }
        for at in 0..self.ranges.len() {
            for (directory, token) in self.unknown(at) {
                if self.active == self.most {
                    return requests;
                }
                let id = self.id();
                self.active += 1;
                self.known.insert(directory.clone(), Known::Nothing);
                self.asked.insert(id, directory.clone());
                requests.push(Request {
                    id,
                    directory: Some(directory),
                    after: None,
                    token,
                });
            }
        }
        // From the last one, so that each comes right after the range it was made for.
        for (after, hoped) in self.guesses(self.most - self.active).into_iter().rev() {
            let starts_before = |range: &Range| range.after.as_ref().is_none_or(|it| *it < after);
            let at = self.ranges.partition_point(starts_before);
            let before = &self.ranges[at - 1];
            let fits = before.divisible()
                && before.sample.as_ref().is_some_and(|it| it.last < after)
                && self.stop(at - 1).is_none_or(|stop| *after < *stop);
            if !fits {
                continue;
            }
            let id = self.id();
            self.active += 1;
            let range = Range::new(id, Some(after.clone()), hoped.max(1.0));
            self.ranges.insert(at, range);
            self.expect(at - 1);
            requests.push(Request {
                id,
                directory: None,
                after: Some(after),
                token: None,
            });
        }
        requests
    }

    /// Strings to start up to `room` more ranges after, in order, and the keys
    /// expected in each.
    fn guesses(&self, mut room: usize) -> Vec<(String, f64)> {
        let mut guesses: Vec<(String, f64)> = Vec::new();
        let ranges = self.ranges.iter().enumerate();
        let mut open: Vec<(usize, f64)> = ranges
            .filter(|(_, range)| range.divisible())
            .map(|(at, range)| (at, range.left))
            .collect();
        if room == 0 || open.is_empty() {
            return guesses;
        }
        open.sort_by(|a, b| b.1.total_cmp(&a.1));
        let left: f64 = open.iter().map(|(_, left)| left).sum();
        let part = (left / (room + open.len()) as f64).max(PART);
        let (mut levels, mut feelers) = (Vec::new(), Vec::new());
        for (at, left) in open {
            if room == 0 {
                break;
            }
            let starts: Vec<&String> = self.starts(at).collect();
            if starts.is_empty() {
                let (more, feel) = self.ahead(at);
                levels.extend(more);
                feelers.push(feel);
                continue;
            }
            // The first of these also ends the directory that the range is in.
            let parts = ((left / part).round() as usize).clamp(1, room.min(starts.len()));
            let starts = (0..parts).map(|i| starts[i * starts.len() / parts].clone());
            guesses.extend(starts.map(|start| (start, left / parts as f64)));
            room -= parts;
        }
        // Few at first, and more once they prove right.
        let unproven = self.ranges.iter().filter(|range| range.hoped > 0.0);
        let allowed = (GUESSES + MORE_GUESSES * self.right)
            .min((2 * GUESSES + self.pages).saturating_sub(self.wrong))
            .saturating_sub(unproven.count());
        let mut room = room.min(allowed);
        let most = feelers.iter().map(Vec::len).max().unwrap_or(0);
        let feelers = (0..most).flat_map(|i| feelers.iter().filter_map(move |feel| feel.get(i)));
        for feeler in feelers.take(room) {
            guesses.push((feeler.clone(), PAGE as f64));
            room -= 1;
        }
        // Names can be fewer than they seem, as where numbers have no leading
        // zeros.
        let share = ((self.came + PAGE as f64) / (self.hoped + PAGE as f64)).max(0.1);
        levels.sort_by(|a, b| b.keys().total_cmp(&a.keys()));
        for level in levels {
            let parts = ((level.keys() * share / part).round() as usize).min(room);
            if parts == 0 {
                break;
            }
            let hoped = level.keys() / parts as f64;
            guesses.extend(level.divide(parts).map(|start| (start, hoped)));
            room -= parts;
        }
        guesses.sort_by(|a, b| a.0.cmp(&b.0));
        guesses.dedup_by(|a, b| a.0 == b.0);
        guesses
    }
}

/// List everything under `prefix` with up to `most` requests at a time.
pub(super) async fn enumerate(
    store: &impl Store,
    prefix: &str,
    most: usize,
    emit: &mut impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    let mut ranges = Ranges::new(prefix, most);
    let mut active = FuturesUnordered::new();
    let mut found = Vec::new();
    while !ranges.done() {
        for request in ranges.requests() {
            active.push(async move {
                let token = request.token.as_deref();
                let page = match &request.directory {
                    Some(directory) => read(store, directory, true, token).await,
                    None => read_after(store, prefix, false, token, request.after.as_deref()).await,
                };
                (request, page)
            });
        }
        let Some((request, page)) = active.next().await else {
            break;
        };
        if request.directory.is_some() {
            // A policy can refuse these, and nothing depends on them.
            ranges.named(request.id, page.ok());
            continue;
        }
        let page = page.map_err(|error| match &request.after {
            // A service need not know `StartAfter`.
            Some(_) if super::turned_down(&error) => error.context(Unordered),
            _ => error,
        })?;
        ranges.page(request.id, page, &mut found)?;
        for entry in found.drain(..) {
            emit(entry)?;
        }
    }
    ensure!(ranges.done(), "S3 listing ended early");
    Ok(())
}

#[cfg(test)]
mod tests;
