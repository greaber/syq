//! Listing everything under a prefix in many ranges of keys at the same time.
//!
//! A page of a listing names a thousand keys and the token of the next page,
//! so one listing of a large directory takes a round trip for every thousand
//! keys. Here several listings of the same prefix run at once. Each starts
//! after another string (`StartAfter`), goes on with its tokens, and ends before
//! the first key of the next one. If it comes there before that one has answered,
//! it goes on, and that one is dropped.
//!
//! This relies on two things: a listing that starts after a string returns the
//! rest of what the whole listing returns, and the keys come in a known order
//! ([`Order`]). So only services are listed like this that have been seen to do
//! both, with many kinds of names ([`crate::s3::listing::order`]). If keys come in
//! another order after all, this fails with [`Misfit`], and the caller lists the
//! prefix in another way.
//!
//! Where to start ranges is guessed from the names listed so far
//! ([`Ranges::ahead`]), and from pages that name directories. The first names of
//! a page are enough for that. From far away, the rest can take several times
//! as long to arrive, so the next requests do not wait for it. A guess that
//! has nothing of its own, or fails, costs a request and no more. Wasted guesses
//! may at most be as many as the pages that brought keys, and a few more.
//!
//! Some services tell the token of the next page before the keys of one. Then the next
//! request need not wait for the page either, and that is no guess. What comes of it is
//! only looked at once the page before is done, as if it had been asked for then.
//!
//! Others tell only at the end of a page whether more follow ([`Store::tells_last`]).
//! There, a request for the directories goes out together with the first one. Its answer
//! takes less time than a full page, and then ranges start in the directories, evenly
//! spread, as nothing is known about what they hold.
//!
//! Near a service, or where it takes its time for each key, small pages at once are there
//! sooner than large ones. So ranges ask for no more keys than they seem to have and a
//! few, by which one sees the start of the next. That answers sooner than another page
//! could, so the one before waits for it. From far away, a page takes hardly longer with
//! a thousand keys, and nothing waits.
//!
//! The keys are not reported in order. But a download can begin meanwhile, and
//! a directory's marker can make it private, so the marker of a directory is
//! reported before anything in it. For that, no range starts within a
//! directory before the listing has passed its marker: a guess only goes on
//! from directories around a key that is reported, and one from the name of a
//! directory starts before that name, so that its range has the marker. That of the
//! prefix itself also comes with the directories there, so it is reported before what
//! comes sooner than the first page ([`Ranges::report`]).
//!
//! If nothing goes on with the keys before all are there, an earlier listing can
//! say where to start ([`Starts`]). Then one round of requests can be enough. Those
//! ranges are sure to be of use, so the one before waits for them.
use super::{
    super::block::Block, check_keys, check_size, read, Begun, Entry, Keys, Order, Page, Piece,
    Store,
};
use anyhow::{ensure, Result};
use futures_util::{future::Either, stream::FuturesUnordered, StreamExt};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    future::Future,
    ops::Bound::{Excluded, Unbounded},
    ops::RangeInclusive,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
    time::Instant,
};

/// Keys in a full page.
const PAGE: usize = 1000;
/// Keys to ask for beyond those that a range had in an earlier listing, as one in so many
/// of them, and a few. A range has to show the first key of the next one, and there can
/// be new ones.
const SPARE: usize = 16;
/// The fewest keys to ask for. A smaller page would not arrive any sooner.
const LEAST: usize = 250;
/// Guesses that may be open at the start. Each that proves right allows more.
const GUESSES: usize = 32;
const MORE_GUESSES: usize = 8;
/// Ranges to start with where only the names of directories are known yet.
const SPREAD: usize = 16;
/// Guesses that may come to nothing, beside as many as the pages that brought keys.
const WASTED: usize = 32;
/// Requests for the names of directories, beside two for each such page.
const PROBES: usize = 16;
/// Keys that a guess should find, if the listing can send enough requests. Names are not
/// spread evenly, so with fewer to each, fewer ranges have to go on for another page.
/// That pays if new connections do, and otherwise not: the last page of a range is rarely
/// full.
const PART: RangeInclusive<f64> = 0.5..=1.5;
/// Keys that arrive over a connection in use while a new one is opened, and brought
/// up to speed for its first page. From a far and fast service it is several pages, and
/// less than one from a service that takes its time for each page. That costs more.
const COLD: RangeInclusive<f64> = 0.1..=4.0;
/// Up to this much, the service is near, or takes its time. Then several small pages at once
/// bring keys sooner than one, and a range waits for the next one to answer.
const NEAR: f64 = 0.7;
/// Round trips to open a connection, and about how many more until it has brought a page.
const OPENS: f64 = 3.0;
const SPEEDS_UP: f64 = 2.5;
/// How long a range waits for the next one while nothing at all arrives. That one can be held
/// up, and then a request more is better than to wait for it.
const PATIENCE: Duration = Duration::from_secs(1);
/// Keys asked for beyond those that a range should have, as a share of those. So it mostly
/// reaches the first ones of the next range.
const MARGIN: f64 = 0.25;
/// The fewest keys that a range gets at a time, unless it is known to have less.
const SMALL_PAGE: f64 = 500.0;
/// Keys to a directory, on average, that make a request for its neighbours
/// worthwhile.
const DENSE: u32 = 16;
/// And for a request that goes on with more of them. One for a thousand small ones says little,
/// and has to wait for the one before it. Guesses do not.
const DENSER: u32 = 50;
/// The most pages of a range that are asked for before one is done. They are kept until then.
const EARLY: usize = 8;
/// The first keys of a range, by which the one before knows its end. One would
/// do, unless it is deleted meanwhile.
const FIRST_KEYS: usize = 16;
/// Names that say nothing about others.
const FEW: u32 = 16;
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

/// A string that comes after names less than `start`, and before `start` and
/// everything that begins with it, or as good as that.
///
/// A slash in place of the last character would make this a name in a directory,
/// whose marker comes before.
fn just_before(start: &str) -> Option<String> {
    let last = start
        .bytes()
        .last()
        .filter(|last| (b'"'..0x80).contains(last))?;
    let before = if last == b'0' { b'.' } else { last - 1 };
    Some(format!(
        "{}{}~",
        &start[..start.len() - 1],
        char::from(before)
    ))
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
    fn new(mut keys: &[&str]) -> Self {
        let last = keys[keys.len() - 1];
        // The marker of the directory that they are in is not one of its names.
        if keys.len() > 1 && last.starts_with(keys[0]) {
            keys = &keys[1..];
        }
        let first = keys[0];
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
    /// The page on its way begins with all that is left before the next range.
    Ending,
    /// Its page goes on beyond the start of the next range, which has yet to show
    /// anything.
    Waiting,
    /// Goes on with its token.
    Ready,
    Done,
}

/// The keys from after a string to where the next range begins.
struct Range {
    id: usize,
    after: Option<String>,
    /// If set, no key is between this and `after`.
    empty: Option<String>,
    state: State,
    token: Option<String>,
    /// The first keys of its first page, once that has come.
    first: Option<Vec<String>>,
    /// The last key that it reported, and that of its last whole page. Before those,
    /// what it starts after.
    last: String,
    passed: String,
    /// What the page on its way has brought so far, and whether no other page follows.
    brought: Vec<Piece>,
    final_page: bool,
    /// How many objects that page has told, with those that are not its own.
    told: usize,
    /// The last key that it passed before that page.
    before: String,
    /// Whether it has asked for its first page again, and had none of its keys since.
    again: bool,
    /// The latest page that reported any, and how many did.
    sample: Option<Sample>,
    pages: usize,
    /// Whether strings to feel for others were tried since the last whole page.
    felt: bool,
    /// How many keys the page on its way should still bring. Others start after those.
    coming: f64,
    /// Which of its requests the page on its way answers, and how many it has sent.
    turn: usize,
    asked: usize,
    /// Keys expected after that and before the next range, and those expected in
    /// this one when it was made.
    left: f64,
    hoped: f64,
    /// Whether an earlier listing had keys here, and how many that this one has not had
    /// yet, with a few to spare.
    noted: bool,
    missing: usize,
    /// Whether the size of the page on its way is from that.
    sized: bool,
    /// Whether the range before waits for it, as it will answer before another page could.
    soon: bool,
    /// The range after this one when it last went on.
    next: Option<usize>,
    /// Whether its first page should have all of it, as it had in that listing.
    fits: bool,
    /// The most keys on the page that is on its way, and how many of them should be its own.
    most: usize,
    meant: usize,
    /// Keys that it has found beyond the start of the next range, which has yet to show
    /// anything. If that fails, they are its own.
    held: Vec<Piece>,
    /// The pages after the one on its way that are asked for already, and the token of the
    /// page after those, if it is known.
    early: VecDeque<Ahead>,
    following: Option<String>,
}

/// A page that is asked for before the one that it follows is done.
struct Ahead {
    turn: usize,
    token: String,
    meant: usize,
    most: usize,
}

/// A range to start.
struct Guess {
    after: String,
    /// The keys expected in it.
    hoped: f64,
    /// Whether it is known that a directory comes after that.
    directory: bool,
    /// Whether it only feels for others.
    feels: bool,
}

/// How many keys to ask for, so that a range surely has so many.
fn with_margin(keys: usize) -> usize {
    ((keys as f64 * (1.0 + MARGIN)) as usize).min(PAGE)
}

/// Strings to start ranges after at once, in the order of the keys, and about how many
/// keys each has.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::s3) struct Starts {
    pub after: Vec<String>,
    pub each: usize,
}
impl Starts {
    /// Whether these still divide the keys well if `others` does now: not many are in one
    /// part, and there is no long gap.
    pub fn divide(&self, others: &Self) -> bool {
        let sorted = |starts: &Self| {
            let mut after = starts.after.clone();
            after.sort_unstable();
            after
        };
        let (mine, others) = (sorted(self), sorted(others));
        if mine.is_empty() || others.is_empty() {
            return mine.len() == others.len();
        }
        let gap = 2 * mine.len().div_ceil(others.len()) + 2 + mine.len() / 10;
        let (mut last, mut empty) = (0, 0);
        let ends = mine
            .iter()
            .map(|start| others.partition_point(|other| other <= start));
        ends.chain([others.len()]).all(|passed| {
            let within = passed - last;
            last = passed;
            empty = if within == 0 { empty + 1 } else { 0 };
            within <= 4 && empty <= gap
        })
    }
}

impl Range {
    fn new(id: usize, after: Option<String>, hoped: f64) -> Self {
        let last = after.clone().unwrap_or_default();
        Self {
            id,
            after,
            empty: None,
            state: State::Asked,
            token: None,
            first: None,
            passed: last.clone(),
            before: last.clone(),
            again: false,
            brought: Vec::new(),
            final_page: false,
            told: 0,
            last,
            sample: None,
            pages: 0,
            felt: false,
            coming: 0.0,
            turn: 0,
            asked: 0,
            left: 0.0,
            hoped,
            noted: false,
            missing: 0,
            sized: false,
            soon: false,
            next: None,
            fits: false,
            most: PAGE,
            meant: PAGE,
            held: Vec::new(),
            early: VecDeque::new(),
            following: None,
        }
    }
    /// How many keys of its own its next page should bring, and how many to ask for, if `page`
    /// is enough at a time.
    fn next_page(&mut self, page: usize) -> (usize, usize) {
        // The last page of a range that is as it was can be a small one.
        self.sized = self.missing > 0;
        let (meant, most) = match self.missing {
            0 => (page, with_margin(page)),
            missing => [missing.clamp(LEAST, PAGE); 2].into(),
        };
        self.missing = self.missing.saturating_sub(most);
        (meant, most)
    }
    /// How many keys of its own the pages on their way should still bring.
    fn coming(&self) -> f64 {
        self.coming + self.early.iter().map(|page| page.meant as f64).sum::<f64>()
    }
    /// Whether the range before leaves to it what comes after its start, before it has shown
    /// anything.
    fn is_sure(&self) -> bool {
        self.noted || self.soon
    }
    /// The next range begins on the page on its way, so those after that are of no use.
    fn end(&mut self) {
        self.state = State::Ending;
        self.early.clear();
    }
    /// Whether it has yet to show anything.
    fn unseen(&self) -> bool {
        self.state == State::Asked && self.first.is_none()
    }
    /// Whether it has reported nothing.
    fn bare(&self) -> bool {
        self.last == self.after.as_deref().unwrap_or_default()
    }
    /// Whether the page on its way should have all of it.
    fn fits(&self) -> bool {
        self.pages == 0 && self.fits
    }
    /// Whether another range can start between this one and the next.
    fn divisible(&self) -> bool {
        let goes_on = matches!(self.state, State::Asked | State::Ready) && !self.final_page;
        goes_on && self.sample.is_some() && self.held.is_empty() && !self.fits()
    }
    /// Report these objects, which come after all that it has reported.
    fn report(&mut self, objects: Piece, found: &mut Vec<Piece>) {
        if let Some(last) = objects.last() {
            last.clone_into(&mut self.last);
            self.brought.push(objects.clone());
            found.push(objects);
        }
    }
    /// Learn from the names that the page has brought so far how others are made, unless they
    /// are so few that those before them say more. Returns whether it has.
    fn learn(&mut self) -> bool {
        let mut keys: Vec<&str> = self.brought.iter().flat_map(Piece::keys).collect();
        if keys.is_empty() || (self.sample.is_some() && keys.len() < FEW as usize) {
            return false;
        }
        if !keys.is_sorted() {
            keys.sort_unstable();
        }
        self.sample = Some(Sample::new(&keys));
        true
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
    turn: usize,
    /// The directory whose directories are asked for, rather than keys.
    directory: Option<String>,
    after: Option<String>,
    token: Option<String>,
    most: usize,
}

/// What the keys of a page reach.
enum Reach {
    /// Nothing but this range.
    Inside,
    /// The first keys of the next one.
    Next,
    /// Where the next one starts, whose first keys are not known yet.
    Unsure,
}

struct Ranges {
    prefix: String,
    order: Order,
    /// The most requests at a time.
    most: usize,
    /// In the order of what they start after.
    ranges: Vec<Range>,
    ids: usize,
    active: usize,
    /// The most there were. So many connections are open, and so many others that nothing
    /// has used yet.
    connections: usize,
    unused: usize,
    /// A string that no key is after.
    end: Option<String>,
    /// Requests for directories, what is known for each directory around
    /// them, and their names without the slash.
    asked: HashMap<usize, String>,
    known: HashMap<String, Known>,
    directories: BTreeSet<String>,
    /// The keys that directories at each depth had lately, and whether some had no more.
    in_each: Vec<(f64, bool)>,
    /// Requests for directories. Pages that brought keys, and guesses that did and
    /// that did not.
    probes: usize,
    pages: usize,
    right: usize,
    wrong: usize,
    /// Whether the service does not take a string to start after.
    refused: bool,
    /// Whether directories are of use before the first page is there. See [`Store::tells_last`].
    /// They are not if it is noted how many keys there are.
    tells_last: bool,
    /// The marker of the directory at the prefix, if a request for directories has found it
    /// before anything is reported.
    marker: Option<Piece>,
    /// The bytes at each place of the keys that ranges began with.
    places: Vec<Bytes>,
    /// Keys that guesses should have brought lately, and those that came.
    hoped: f64,
    came: f64,
    /// See [`PART`] and [`COLD`], in keys. Until they are known, new connections are
    /// taken to cost much.
    part: f64,
    cold: f64,
    /// The shortest time it took until a page began to arrive, in seconds, over a
    /// connection in use, and without the time to open it over a new one.
    begins: [f64; 2],
}

impl Ranges {
    fn new(prefix: &str, order: Order, most: usize, starts: Starts) -> Self {
        let spare = (starts.each / SPARE + FIRST_KEYS).min(PAGE);
        let fits = starts.each.saturating_add(FIRST_KEYS) <= PAGE;
        let missing = match starts.each.saturating_add(spare) {
            missing if fits => missing.min(PAGE),
            missing => missing,
        };
        let range = |id, after| Range {
            state: State::Ready,
            noted: id > 0,
            missing,
            fits,
            ..Range::new(id, after, 0.0)
        };
        let mut ranges = vec![range(0, None)];
        for after in starts.after {
            let last = ranges.last().and_then(|range| range.after.as_deref());
            // They were noted by another run, which could know another order.
            if after.starts_with(prefix) && last.is_none_or(|last| order.follows(&after, last)) {
                ranges.push(range(ranges.len(), Some(after)));
            }
        }
        if let [all] = &mut ranges[..] {
            (all.missing, all.fits) = (0, false);
        }
        Self {
            prefix: prefix.to_owned(),
            order,
            most,
            ids: ranges.len(),
            ranges,
            active: 0,
            connections: 0,
            unused: 0,
            end: None,
            asked: HashMap::new(),
            known: HashMap::new(),
            directories: BTreeSet::new(),
            in_each: Vec::new(),
            probes: 0,
            pages: 0,
            right: 0,
            wrong: 0,
            refused: false,
            tells_last: false,
            marker: None,
            places: Vec::new(),
            hoped: 0.0,
            came: 0.0,
            part: PART.end() * PAGE as f64,
            cold: COLD.end() * PAGE as f64,
            begins: [f64::INFINITY; 2],
        }
    }

    /// Weigh new connections by how long a round trip takes, and how long the service took
    /// to begin a page, for which a connection may have been `opened`.
    fn weigh(&mut self, round: Option<Duration>, took: Duration, opened: bool) {
        let (round, mut took) = (round.map(|round| round.as_secs_f64()), took.as_secs_f64());
        // A page that was there already says nothing.
        let Some(round) = round.filter(|round| took >= *round) else {
            return;
        };
        if opened {
            took = (took - OPENS * round).max(round);
        }
        let shortest = &mut self.begins[usize::from(opened)];
        *shortest = shortest.min(took);
        let begins = self.begins.into_iter().find(|begins| begins.is_finite());
        let pages = (OPENS + SPEEDS_UP) * round / begins.unwrap_or(took).max(1e-3);
        let cold = pages.clamp(*COLD.start(), *COLD.end());
        self.cold = cold * PAGE as f64;
        self.part =
            PAGE as f64 * (cold * PART.end() / COLD.end()).clamp(*PART.start(), *PART.end());
    }

    fn id(&mut self) -> usize {
        self.ids += 1;
        self.ids - 1
    }

    fn done(&self) -> bool {
        self.ranges.iter().all(|range| range.state == State::Done)
    }

    /// A string that the next range's first key is after, or that nothing is after.
    fn stop(&self, at: usize) -> Option<&str> {
        let next = self.ranges.get(at + 1);
        let next = next.map(|next| next.empty.as_ref().or(next.after.as_ref()));
        next.unwrap_or(self.end.as_ref()).map(String::as_str)
    }

    /// The range `at` has no key of its own, since the next one begins with the
    /// same. What is before that is up to the range before it.
    fn give_up(&mut self, at: usize) {
        let range = self.ranges.remove(at);
        if let Some(next) = self.ranges.get_mut(at) {
            next.empty = range.empty.or(range.after);
        }
        self.expect(at - 1);
    }

    /// Whether a range that has asked for its first page again now begins after the first
    /// key that it had shown. The range before has left to it what comes from there on.
    fn begins_later(&mut self, at: usize, objects: &Piece) -> bool {
        let range = &mut self.ranges[at];
        let (ends, again) = (range.token.is_none(), range.again);
        let shown = range.first.as_ref().and_then(|first| first.first());
        let Some(shown) = shown.filter(|_| again && self.order != Order::Documented) else {
            return false;
        };
        match objects.first() {
            Some(first) => {
                range.again = false;
                self.order.follows(first, shown)
            }
            None => ends,
        }
    }

    /// Note the first keys of a range. Returns whether they come after what it was to
    /// start after.
    fn starts_with(&mut self, at: usize, objects: &Piece) -> bool {
        let range = &mut self.ranges[at];
        if let (Some(first), Some(after)) = (objects.first(), &range.after) {
            if !self.order.follows(first, after) {
                self.refused = true;
                return false;
            }
        }
        let first = objects.keys().take(FIRST_KEYS);
        range.first = Some(first.map(str::to_owned).collect());
        if let Some(first) = objects.first() {
            for (place, &byte) in first.as_bytes().iter().enumerate() {
                if self.places.len() == place {
                    self.places.push(Bytes::default());
                }
                self.places[place].add(byte);
            }
        }
        true
    }

    /// Without the range `at`, which has shown nothing that is of use, the one before
    /// goes on to the next.
    fn drop_guess(&mut self, at: usize) {
        self.wrong += 1;
        self.ranges.remove(at);
        self.expect(at - 1);
    }

    /// Report these objects of the range `at`. The marker of the directory that they all are in
    /// has to come before them, and the page that has it can be on its way still.
    fn report(&mut self, at: usize, objects: Piece, found: &mut Vec<Piece>) {
        let marker = self.marker.take_if(|_| !objects.is_empty());
        if let Some(marker) = marker.filter(|_| at > 0) {
            self.prefix.clone_into(&mut self.ranges[0].last);
            found.push(marker);
        }
        self.ranges[at].report(objects, found);
    }

    /// Take objects of a page while the rest is on its way. They are reported at once.
    /// Guesses go on from the first of them, and a marker among these has to come before
    /// what those find. Returns whether there can be other requests to send now.
    fn begun(
        &mut self,
        turn: (usize, usize),
        begun: Begun,
        found: &mut Vec<Piece>,
    ) -> Result<bool> {
        let asked = |range: &Range| (range.id, range.turn) == turn;
        // One that is given up leaves its keys to the one before it, as one that ends
        // leaves them to the next.
        let Some(at) = self.ranges.iter().position(asked) else {
            return Ok(false);
        };
        let ranges = self.ranges.len();
        let mut objects = begun.objects;
        ensure!(
            objects.keys().all(|key| key.starts_with(&self.prefix)),
            "S3 listing returned a key outside the requested prefix"
        );
        let first = self.ranges[at].brought.is_empty();
        self.ranges[at].told += objects.len();
        check_size(self.ranges[at].told)?;
        if self.ranges[at].first.is_none() && !self.starts_with(at, &objects) {
            self.drop_guess(at);
            return Ok(true);
        }
        if self.begins_later(at, &objects) {
            return Err(Misfit::of(&objects, false));
        }
        let range = &mut self.ranges[at];
        if !self.order.sorted(&range.passed, &objects) {
            return Err(Misfit::of(&objects, true));
        }
        if let Some(last) = objects.last() {
            last.clone_into(&mut range.passed);
        }
        if range.state == State::Ending {
            return Ok(false);
        }
        range.final_page = !begun.more;
        if !range.held.is_empty() {
            range.held.push(objects);
            return Ok(false);
        }
        // If the page before had to be asked for again and was shorter, some of these are
        // reported already.
        objects.skip(self.past(at, &objects));
        let Some((own, reach)) = self.own(at, &objects) else {
            return Err(Misfit::of(&objects, false));
        };
        let over = matches!(reach, Reach::Next);
        self.hold(at, &mut objects, own, reach);
        self.proved(at, own, !over && begun.more);
        if over && own == 0 && at > 0 && self.ranges[at].bare() {
            self.give_up(at);
            return Ok(true);
        }
        self.report(at, objects, found);
        // Twice as many say more.
        let range = &mut self.ranges[at];
        let brought: usize = range.brought.iter().map(Piece::len).sum();
        let more = range
            .sample
            .as_ref()
            .is_some_and(|sample| brought >= 2 * sample.keys);
        if over {
            // The rest of the page is the next range's.
            range.end();
        }
        let learns = first || over || more;
        if learns {
            range.coming = range.meant.saturating_sub(range.told) as f64;
            range.learn();
            self.expect_around(at, false);
        }
        Ok(learns || self.ranges.len() != ranges)
    }

    /// Leave the range `at` its `own` objects, and keep the others while it is unsure
    /// whose they are.
    fn hold(&mut self, at: usize, objects: &mut Piece, own: usize, reach: Reach) {
        if matches!(reach, Reach::Unsure) {
            let mut others = objects.clone();
            others.skip(own);
            self.ranges[at].held.push(others);
        }
        objects.truncate(own);
    }

    /// Whether a range waits for one that is not sure to answer soon after all.
    fn waits(&self) -> bool {
        let pairs = self.ranges.iter().zip(self.ranges.iter().skip(1));
        pairs.into_iter().any(|(range, next)| {
            !range.held.is_empty() && next.soon && !next.noted && next.first.is_none()
        })
    }

    /// Wait for none of those any more.
    fn wait_no_longer(&mut self) {
        self.ranges.iter_mut().for_each(|range| range.soon = false);
    }

    /// Go on with the ranges that hold keys beyond the start of the next one, where that
    /// has shown its first ones by now, or has failed. Returns whether any
    /// has.
    fn resume(&mut self, found: &mut Vec<Piece>) -> Result<bool> {
        if self.refused {
            // None of the others would be of use.
            let asked = |range: &Range| !range.noted || range.state != State::Ready;
            self.ranges
                .retain(|range| asked(range) || range.first.is_some());
        }
        let (mut at, mut any) = (0, false);
        while at < self.ranges.len() {
            let waits = |next: &Range| next.is_sure() && next.first.is_none();
            let unsure = self.ranges.get(at + 1).is_some_and(waits);
            if unsure || self.ranges[at].held.is_empty() {
                at += 1;
                continue;
            }
            any = true;
            let mut over = false;
            for mut objects in std::mem::take(&mut self.ranges[at].held) {
                if !self.ranges[at].held.is_empty() {
                    self.ranges[at].held.push(objects);
                    continue;
                }
                let Some((own, reach)) = self.own(at, &objects) else {
                    return Err(Misfit::of(&objects, false));
                };
                over = matches!(reach, Reach::Next);
                self.hold(at, &mut objects, own, reach);
                self.report(at, objects, found);
                if over {
                    break;
                }
            }
            let range = &mut self.ranges[at];
            let waited = range.state == State::Waiting;
            if waited {
                range.learn();
                range.brought.clear();
            }
            if over && range.bare() && at > 0 {
                self.give_up(at);
                continue;
            }
            if over && !waited {
                range.end();
            } else if over {
                range.state = State::Done;
            } else if waited && range.held.is_empty() {
                range.state = State::Ready;
                if range.token.is_none() {
                    range.state = State::Done;
                    // Nothing goes on with keys meanwhile, so nobody needs the markers.
                    self.ends(at, &Block::default().into())?;
                }
            }
            self.expect_around(at, false);
            at += 1;
        }
        Ok(any)
    }

    /// The listing ends with the range `at`, whose last page had these `objects`. If a
    /// later one has keys, they are new.
    fn ends(&mut self, at: usize, objects: &Piece) -> Result<()> {
        self.nothing_after(at + 1);
        let more = self.ranges.len() > at + 1;
        if more && self.order != Order::Documented {
            return Err(Misfit::of(objects, false));
        }
        Ok(())
    }

    /// How many of these `objects` of the range `at` are not to be reported.
    fn past(&self, at: usize, objects: &Piece) -> usize {
        // It has reported some already, or those before it have. They go on beyond the
        // start of the next one if that shows less.
        let mut last = self.ranges[at].last.as_str();
        for before in self.ranges[..at].iter().rev() {
            if self.order.follows(&before.last, last) {
                last = &before.last;
            }
            if !before.bare() {
                break;
            }
        }
        // Up to the first key that it showed, they are up to the one before. Others can
        // be new there if its first page had to be asked for again.
        let first = self.ranges[at].first.as_ref().filter(|_| at > 0);
        let first = first.and_then(|first| first.first());
        objects.count(|key| {
            !self.order.follows(key, last)
                || first.is_some_and(|first| self.order.follows(first, key))
        })
    }

    /// How many of a range's next keys are its own, and what the others reach. `None`
    /// if they do not fit the next range.
    fn own(&mut self, at: usize, objects: &Piece) -> Option<(usize, Reach)> {
        while let Some(next) = self.ranges.get(at + 1) {
            let after = next.after.as_deref().unwrap_or_default();
            let Some(first) = &next.first else {
                let last = objects.last();
                if !last.is_some_and(|last| self.order.follows(last, after)) {
                    break;
                }
                // Nor if all that it can have is here already.
                let later = self
                    .ranges
                    .get(at + 2)
                    .and_then(|later| later.after.as_ref());
                let here = self.ranges[at].final_page
                    || last
                        .zip(later)
                        .is_some_and(|(last, later)| self.order.follows(last, later));
                if next.noted || (next.soon && !here) {
                    let own = objects.count(|key| !self.order.follows(key, after));
                    return Some((own, Reach::Unsure));
                }
                // This range is there before the next one has shown anything. That
                // can have to open a connection first, so do not wait for it.
                self.wrong += 1;
                self.ranges.remove(at + 1);
                continue;
            };
            let start = first.first().map_or(after, |first| first.as_str());
            let (mut own, mut first) = (objects.count(|key| self.order.follows(start, key)), first);
            // One after that can have begun with a key that is gone by now.
            for later in &self.ranges[at + 2..] {
                let last = own.checked_sub(1).map(|last| objects.key(last));
                let after = later.after.as_deref().unwrap_or_default();
                if !last.is_some_and(|last| self.order.follows(last, after)) {
                    break;
                }
                let Some(all) = &later.first else {
                    if later.is_sure() {
                        // It could show some that the one before it does not.
                        let own = objects.count(|key| !self.order.follows(key, after));
                        return Some((own, Reach::Unsure));
                    }
                    continue;
                };
                let start = all.first().map_or("", |start| start.as_str());
                let before = objects.count(|key| self.order.follows(start, key));
                if before < own && !all.is_empty() {
                    (own, first) = (before, all);
                }
            }
            if own == objects.len() {
                break;
            }
            // Its first key can be gone by now, but hardly all that were noted.
            let beyond = objects.key(own);
            let sure = self.order == Order::Documented || first.iter().any(|key| key == beyond);
            return sure.then_some((own, Reach::Next));
        }
        Some((objects.len(), Reach::Inside))
    }

    /// Note whether a guess brought `own` keys and maybe more.
    fn proved(&mut self, at: usize, own: usize, goes_on: bool) {
        let range = &mut self.ranges[at];
        if range.hoped > 0.0 {
            let came = if goes_on { range.hoped } else { own as f64 };
            self.hoped = self.hoped * 0.99 + range.hoped;
            self.came = self.came * 0.99 + came.min(range.hoped);
            range.hoped = 0.0;
            match own > 0 {
                true => self.right += 1,
                false => self.wrong += 1,
            }
        }
    }

    /// Take the answer to this request of a range.
    fn comes(
        &mut self,
        (id, _): (usize, usize),
        page: Result<Keys>,
        found: &mut Vec<Piece>,
    ) -> Result<()> {
        match page {
            Ok(page) => self.page(id, page, found),
            Err(error) => self.failed(id, error),
        }
    }

    /// The listing is done, as these `objects` are all that come after the range `at`. Report
    /// those that the ranges there have not reported yet.
    fn finish(&mut self, at: usize, mut objects: Piece, found: &mut Vec<Piece>) {
        for later in at + 1..self.ranges.len() {
            // A service can start a range late, so it begins with the first key that it showed.
            let next = self.ranges.get(later + 1);
            let first = next.and_then(|next| next.first.as_ref()?.first());
            let end = match (first, next.and_then(|next| next.after.as_ref())) {
                (Some(first), _) => objects.count(|key| self.order.follows(first, key)),
                (_, Some(after)) => objects.count(|key| !self.order.follows(key, after)),
                _ => objects.len(),
            };
            let mut own = objects.clone();
            own.truncate(end);
            objects.skip(end);
            let range = &self.ranges[later];
            own.skip(own.count(|key| !self.order.follows(key, &range.last)));
            if !matches!(range.state, State::Done | State::Ending) {
                self.report(later, own, found);
            }
            // Nothing that is still on its way is for it.
            let range = &mut self.ranges[later];
            (range.state, range.turn) = (State::Done, usize::MAX);
            range.held.clear();
            range.early.clear();
        }
    }

    /// Take what is left of a page of a range, and add its own objects to `found`.
    fn page(&mut self, id: usize, page: Keys, found: &mut Vec<Piece>) -> Result<()> {
        // A range that is given up leaves its keys to the one before it.
        let Some(at) = self.ranges.iter().position(|range| range.id == id) else {
            return Ok(());
        };
        let mut objects = page.objects;
        let one = self.ranges.len() == 1;
        let range = &mut self.ranges[at];
        let (before, whole) = (std::mem::take(&mut range.told), page.told == 0);
        ensure!(
            whole || page.told == before,
            "objects of an S3 listing were lost on their way"
        );
        range.final_page = page.next.is_none();
        (range.token, range.coming) = (page.next, 0.0);
        // If the page had to be asked for again, it has all, and begins anew.
        if whole && before > 0 {
            range.again = range.pages == 0;
            range.passed.clone_from(&range.before);
            range.held.clear();
        }
        if self.begins_later(at, &objects) {
            return Err(Misfit::of(&objects, false));
        }
        let range = &mut self.ranges[at];
        if whole && objects.is_empty() && range.token.is_some() {
            // If some of its keys are reported, those can be on the next one.
            range.state = State::Ready;
            range.brought.clear();
            return Ok(());
        }
        if one && whole && range.token.is_none() && range.bare() {
            // This is all, in whatever order.
            range.state = State::Done;
            found.push(objects);
            return Ok(());
        }
        if range.first.is_none() {
            if objects.is_empty() && at > 0 {
                self.nothing_after(at);
                return Ok(());
            }
            if !self.starts_with(at, &objects) {
                self.drop_guess(at);
                return Ok(());
            }
        }
        let range = &mut self.ranges[at];
        if !self.order.sorted(&range.passed, &objects) {
            return Err(Misfit::of(&objects, true));
        }
        if let Some(last) = objects.last() {
            last.clone_into(&mut range.passed);
        }
        range.before.clone_from(&range.passed);
        // Without those that came first. If the page had to be asked for again, it can
        // have others between them, which are new, or end before the last of them.
        let told = self.past(at, &objects);
        objects.skip(told);
        // One that ends has come to the next range before the rest of this page.
        let ending = !whole && self.ranges[at].state == State::Ending;
        let own = match (ending, self.ranges[at].held.is_empty()) {
            (true, _) => Some((0, Reach::Next)),
            (_, false) => Some((0, Reach::Unsure)),
            _ => self.own(at, &objects),
        };
        let Some((own, reach)) = own else {
            return Err(Misfit::of(&objects, false));
        };
        let over = matches!(reach, Reach::Next);
        let waits = matches!(reach, Reach::Unsure);
        let ends = !over && !waits && self.ranges[at].token.is_none();
        if ends {
            self.ends(at, &objects)?;
        }
        // With the last page of all, the ranges after this one need not bring theirs.
        let others = (over && whole && self.ranges[at].final_page).then(|| {
            let mut others = objects.clone();
            others.skip(own);
            others
        });
        self.hold(at, &mut objects, own, reach);
        self.proved(at, own + told, !over);
        self.pages += 1;
        if over && own == 0 && at > 0 && self.ranges[at].bare() {
            self.give_up(at);
            return Ok(());
        }
        self.report(at, objects, found);
        let range = &mut self.ranges[at];
        range.pages += 1;
        range.felt = false;
        let learned = range.learn();
        range.brought.clear();
        range.state = match (over || ends, waits) {
            (true, _) => State::Done,
            (_, true) => State::Waiting,
            _ => State::Ready,
        };
        self.expect_around(at, learned);
        if let Some(others) = others {
            self.finish(at, others, found);
        }
        Ok(())
    }

    /// Whether the answer to this request of a range is to be taken now, or later, after
    /// those before it. `None` if it is of no use any more.
    fn in_turn(&self, (id, turn): (usize, usize)) -> Option<bool> {
        let range = self.ranges.iter().find(|range| range.id == id)?;
        let early = || range.early.iter().any(|page| page.turn == turn);
        let later = || (range.state != State::Done && early()).then_some(false);
        match turn == range.turn {
            true => Some(true),
            false => later(),
        }
    }

    /// The page of this request goes on at the token `next`, which is known before the page
    /// has come.
    fn goes_on_at(&mut self, (id, turn): (usize, usize), next: String) {
        let range = self.ranges.iter_mut().find(|range| range.id == id);
        let last = |range: &Range| range.early.back().map_or(range.turn, |page| page.turn);
        if let Some(range) = range.filter(|range| turn == last(range)) {
            range.following = Some(next);
        }
    }

    /// Whether the range `at` needs the page after those on their way.
    fn needs_next(&self, at: usize) -> bool {
        let range = &self.ranges[at];
        if range.following.is_none()
            || range.state != State::Asked
            || !range.held.is_empty()
            || range.early.len() == EARLY
        {
            return false;
        }
        if range.missing > 0 || (range.noted && !range.fits) {
            return range.missing > 0;
        }
        let last = at + 1 == self.ranges.len() && self.end.is_none();
        last || (range.divisible() && range.left >= self.part / 2.0 && !self.wasted())
    }

    /// Whether too many guesses have come to nothing.
    fn wasted(&self) -> bool {
        self.wrong >= WASTED + self.pages
    }

    /// Go on with a page that was asked for early, now that the one before it is done. Returns
    /// its request.
    fn take_early(&mut self) -> Option<(usize, usize)> {
        for range in &mut self.ranges {
            if range.state != State::Ready || range.early.is_empty() {
                continue;
            }
            let next = |page: &mut Ahead| range.token.as_ref() == Some(&page.token);
            if let Some(page) = range.early.pop_front_if(next) {
                (range.token, range.state) = (None, State::Asked);
                (range.turn, range.meant, range.most) = (page.turn, page.meant, page.most);
                range.coming = page.meant as f64;
                return Some((range.id, range.turn));
            }
            // The page before came again, and ends elsewhere now.
            range.early.clear();
        }
        None
    }

    /// The request of a range has failed. If it is one that has yet to show anything,
    /// the one before it goes on instead.
    fn failed(&mut self, id: usize, error: anyhow::Error) -> Result<()> {
        let Some(at) = self.ranges.iter().position(|range| range.id == id) else {
            return Ok(());
        };
        if at > 0 && self.ranges[at].first.is_none() {
            self.refused |= super::turned_down(&error);
            self.drop_guess(at);
            return Ok(());
        }
        Err(error)
    }

    /// A listing has shown that no key is after what the range `at` starts after.
    /// Drop the ranges from there on, apart from those that have found new keys
    /// since. The one before sees whether it comes to those.
    fn nothing_after(&mut self, at: usize) {
        let first = self.ranges.get(at).and_then(|range| range.after.clone());
        let mut late = self.ranges.split_off(at);
        let all = late.len();
        late.retain(|range| range.first.is_some());
        self.wrong += all - late.len();
        if late.is_empty() && first.is_some() {
            self.end = first;
        }
        self.ranges.extend(late);
        self.expect(at - 1);
    }

    /// Note how large the directories around the last key of the range `at` are. The first page
    /// tells most, also while it arrives. After that, `whole` pages say how often one begins.
    /// So a few large ones do not make all the others seem so.
    fn measure(&mut self, at: usize, whole: bool) {
        let Some(sample) = &self.ranges[at].sample else {
            return;
        };
        for (depth, &(_, keys, children)) in sample.directories.iter().enumerate() {
            if self.in_each.len() == depth {
                self.in_each.push((0.0, false));
            }
            let (each, ended) = &mut self.in_each[depth];
            let (keys, children) = (f64::from(keys), f64::from(children));
            if !*ended || self.pages <= 1 {
                *each = match children > 1.0 {
                    true => keys / (children - 0.5),
                    // It goes on for all of the page, or from somewhere on it.
                    false => each.max(2.0 * keys),
                };
            } else if whole {
                let weight = (keys / PAGE as f64).min(1.0) / 2.0;
                let begin = (children - 0.5) / keys;
                *each = ((1.0 - weight) / *each + weight * begin).recip();
            }
            *ended |= children > 1.0;
        }
    }

    fn expect_around(&mut self, at: usize, whole: bool) {
        self.measure(at, whole);
        self.expect(at);
        if at > 0 {
            self.expect(at - 1);
        }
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
        let itself = |entry: &Entry| entry.key == self.prefix;
        let marker = page.entries.into_iter().find(itself);
        if marker.is_some() && self.ranges[0].bare() {
            self.marker = Some(marker.into_iter().collect::<Block>().into());
        }
        // With these, it can have another key too, which only a page of keys shows.
        let other = |name: &String| ["/", "./"].contains(&&name[self.prefix.len()..]);
        self.tells_last &= !page.prefixes.iter().any(other);
        let names = page.prefixes.into_iter();
        self.directories
            .extend(names.map(|name| name.trim_end_matches('/').to_owned()));
        for at in 0..self.ranges.len() {
            self.expect(at);
        }
    }

    /// The directories known between the last key of the range `at` and the next
    /// range. One that has not answered is taken to begin with the first of them.
    fn starts(&self, at: usize) -> impl Iterator<Item = &String> {
        let unseen = self.ranges[at].sample.is_none();
        self.directories_of(at).skip(usize::from(unseen))
    }

    fn directories_of(&self, at: usize) -> impl Iterator<Item = &String> {
        let range = &self.ranges[at];
        let sample = range.sample.as_ref().map(|sample| &sample.last);
        let last = sample.or(range.after.as_ref()).unwrap_or(&range.last);
        let stop = self.stop(at).filter(|stop| *stop > last.as_str());
        self.directories
            .range::<str, _>((Excluded(last.as_str()), stop.map_or(Unbounded, Excluded)))
    }

    /// The keys expected in a directory with this name: as many as in others at its
    /// depth.
    fn expected_in(&self, name: &str) -> f64 {
        let depth = name.matches('/').count();
        self.in_each.get(depth).map_or(0.0, |(each, _)| *each)
    }

    /// Note how many keys are expected between the last key of the range `at` and
    /// the next range.
    fn expect(&mut self, at: usize) {
        let range = &mut self.ranges[at];
        if matches!(range.state, State::Ending | State::Waiting | State::Done) || range.fits() {
            // Nothing more starts here.
            range.left = 0.0;
            if range.state == State::Done {
                range.sample = None;
            }
            return;
        }
        let (levels, _, coming) = self.ahead(at);
        let starts: f64 = self.starts(at).map(|name| self.expected_in(name)).sum();
        let here: f64 = levels.iter().map(Level::keys).sum();
        self.ranges[at].left = here + (starts - coming).max(0.0);
    }

    /// What can come between the last key of the range `at` and the next range,
    /// and strings to feel whether anything does.
    ///
    /// At each place of the key, others can go on with a later byte. Where the names
    /// of the page differ, it shows how many names one such step stands for.
    /// Before that, each step should have at least as many names as the page, if
    /// there are any. Names of other ranges that differ there show that. If there
    /// are none, the smallest step is worth a guess.
    ///
    /// Also how many keys the pages on their way bring from what comes after all that.
    fn ahead(&self, at: usize) -> (Vec<Level>, Vec<String>, f64) {
        let (mut levels, mut feelers, mut words) = (Vec::new(), Vec::new(), Vec::new());
        let Some(sample) = &self.ranges[at].sample else {
            let first = self.directories_of(at).next();
            let first = first.map_or(0.0, |name| self.expected_in(name));
            let others = (self.ranges[at].coming() - first).max(0.0);
            return (levels, feelers, others);
        };
        let key = sample.last.as_str();
        let bytes = key.as_bytes();
        // Where the next directory begins is known, what is left of this one is not.
        let next = self.starts(at).next().and_then(|next| just_before(next));
        let stop = next.as_deref().or(self.stop(at));
        let split = stop.map_or(self.prefix.len(), |stop| shared(key, stop));
        // Where the neighbours of a directory are known or asked for, only what
        // is in this directory is in question.
        let named = self.directory_named(key);
        let ends = key.rfind('/').map_or(0, |slash| slash + 1);
        // If others have few names, this one has no more worth a guess, unless it does
        // already.
        let small = named > 0 && named == ends && {
            let (others, names) = (self.expected_in(&key[..ends - 1]), sample.steps.get(ends));
            let names = names.map_or(f64::INFINITY, |step| f64::from(step.0));
            // Some services have smaller pages.
            let whole_page = self.ranges[at].brought.is_empty() && names == sample.keys as f64;
            others < PART.start() * PAGE as f64 && names <= 2.0 * others && !whole_page
        };
        if small {
            return (levels, feelers, self.ranges[at].coming());
        }
        let alphabet = sample.alphabet(split);
        // One that is shorter than a page says nothing by going on for one.
        let long = self.ranges[at].pages > 1 || name_start(key, key.len()) <= self.prefix.len();
        let first_of = |range: Option<&Range>| {
            let first = range.and_then(|range| range.first.as_ref()?.first());
            first.map(|first| shared(first, key))
        };
        let beside = [
            first_of(at.checked_sub(1).map(|before| &self.ranges[before])),
            first_of(self.ranges.get(at + 1)),
        ];
        let mut each = 0.0;
        // Keys between the last one and what the next place stands for. The page on
        // its way brings some of them.
        let (mut near, coming) = (0.0, self.ranges[at].coming());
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
            if place < named || !byte.is_ascii() || (place > sample.same && keys < FEW) {
                continue;
            }
            let end = stop.filter(|_| place == split);
            let end = end.and_then(|stop| stop.as_bytes().get(place).copied());
            // See `just_before`.
            let whole = stop.is_some_and(|stop| stop.len() == place + 2 && stop.ends_with('~'));
            let end = end.map_or(0x7f, |end| end + u8::from(whole)).min(0x7f);
            let varies = kinds > 1
                || beside.contains(&Some(place))
                || self
                    .places
                    .get(place)
                    .is_some_and(|seen| seen.iter().filter(|&byte| here.has(byte)).count() > 1);
            let later = (byte + 1..end).filter(|&byte| here.has(byte) && byte != b'/');
            let skip = ((coming - near) / each).max(0.0).round() as usize;
            // If only a feeler comes after it, that page is a full one (`fill_pages`).
            let full = if coming > 0.0 { PAGE as f64 } else { 0.0 };
            let passes = ((coming.max(full) - near) / each).max(0.0).round() as usize;
            near += each * later.clone().count() as f64;
            if here.len() > 1 && varies {
                let bytes: Vec<u8> = later.skip(skip).collect();
                if !bytes.is_empty() {
                    levels.push(Level {
                        start: key[..place].to_owned(),
                        bytes,
                        each,
                        rest: rest.to_vec(),
                    });
                }
            } else if place < sample.same && long {
                // The next number, the next word, or what comes after this one.
                let starts = place == 0 || !alike(bytes[place - 1], byte);
                let ends = bytes.get(place + 1).is_none_or(|&next| !alike(byte, next));
                let word = ends || (starts && byte.is_ascii_alphabetic());
                let next = match here.len() > 1 {
                    true => later.clone().nth(passes),
                    // These are after all that the page can bring.
                    false => word.then_some(byte + 1),
                };
                if let Some(next) = next.filter(|&next| next < end && next != b'/') {
                    let feeler = format!("{}{}", &key[..place], char::from(next));
                    match here.len() > 1 {
                        true => feelers.push(feeler),
                        false => words.push(feeler),
                    }
                }
            }
        }
        // Of the words that all names have, what follows the last and the first.
        feelers.extend(words.pop().into_iter().chain(words.into_iter().take(1)));
        (levels, feelers, (coming - near).max(0.0))
    }

    /// Whether this directory, or one around it, is like others that have shown to have few
    /// keys.
    fn known_small(&self, directory: &str) -> bool {
        let slashes = directory.match_indices('/').enumerate();
        let mut within = slashes.filter(|(_, (slash, _))| *slash >= self.prefix.len());
        within.any(|(depth, _)| {
            let known = self.in_each.get(depth);
            known.is_some_and(|&(each, ended)| ended && each < PART.start() * PAGE as f64)
        })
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
        named.max().unwrap_or(0)
    }

    /// The directories around the last key of the range `at` whose own directories
    /// are worth asking for, with the token where those go on that are not known.
    /// With `large`, only if the page is all in one of them.
    fn unknown(&self, at: usize, large: bool) -> Vec<(String, Option<String>)> {
        let range = &self.ranges[at];
        let Some(sample) = range.sample.as_ref().filter(|_| range.divisible()) else {
            return Vec::new();
        };
        let key = sample.last.as_str();
        // Those that the next range is in too have no more to show before it.
        let stop = self.stop(at).map_or(0, |stop| shared(key, stop));
        let from = name_start(key, stop.max(self.prefix.len()));
        let around = sample.directories.iter();
        let worth = around.filter(|(start, keys, children)| {
            *start >= from && *keys >= children * DENSE && (*children == 1 || !large)
        });
        worth
            .filter_map(|&(start, keys, children)| {
                let end = start + key[start..].find('/')? + 1;
                let around = self.around(key, start);
                // All of a small one is on a page anyway.
                if self.known_small(around) {
                    return None;
                }
                match self.known.get(around) {
                    None => Some((around.to_owned(), None)),
                    Some(Known::UpTo(last, token))
                        if key[..end] > **last && keys >= children * DENSER =>
                    {
                        Some((around.to_owned(), Some(token.clone())))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// The requests there is room for, and whether each needs a new connection. The first
    /// of all may find that of something before the listing.
    fn requests(&mut self) -> Vec<(Request, bool)> {
        let (open, active) = (self.connections.max(1) + self.unused, self.active);
        let mut requests = self.next_requests();
        self.fill_pages(&mut requests);
        self.connections = self.connections.max(self.active);
        let requests = requests.into_iter().zip(active + 1..);
        requests
            .map(|(request, active)| (request, active > open))
            .collect()
    }

    /// How many keys a range should get at a time. Where each takes its time, many small pages
    /// at once bring them sooner, as far as there is room for the requests.
    fn page_size(&self) -> usize {
        if self.spreads() {
            // With the margin, this is a small page.
            return (SMALL_PAGE / (1.0 + MARGIN)) as usize;
        }
        let left: f64 = self.ranges.iter().map(|range| range.left).sum();
        let room = (self.most - self.active).max(1);
        let least = self.cold.clamp(SMALL_PAGE, PAGE as f64);
        (left / room as f64).clamp(least, PAGE as f64) as usize
    }

    fn next_requests(&mut self) -> Vec<Request> {
        let page = self.page_size();
        let mut requests = Vec::new();
        // The first request gets the connection that is open, if only one is. What
        // directories there are matters most while the listing is in a large one.
        self.ask_for_directories(true, &mut requests);
        for at in 0..self.ranges.len() {
            if self.active == self.most {
                return requests;
            }
            let range = &mut self.ranges[at];
            if range.state == State::Ready {
                range.state = State::Asked;
                (range.meant, range.most) = range.next_page(page);
                range.coming = range.meant as f64;
                range.following = None;
                let token = range.token.take();
                range.asked += 1;
                range.turn = range.asked;
                self.active += 1;
                requests.push(Request {
                    id: range.id,
                    turn: range.turn,
                    directory: None,
                    after: range.after.clone().filter(|_| token.is_none()),
                    token,
                    most: range.most,
                });
                self.expect(at);
            }
        }
        // No other request is as sure to be of use. But the connection of the page before
        // can be the sooner one, unless another is open.
        for at in 0..self.ranges.len() {
            let free = self.connections + self.unused > self.active || self.cold <= PAGE as f64;
            if self.active == self.most || !free || !self.needs_next(at) {
                continue;
            }
            let range = &mut self.ranges[at];
            let following = range.following.take();
            let (meant, most) = range.next_page(page);
            range.asked += 1;
            let turn = range.asked;
            range.early.extend(following.clone().map(|token| Ahead {
                turn,
                token,
                meant,
                most,
            }));
            self.active += 1;
            requests.push(Request {
                id: range.id,
                turn,
                directory: None,
                after: None,
                token: following,
                most,
            });
            self.expect(at);
        }
        self.ask_for_first_directories(&mut requests);
        self.ask_for_directories(false, &mut requests);
        // From the last one, so that each comes right after the range it was made for.
        let room = self.most - self.active;
        let (guesses, felt, soon) = match self.spreads() {
            true => (self.spread(room), Vec::new(), true),
            false => {
                let (guesses, felt) = self.guesses(room);
                (guesses, felt, self.cold <= NEAR * PAGE as f64)
            }
        };
        for at in felt {
            self.ranges[at].felt = true;
        }
        for guess in guesses.into_iter().rev() {
            let (after, directory) = (guess.after, guess.directory);
            let follows = |start: &str| self.order.follows(&after, start);
            let starts_before = |range: &Range| range.after.as_deref().is_none_or(follows);
            let at = self.ranges.partition_point(starts_before);
            let before = &self.ranges[at - 1];
            // Only directories are known to come after what has not been seen. The last
            // key need not be in the sample.
            let sampled = before.sample.as_ref().map(|sample| &sample.last);
            let fits = (before.divisible() || (before.unseen() && directory))
                && follows(&before.last)
                && sampled.is_none_or(|last| *last < after)
                && self
                    .stop(at - 1)
                    .is_none_or(|stop| self.order.follows(stop, &after));
            if !fits {
                continue;
            }
            let id = self.id();
            self.active += 1;
            let mut range = Range::new(id, Some(after.clone()), guess.hoped.max(1.0));
            range.meant = (guess.hoped as usize).clamp(page, PAGE);
            range.most = with_margin(range.meant);
            range.coming = range.meant as f64;
            range.soon = soon && !guess.feels;
            let most = range.most;
            self.ranges.insert(at, range);
            self.expect(at - 1);
            requests.push(Request {
                id,
                turn: 0,
                directory: None,
                after: Some(after),
                token: None,
                most,
            });
        }
        requests
    }

    /// Ask for a full page where a range goes on to the same one as before, and nothing that is
    /// on its way can divide what is between them. Its pages have to come one after another.
    fn fill_pages(&mut self, requests: &mut [Request]) {
        for request in requests {
            let of = |range: &Range| range.id == request.id && range.turn == request.turn;
            let Some(at) = self.ranges.iter().position(of) else {
                continue;
            };
            // One that only feels for keys can come to nothing.
            let next = self.ranges.get(at + 1);
            let next = next.filter(|next| next.is_sure() || next.first.is_some());
            let next = next.map(|next| next.id);
            let soon_known = self.soon_known(&self.ranges[at]);
            let range = &mut self.ranges[at];
            let same = next.is_none() || range.next == next;
            range.next = next;
            if same && !soon_known && range.pages > 0 && !range.sized {
                (request.most, range.most, range.meant) = (PAGE, PAGE, PAGE);
                range.coming = PAGE as f64;
                self.expect(at);
            }
        }
    }

    /// Ask for the directories at the top together with the first page, if that will not
    /// tell soon whether the listing goes on. Directories are there long before it then, and
    /// ranges can start in them.
    fn ask_for_first_directories(&mut self, requests: &mut Vec<Request>) {
        let first = self.tells_last && self.ranges[0].asked == 1 && self.probes == 0;
        if first && self.active < self.most {
            self.ask_for(self.prefix.clone(), None, requests);
        }
    }

    /// Whether those directories are all that is known. What is in them is the same for all of
    /// them then.
    fn spreads(&self) -> bool {
        let alone = self.ranges.len() == 1 && self.ranges[0].unseen();
        let first = self.pages + self.wrong == 0;
        self.tells_last && alone && first && !self.directories.is_empty()
    }

    /// Where to start up to `room` ranges if only the names of directories are known.
    fn spread(&self, room: usize) -> Vec<Guess> {
        let directories: Vec<_> = self.directories.iter().collect();
        let parts = directories.len().min(SPREAD).min(room + 1);
        let first = (1..parts).map(|part| directories[part * directories.len() / parts]);
        let guess = |directory: &String| {
            Some(Guess {
                after: just_before(directory)?,
                hoped: 1.0,
                directory: true,
                feels: false,
            })
        };
        first.filter_map(guess).collect()
    }

    fn ask_for(&mut self, directory: String, token: Option<String>, requests: &mut Vec<Request>) {
        let id = self.id();
        self.active += 1;
        self.probes += 1;
        self.known.insert(directory.clone(), Known::Nothing);
        self.asked.insert(id, directory.clone());
        requests.push(Request {
            id,
            turn: 0,
            directory: Some(directory),
            after: None,
            token,
            most: PAGE,
        });
    }

    fn ask_for_directories(&mut self, large: bool, requests: &mut Vec<Request>) {
        // One is for a range that goes on.
        let goes_on = large && self.ranges.iter().any(|range| range.state == State::Ready);
        for at in 0..self.ranges.len() {
            for (directory, token) in self.unknown(at, large) {
                let many = self.probes >= PROBES + 2 * self.pages;
                if many || self.active + usize::from(goes_on) >= self.most {
                    return;
                }
                self.ask_for(directory, token, requests);
            }
        }
    }

    /// Whether the directories around the last key of a range are about to be known.
    fn soon_known(&self, range: &Range) -> bool {
        let Some(sample) = &range.sample else {
            return false;
        };
        self.asked.values().any(|directory| {
            let rest = sample.last.strip_prefix(directory.as_str());
            rest.is_some_and(|rest| rest.contains('/'))
        })
    }

    /// Where to start up to `room` more ranges, in order. Also the ranges for which some of
    /// them only feel for others.
    fn guesses(&self, room: usize) -> (Vec<Guess>, Vec<usize>) {
        let mut guesses: Vec<Guess> = Vec::new();
        let open = |range: &Range| range.divisible() || (range.unseen() && range.left > 0.0);
        let ranges = self.ranges.iter().enumerate();
        let mut open: Vec<(usize, f64)> = ranges
            .filter(|(_, range)| open(range))
            .map(|(at, range)| (at, range.left))
            .collect();
        // The first page can have everything. So before it is there, nothing more starts than
        // in the directories.
        let first = self.tells_last && self.ranges[0].unseen();
        if first || room == 0 || open.is_empty() || self.refused || self.wasted() {
            return (guesses, Vec::new());
        }
        open.sort_by(|a, b| b.1.total_cmp(&a.1));
        let left: f64 = open.iter().map(|(_, left)| left).sum();
        // What is left can come as soon over the connections that are open.
        let connections = self.connections + self.unused;
        let mut known = match left >= self.cold * connections as f64 {
            true => room,
            false => room.min(connections.saturating_sub(self.active)),
        };
        let least = match self.unused {
            0 => self.part,
            _ => PART.start() * PAGE as f64,
        };
        let part = (left / (known + open.len()) as f64).max(least);
        let (mut levels, mut feelers, mut felt) = (Vec::new(), Vec::new(), Vec::new());
        for (at, left) in open {
            let (more, feel, coming) = self.ahead(at);
            if !self.soon_known(&self.ranges[at]) {
                levels.extend(more);
                if !self.ranges[at].felt {
                    feelers.push(feel);
                    felt.push(at);
                }
            }
            let mut passed = 0.0;
            let starts = self.starts(at).skip_while(|start| {
                let comes = passed < coming;
                passed += self.expected_in(start);
                comes
            });
            let starts: Vec<&String> = starts.collect();
            let parts = ((left / part).round() as usize).min(known);
            if starts.is_empty() || parts == 0 {
                continue;
            }
            let size = left / parts as f64;
            let (mut before, first) = (0.0, guesses.len());
            for start in starts {
                let taken = guesses.len() - first;
                if taken < parts && before >= taken as f64 * size {
                    guesses.push(Guess {
                        after: start.clone(),
                        hoped: 0.0,
                        directory: true,
                        feels: false,
                    });
                }
                let keys = self.expected_in(start);
                guesses.last_mut().expect("there is one").hoped += keys;
                before += keys;
            }
            known -= guesses.len() - first;
        }
        // Few at first, and more once they prove right.
        let unproven = self.ranges.iter().filter(|range| range.hoped > 0.0);
        let allowed = (GUESSES + MORE_GUESSES * self.right)
            .min((WASTED + self.pages).saturating_sub(self.wrong))
            .saturating_sub(unproven.count());
        let mut room = (room - guesses.len()).min(allowed);
        // Names can be fewer than they seem, as where numbers have no leading
        // zeros.
        let share = ((self.came + PAGE as f64) / (self.hoped + PAGE as f64)).max(0.1);
        levels.sort_by(|a, b| b.keys().total_cmp(&a.keys()));
        for level in levels {
            let parts = (level.keys() * share / part).round() as usize;
            let parts = parts.min(known).min(room);
            if parts == 0 {
                break;
            }
            let hoped = level.keys() / parts as f64;
            guesses.extend(level.divide(parts).map(|after| Guess {
                after,
                hoped,
                directory: false,
                feels: false,
            }));
            known -= parts;
            room -= parts;
        }
        if room == 0 {
            felt.clear();
        }
        let most = feelers.iter().map(Vec::len).max().unwrap_or(0);
        let feelers = (0..most).flat_map(|i| feelers.iter().filter_map(move |feel| feel.get(i)));
        guesses.extend(feelers.take(room).map(|feeler| Guess {
            after: feeler.clone(),
            hoped: PAGE as f64,
            directory: false,
            feels: true,
        }));
        guesses.retain_mut(|guess| {
            let before = just_before(&guess.after);
            before.map(|before| guess.after = before).is_some()
        });
        guesses.sort_by(|a, b| a.after.cmp(&b.after));
        guesses.dedup_by(|a, b| a.after == b.after);
        (guesses, felt)
    }
}

/// A listing in ranges fails because a page does not fit what came before it.
#[derive(Debug)]
pub(in crate::s3) struct Misfit {
    /// Whether the page itself is out of order. Otherwise it does not fit another range.
    pub disorder: bool,
    /// The markers among what has come of it. Copies can have begun, and need them
    /// whatever comes of the listing.
    pub markers: Vec<Entry>,
}
impl Misfit {
    fn of(objects: &Piece, disorder: bool) -> anyhow::Error {
        let objects = objects.iter();
        let markers = objects.filter(|object| object.size == 0 && object.key.ends_with('/'));
        anyhow::Error::new(Self {
            disorder,
            markers: markers.map(|object| object.entry()).collect(),
        })
    }
}
impl std::fmt::Display for Misfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.disorder {
            true => "this S3 service lists names in another order than syq relies on",
            false => "the parts of an S3 listing did not fit together",
        })
    }
}
impl std::error::Error for Misfit {}

enum Answer<F> {
    /// Objects of a page, and the rest of it, which is on its way.
    Begun(Begun, Box<Arriving<F>>),
    /// And when it was asked for, if nothing of it came before.
    Page(Request, Option<(Instant, bool)>, Result<Keys>),
    Directories(Request, Result<Page>),
    /// Nothing at all for as long as a range waits for the next one.
    Nothing,
}

/// A page on its way.
struct Arriving<F> {
    request: Request,
    told: UnboundedReceiver<Begun>,
    page: Pin<Box<F>>,
    /// When, and whether a connection was opened for it, until some of it has come.
    asked: Option<(Instant, bool)>,
    /// What came of it, if objects that were told before have yet to be taken.
    done: Option<Result<Keys>>,
}
impl<F: Future<Output = Result<Keys>>> Arriving<F> {
    /// What comes next. Everything is told before the page is done.
    async fn next(mut self: Box<Self>) -> Answer<F> {
        if self.done.is_none() {
            tokio::select! {
                biased;
                Some(begun) = self.told.recv() => return Answer::Begun(begun, self),
                page = &mut self.page => self.done = Some(page),
            }
        }
        match (self.told.try_recv(), self.done.take()) {
            (Ok(begun), done) => {
                self.done = done;
                Answer::Begun(begun, self)
            }
            (_, Some(page)) => Answer::Page(self.request, self.asked, page),
            (_, None) => unreachable!("the page is done"),
        }
    }
}

/// What has come of a page before its turn.
type Early = (Vec<Begun>, Option<Result<Keys>>);

/// List everything under `prefix` with up to `most` requests at a time.
pub(super) async fn enumerate(
    store: &impl Store,
    prefix: &str,
    order: Order,
    most: usize,
    emit: &mut impl FnMut(Piece) -> Result<()>,
) -> Result<()> {
    let starts = store.starts();
    let noted = starts.each > 0;
    let mut ranges = Ranges::new(prefix, order, most, starts);
    ranges.tells_last = store.tells_last() && !noted;
    // A policy can refuse smaller pages than usual.
    let full = AtomicBool::new(false);
    let full = &full;
    let mut active = FuturesUnordered::new();
    let mut found = Vec::new();
    #[cfg(debug_assertions)]
    if crate::s3::listing::test_reports_splits() {
        crate::output::diagnostic!("syq: test hook: listing in ranges");
    }
    let page = |after: Option<String>,
                token: Option<String>,
                most,
                begun: UnboundedSender<Begun>| async move {
        let (after, token) = (after.as_deref(), token.as_deref());
        let most = if full.load(Relaxed) { PAGE } else { most };
        let mut keys = store.keys(prefix, token, after, most, begun.clone()).await;
        if most < PAGE && keys.as_ref().is_err_and(super::denied) {
            keys = store.keys(prefix, token, after, PAGE, begun).await;
            full.fetch_or(keys.is_ok(), Relaxed);
        }
        check_keys(keys?, prefix, token)
    };
    // Every piece of a page would be far too often to look for more requests to send. But
    // those that are sent change what is left for others.
    let mut changed = true;
    let mut early: HashMap<(usize, usize), Early> = HashMap::new();
    while !ranges.done() {
        ranges.unused = store.unused();
        let requests = match changed {
            true => ranges.requests(),
            false => Vec::new(),
        };
        changed = !requests.is_empty();
        for (request, opens) in requests {
            active.push(match &request.directory {
                Some(_) => Either::Left(async move {
                    let directory = request.directory.as_deref().unwrap_or_default();
                    let page = read(store, directory, true, request.token.as_deref()).await;
                    Answer::Directories(request, page)
                }),
                None => {
                    let (begun, told) = unbounded_channel();
                    let (after, token) = (request.after.clone(), request.token.clone());
                    let page = page(after, token, request.most, begun);
                    let opened = opens || store.round_trip().is_none();
                    let arriving = Arriving {
                        request,
                        told,
                        page: Box::pin(page),
                        asked: Some((Instant::now(), opened)),
                        done: None,
                    };
                    Either::Right(Box::new(arriving).next())
                }
            });
        }
        let answer = match ranges.waits() {
            true => {
                let answer = tokio::time::timeout(PATIENCE, active.next()).await;
                answer.unwrap_or(Some(Answer::Nothing))
            }
            false => active.next().await,
        };
        let Some(mut answer) = answer else {
            break;
        };
        let asked = match &mut answer {
            Answer::Begun(_, arriving) => arriving.asked.take(),
            Answer::Page(_, asked, Ok(_)) => asked.take(),
            _ => None,
        };
        if let Some((asked, opened)) = asked {
            ranges.weigh(store.round_trip(), asked.elapsed(), opened);
        }
        changed |= !matches!(answer, Answer::Begun(..));
        match answer {
            Answer::Begun(mut begun, arriving) => {
                let turn = (arriving.request.id, arriving.request.turn);
                let goes_on = |next: &String| {
                    !next.is_empty() && arriving.request.token.as_ref() != Some(next)
                };
                let next = begun.next.take().filter(goes_on);
                active.push(Either::Right(arriving.next()));
                if let Some(next) = next {
                    ranges.goes_on_at(turn, next);
                    changed = true;
                }
                match ranges.in_turn(turn) {
                    Some(true) => changed |= ranges.begun(turn, begun, &mut found)?,
                    Some(false) => early.entry(turn).or_default().0.push(begun),
                    None => {}
                }
            }
            // A policy can refuse these, and nothing depends on them.
            Answer::Directories(request, page) => ranges.named(request.id, page.ok()),
            Answer::Nothing => ranges.wait_no_longer(),
            Answer::Page(request, _, page) => {
                ranges.active -= 1;
                let turn = (request.id, request.turn);
                match ranges.in_turn(turn) {
                    Some(true) => ranges.comes(turn, page, &mut found)?,
                    Some(false) => early.entry(turn).or_default().1 = Some(page),
                    // Of a guess, this is known already.
                    None => ranges.wrong += usize::from(request.token.is_some()),
                }
            }
        }
        changed |= ranges.resume(&mut found)?;
        while let Some(turn) = ranges.take_early() {
            let (begun, page) = early.remove(&turn).unwrap_or_default();
            for begun in begun {
                ranges.begun(turn, begun, &mut found)?;
            }
            if let Some(page) = page {
                ranges.comes(turn, page, &mut found)?;
            }
            ranges.resume(&mut found)?;
            changed = true;
        }
        if !early.is_empty() {
            let mut wrong = 0;
            early.retain(|turn, (_, page)| {
                let of_use = ranges.in_turn(*turn).is_some();
                wrong += usize::from(!of_use && page.is_some());
                of_use
            });
            ranges.wrong += wrong;
        }
        for objects in found.drain(..) {
            emit(objects)?;
        }
    }
    ensure!(ranges.done(), "S3 listing ended early");
    Ok(())
}

#[cfg(test)]
mod tests;
