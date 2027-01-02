//! Listings in ranges, from services that list in several orders, and from some
//! that make mistakes.
use super::*;
use crate::s3::listing::{block::Block, engine};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    time::Duration,
};
use tokio::sync::mpsc::UnboundedSender;

/// A service's order, as what it compares for a string.
type Rank = fn(&str) -> Vec<u8>;
fn bytes(key: &str) -> Vec<u8> {
    key.into()
}
/// As Cloudflare R2 lists.
fn composed(key: &str) -> Vec<u8> {
    engine::composed(key).as_bytes().to_vec()
}
/// As it did before: as if every key ended in a byte just above `9`.
fn once_r2(key: &str) -> Vec<u8> {
    key.bytes().chain([b'9', 0xff]).collect()
}
/// As if each accent were a character after its letter.
fn decomposed(key: &str) -> Vec<u8> {
    let apart = key.replace('é', "e\u{301}").replace('ö', "o\u{308}");
    apart.into_bytes()
}
/// Directory by directory.
fn by_directory(key: &str) -> Vec<u8> {
    key.bytes()
        .map(|byte| if byte == b'/' { 1 } else { byte })
        .collect()
}
fn reversed(key: &str) -> Vec<u8> {
    key.bytes().map(|byte| !byte).chain([0xff]).collect()
}
fn ignoring_case(key: &str) -> Vec<u8> {
    let folded = key.to_lowercase().into_bytes().into_iter();
    folded.chain([0]).chain(key.bytes()).collect()
}
fn scrambled(key: &str) -> Vec<u8> {
    let mut random = Random(
        key.bytes()
            .fold(7, |hash, byte| hash.wrapping_mul(31) + u64::from(byte)),
    );
    random
        .next()
        .to_be_bytes()
        .into_iter()
        .chain(key.bytes())
        .collect()
}

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut it = self.0;
        it = (it ^ (it >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        it = (it ^ (it >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        it ^ (it >> 31)
    }
    fn below(&mut self, most: usize) -> usize {
        (self.next() % most as u64) as usize
    }
}

/// What a service gets wrong with `StartAfter`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mistake {
    Ignores,
    Refuses,
    /// Starts so many keys late.
    Late(usize),
    /// Starts up to so many keys late, now these and now those.
    Uneven(usize),
    /// Starts so many keys early.
    Early(usize),
    /// Returns nothing for every other string.
    Nothing,
    /// Returns what is greater in byte order, whatever its own order is.
    Bytes,
    /// Goes on from there as if the listing had begun with the first key.
    Forgets,
    /// Breaks off.
    Fails,
    /// Does not answer for a minute.
    Hangs,
}

struct Service {
    rank: Rank,
    /// What it is taken for.
    order: Order,
    /// In the service's order.
    keys: RefCell<Vec<String>>,
    mistake: Option<Mistake>,
    /// Refuse listings with a delimiter or of another prefix, as a policy can.
    only: Option<&'static str>,
    /// Refuse smaller pages than usual, as a policy can.
    whole: bool,
    /// Answers without keys although more follow, and with a few.
    blanks: bool,
    short: bool,
    /// Keys to remove and to add, so many of each for every page.
    changes: RefCell<(Vec<String>, Vec<String>)>,
    many: usize,
    random: RefCell<Random>,
    /// Whether the time of an answer varies.
    uneven: bool,
    /// Tell the first objects of a page after a quarter of its time. Every so many
    /// pages break off then, and are asked for again.
    begins: bool,
    breaks: usize,
    /// Tell the token of the next page with the first of them. So many connections are open
    /// that nothing has used yet.
    early: bool,
    unused: usize,
    /// How many objects it tells first.
    piece: usize,
    /// Or not.
    fails: bool,
    /// What an earlier listing has noted.
    starts: Starts,
    /// How long a round trip is said to take. A page takes 100 ms.
    round: Option<Duration>,
    /// It is near, and tells at the end of a page whether others follow. A page takes 60 ms,
    /// and each name on it a fifth of one.
    near: bool,
    calls: RefCell<Vec<(bool, Option<String>)>>,
    active: Cell<usize>,
    peak: Cell<usize>,
}

impl Service {
    fn new(keys: impl IntoIterator<Item = String>, rank: Rank) -> Self {
        let keys: BTreeSet<String> = keys.into_iter().collect();
        let mut keys: Vec<String> = keys.into_iter().collect();
        keys.sort_by_cached_key(|key| rank(key));
        Self {
            rank,
            order: match rank("é") == rank("e\u{301}") {
                true => Order::Composed,
                false => Order::Documented,
            },
            keys: RefCell::new(keys),
            mistake: None,
            only: None,
            whole: false,
            blanks: false,
            short: false,
            changes: RefCell::default(),
            many: 1,
            random: RefCell::new(Random(1)),
            uneven: false,
            begins: false,
            early: false,
            unused: 0,
            piece: 50,
            breaks: usize::MAX,
            fails: false,
            starts: Starts::default(),
            round: None,
            near: false,
            calls: RefCell::default(),
            active: Cell::new(0),
            peak: Cell::new(0),
        }
    }
    /// Note where an earlier listing found its keys, in this many parts.
    fn note(&mut self, prefix: &str, parts: usize) {
        let keys = self.keys.borrow();
        let keys: Vec<&String> = keys.iter().filter(|key| key.starts_with(prefix)).collect();
        let start = |part: usize| keys[part * keys.len() / parts - 1].clone();
        self.starts = Starts {
            after: (1..parts).map(start).collect(),
            each: keys.len().div_ceil(parts),
        };
    }
    fn change(&self) {
        let (removed, added) = &mut *self.changes.borrow_mut();
        let mut keys = self.keys.borrow_mut();
        let left = removed.len().saturating_sub(self.many);
        let gone = removed.split_off(left);
        if !gone.is_empty() {
            keys.retain(|other| !gone.contains(other));
        }
        if let Some(key) = added.pop() {
            let at = keys.partition_point(|other| (self.rank)(other) < (self.rank)(&key));
            keys.insert(at, key);
        }
    }
    fn answer(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        after: Option<&str>,
        most: usize,
    ) -> Page {
        let keys = self.keys.borrow();
        let past = |string: &str| {
            let rank = (self.rank)(string);
            keys.partition_point(|key| (self.rank)(key) <= rank)
        };
        // A token holds the last key of its page.
        let forgets = self.mistake == Some(Mistake::Forgets);
        let start = token
            .and_then(|token| token.split_once('|'))
            .filter(|_| forgets);
        if let Some((start, last)) = start {
            let at = past(last) - past(start);
            return self.answer(
                prefix,
                delimiter,
                at.checked_sub(1).map(|at| &*keys[at]),
                None,
                most,
            );
        }
        let mut at = match (token, after, self.mistake) {
            (Some(token), _, _) => past(token.trim_start_matches('~')),
            (_, None, _) | (_, _, Some(Mistake::Ignores)) => 0,
            (_, Some(after), Some(Mistake::Late(by))) => past(after) + by,
            (_, Some(after), Some(Mistake::Uneven(by))) => {
                past(after) + self.random.borrow_mut().below(by)
            }
            (_, Some(after), Some(Mistake::Early(by))) => past(after).saturating_sub(by),
            (_, Some(after), Some(Mistake::Nothing)) if after.len() % 2 == 0 => keys.len(),
            (_, Some(after), _) => past(after),
        };
        let mut page = Page::default();
        if self.blanks && !delimiter && self.random.borrow_mut().below(3) == 0 {
            let start = token.or(after).unwrap_or_default();
            page.next = Some(format!("~{start}"));
            return page;
        }
        let mut last = None;
        let full = match self.short && self.random.borrow_mut().below(2) == 0 {
            true => 1 + self.random.borrow_mut().below(40),
            false => PAGE,
        };
        let full = full.min(most);
        let bytes = after.filter(|_| self.mistake == Some(Mistake::Bytes));
        if bytes.is_some() {
            at = 0;
        }
        while let Some(key) = keys.get(at) {
            at += 1;
            if !key.starts_with(prefix) || bytes.is_some_and(|after| **key <= *after) {
                continue;
            }
            if page.entries.len() + page.prefixes.len() == full {
                page.next = match after {
                    Some(after) if forgets => last.map(|last| format!("{after}|{last}")),
                    _ => last,
                };
                break;
            }
            let slash = key[prefix.len()..].find('/').filter(|_| delimiter);
            match slash.map(|slash| &key[..prefix.len() + slash + 1]) {
                Some(child) if page.prefixes.last().is_some_and(|last| last == child) => {}
                Some(child) => page.prefixes.push(child.to_owned()),
                None => page.entries.push(Entry {
                    key: key.clone(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    revision: None,
                }),
            }
            last = Some(key.clone());
        }
        page.complete = page.next.is_none();
        page
    }
}

impl Service {
    async fn ask(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        after: Option<&str>,
        (most, begun): (usize, Option<UnboundedSender<Begun>>),
    ) -> Result<(Page, usize)> {
        self.calls
            .borrow_mut()
            .push((delimiter, after.map(str::to_owned)));
        struct Active<'a>(&'a Cell<usize>);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() - 1);
            }
        }
        self.active.set(self.active.get() + 1);
        self.peak.set(self.peak.get().max(self.active.get()));
        let _active = Active(&self.active);
        let time = match self.uneven {
            true => 50 + self.random.borrow_mut().below(200),
            false if self.near => 60,
            false => 100,
        };
        let time = Duration::from_millis(time as u64);
        tokio::time::sleep(time / 4).await;
        if after.is_some() && self.mistake == Some(Mistake::Hangs) {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        if after.is_some() && self.mistake == Some(Mistake::Fails) {
            return Err(anyhow::Error::msg("the connection was lost"));
        }
        let refused = (self.whole && most < PAGE)
            || self.only.is_some_and(|only| delimiter || prefix != only)
            || (after.is_some() && self.mistake == Some(Mistake::Refuses));
        if refused {
            let failure = crate::s3::client::RequestFailure::refused_for_test("S3 listing");
            return Err(anyhow::Error::msg("AccessDenied").context(failure));
        }
        self.change();
        let mut page = self.answer(prefix, delimiter, token, after, most);
        if self.near {
            let names = page.entries.len() + page.prefixes.len();
            tokio::time::sleep(Duration::from_micros(200) * names as u32).await;
        }
        let Some(begun) = begun.filter(|_| self.begins) else {
            tokio::time::sleep(time * 3 / 4).await;
            return Ok((page, 0));
        };
        // More and more of it comes at a time, and can end anywhere.
        let breaks = self.calls.borrow().len().is_multiple_of(self.breaks);
        let (mut some, mut left) = (self.piece, 1 + self.random.borrow_mut().below(5));
        let mut told = 0;
        while page.entries.len() > some && left > 0 {
            let rest = page.entries.split_off(some);
            let objects: Block = std::mem::replace(&mut page.entries, rest)
                .into_iter()
                .collect();
            told += objects.len();
            let more = page.next.is_some();
            let next = page
                .next
                .clone()
                .filter(|_| self.early && told == objects.len());
            let _ = begun.send(Begun {
                objects: objects.into(),
                more,
                next,
            });
            tokio::time::sleep(time / 8).await;
            (some, left) = (some * 2, left - 1);
        }
        if breaks {
            if self.fails {
                return Err(anyhow::Error::msg("the connection was lost"));
            }
            tokio::time::sleep(time).await;
            self.change();
            page = self.answer(prefix, delimiter, token, after, most);
            told = 0;
        }
        tokio::time::sleep(time / 4).await;
        Ok((page, told))
    }
}

impl Store for Service {
    fn starts(&self) -> Starts {
        self.starts.clone()
    }
    fn round_trip(&self) -> Option<Duration> {
        self.round
    }
    fn tells_last(&self) -> bool {
        self.near
    }
    fn unused(&self) -> usize {
        self.unused.saturating_sub(self.calls.borrow().len())
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        after: Option<&str>,
    ) -> Result<Page> {
        let page = self.ask(prefix, delimiter, token, after, (PAGE, None));
        let page = page.await?;
        Ok(page.0)
    }
    async fn keys(
        &self,
        prefix: &str,
        token: Option<&str>,
        after: Option<&str>,
        most: usize,
        begun: UnboundedSender<Begun>,
    ) -> Result<Keys> {
        let page = self.ask(prefix, false, token, after, (most, Some(begun)));
        let (page, told) = page.await?;
        Ok(Keys {
            told,
            ..page.into()
        })
    }
}

async fn list(service: &Service, prefix: &str, most: usize) -> Result<Vec<String>> {
    let mut keys = Vec::new();
    let mut emit = |objects: Piece| {
        keys.extend(objects.keys().map(str::to_owned));
        Ok(())
    };
    enumerate(service, prefix, service.order, most, &mut emit).await?;
    assert!(service.peak.get() <= most, "{} at once", service.peak.get());
    Ok(keys)
}

/// Whether `listed` holds each of the service's keys once.
#[track_caller]
fn exact(service: &Service, prefix: &str, mut listed: Vec<String>, case: &str) {
    let mut keys = service.keys.borrow().clone();
    keys.retain(|key| key.starts_with(prefix));
    keys.sort();
    listed.sort();
    let different = keys.iter().zip(&listed).find(|(a, b)| a != b);
    assert!(
        keys == listed,
        "{case}: {} of {} keys, first difference {different:?}",
        listed.len(),
        keys.len()
    );
}

/// Names as people and programs make them, all under `p/`.
fn names(kind: &str, count: usize) -> Vec<String> {
    let mut random = Random(42);
    let word = |random: &mut Random| {
        let words = [
            "alpha", "beta", "config", "data", "index", "model", "report", "zone",
        ];
        words[random.below(words.len())]
    };
    let name = |i: usize| match kind {
        "hexadecimal" => format!("p/{:016x}.jpg", random.next()),
        "numbers" => format!("p/file-{i:08}.dat"),
        "short numbers" => format!("p/img_{i}.png"),
        "words" => format!("p/{}-{}-{i}", word(&mut random), word(&mut random)),
        "dates" => format!(
            "p/year={}/month={:02}/part-{i:05}",
            2020 + i * 4 / count,
            1 + i * 48 / count % 12
        ),
        "small directories" => format!("p/user-{}/{}", i / 4, ["a", "b", "c", "d"][i % 4]),
        "pairs" => format!("p/{:06}{}", i / 2, ["", ".txt"][i % 2]),
        "starts of others" => format!("p/{}", i * 7),
        // Each can be written in two ways. A service with both has to tell them apart.
        "accents" => {
            let letters = ["é", "e\u{301}", "ö", "o\u{308}", "e", "f", "o", "z", "1"];
            let mut letter = || letters[random.below(letters.len())];
            format!("p/{}{}{}{i}", letter(), letter(), letter())
        }
        "one large directory" if i.is_multiple_of(10) => format!("p/{:x}/x", random.next()),
        "one large directory" => format!("p/batch/{i:07}"),
        "letters" => {
            ["A", "b", "É", "😀", "\u{e000}", "-"][random.below(6)].to_owned()
                + &format!("{:x}", random.next())
        }
        _ => unreachable!(),
    };
    let mut name = name;
    let names = (0..count).map(|i| match name(i) {
        name if name.starts_with("p/") => name,
        name => format!("p/{name}"),
    });
    names.collect()
}
const KINDS: [&str; 11] = [
    "hexadecimal",
    "numbers",
    "short numbers",
    "words",
    "dates",
    "small directories",
    "pairs",
    "starts of others",
    "accents",
    "one large directory",
    "letters",
];

#[tokio::test(start_paused = true)]
async fn lists_every_key_once() {
    for kind in KINDS {
        for count in [0, 1, 999, 1000, 1001, 2500, 30_000] {
            for (rank, order) in [(bytes as Rank, "bytes"), (composed, "composed")] {
                for (most, near) in [(2, false), (32, false), (2, true), (32, true)] {
                    let mut service = Service::new(names(kind, count.max(1)), rank);
                    if count == 0 {
                        service.keys.borrow_mut().clear();
                    }
                    (service.uneven, service.near) = (true, near);
                    service.begins = most == 32 && !near;
                    service.round = near.then_some(Duration::from_millis(1));
                    let case = format!("{count} {kind}, {order}, {most} at once, near {near}");
                    let listed = list(&service, "p/", most).await.expect(&case);
                    exact(&service, "p/", listed, &case);
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn lists_every_key_once_or_fails_in_any_order() {
    let orders = [
        (reversed as Rank, "reversed"),
        (ignoring_case, "ignoring case"),
        (scrambled, "scrambled"),
        (once_r2, "once R2"),
        (decomposed, "decomposed"),
        (by_directory, "by directory"),
    ];
    for (rank, order) in orders {
        let mut listed_all = 0;
        for kind in KINDS {
            for seed in 0..10 {
                let mut service = Service::new(names(kind, 12_000), rank);
                // What is not documented is not to be relied on.
                service.order = [Order::Composed, Order::Bytes][seed as usize % 2];
                service.uneven = true;
                service.random = RefCell::new(Random(seed));
                if seed >= 6 {
                    service.note("p/", 50);
                }
                match list(&service, "p/", 8).await {
                    Ok(listed) => {
                        exact(&service, "p/", listed, &format!("{kind}, {order}"));
                        listed_all += 1;
                    }
                    Err(error) => assert!(error.is::<Misfit>(), "{kind}, {order}: {error:#}"),
                }
            }
        }
        // Names of some kinds are in the same order as ever.
        let same = !["reversed", "scrambled"].contains(&order);
        assert_eq!(listed_all > 0, same, "{order}: {listed_all}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_service_that_starts_at_the_wrong_key_is_found_out() {
    let mistakes = [
        Mistake::Ignores,
        Mistake::Refuses,
        Mistake::Late(1),
        Mistake::Late(700),
        Mistake::Uneven(3),
        Mistake::Uneven(2000),
        Mistake::Early(1),
        Mistake::Early(300),
        Mistake::Nothing,
        Mistake::Bytes,
        Mistake::Forgets,
        Mistake::Fails,
    ];
    for mistake in mistakes {
        for kind in KINDS {
            for (begins, parts) in [(false, 1), (true, 1), (true, 24), (false, 80)] {
                // The marker of the directory comes first.
                let keys = names(kind, 20_000).into_iter().chain(["p/".to_owned()]);
                let mut service = Service::new(keys.skip(usize::from(begins)), bytes);
                service.note("p/", parts);
                service.mistake = Some(mistake);
                (service.uneven, service.begins) = (true, begins);
                service.near = !begins;
                let case = format!("{kind}, {mistake:?}, {begins}, {parts}");
                match list(&service, "p/", 16).await {
                    // A range goes on until the next one's first key. So it makes up for
                    // one that starts late, or not at all. One that starts with the
                    // same key as another has nothing of its own. And none is needed.
                    Ok(listed) => exact(&service, "p/", listed, &case),
                    Err(error) => {
                        assert!(error.is::<Misfit>(), "{case}: {error:#}");
                        let needed = [Mistake::Refuses, Mistake::Fails, Mistake::Bytes];
                        assert!(!needed.contains(&mistake), "{case}");
                    }
                }
            }
        }
    }
}

/// Ranges next to each other can start late by different numbers of keys, and a third one
/// between them not. Whatever is listed is listed whole.
#[tokio::test(start_paused = true)]
async fn ranges_that_start_late_unevenly_lose_nothing() {
    let mut whole = 0;
    for seed in 0..2000 {
        let mut service = Service::new(names("numbers", 1000), bytes);
        service.note("p/", 2 + seed as usize % 9);
        service.mistake = Some(Mistake::Uneven(2 + seed as usize % 600));
        (service.uneven, service.begins) = (true, seed % 2 == 0);
        service.near = seed % 3 == 0;
        service.order = [Order::Documented, Order::Bytes][usize::from(seed % 4 == 0)];
        if service.order == Order::Bytes {
            // Also if a page is asked for again.
            service.breaks = 1 + seed as usize % 3;
        }
        service.random = RefCell::new(Random(seed));
        if let Ok(listed) = list(&service, "p/", 16).await {
            exact(&service, "p/", listed, &format!("{seed}"));
            whole += 1;
        }
    }
    assert!(whole > 500, "{whole}");
}

/// The same if its second answer is empty at first, and goes on after what is missing.
#[tokio::test(start_paused = true)]
async fn an_empty_second_answer_hides_nothing() {
    /// Whether the rest comes in pieces.
    struct Skipping(bool);
    impl Store for Skipping {
        fn starts(&self) -> Starts {
            let after = vec!["p/k50".to_owned()];
            Starts { after, each: 3 }
        }
        async fn page(&self, _: &str, _: bool, _: Option<&str>, _: Option<&str>) -> Result<Page> {
            unreachable!("there are no directories")
        }
        async fn keys(
            &self,
            _: &str,
            token: Option<&str>,
            after: Option<&str>,
            _: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            let piece = |names: &[&str]| -> Piece {
                let entry = |name: &&str| Entry {
                    key: (*name).into(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    revision: None,
                };
                names.iter().map(entry).collect::<Block>().into()
            };
            let tell = |names: &[&str]| {
                let (objects, more) = (piece(names), false);
                let next = None;
                begun
                    .send(Begun {
                        objects,
                        more,
                        next,
                    })
                    .unwrap();
            };
            let (mut next, mut told) = (None, 0);
            let objects = match (after, token) {
                (None, None) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    piece(&["p/k01", "p/k50", "p/k60", "p/k70", "p/k80", "p/k90"])
                }
                (Some(_), _) => {
                    tell(&["p/k60"]);
                    // The connection breaks off.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    next = Some("rest".to_owned());
                    piece(&[])
                }
                _ if self.0 => {
                    tell(&["p/k80"]);
                    told = 1;
                    piece(&["p/k90"])
                }
                _ => piece(&["p/k80", "p/k90"]),
            };
            let complete = next.is_none();
            Ok(Keys {
                objects,
                told,
                next,
                complete,
            })
        }
    }
    for pieces in [false, true] {
        let store = Skipping(pieces);
        let listed = enumerate(&store, "p/", Order::Bytes, 8, &mut |_| Ok(())).await;
        assert!(listed.unwrap_err().is::<Misfit>());
    }
}

/// Such as where a database compares names without case to sort them, but not to find
/// where a listing starts.
#[tokio::test(start_paused = true)]
async fn a_listing_that_starts_in_another_order_is_found_out() {
    for count in [3000, 30_000] {
        for (some, seed) in [(2, 1), (20, 2), (200, 3)] {
            let mut random = Random(seed);
            let upper = |name: String| match random.below(some) {
                0 => name.to_uppercase().replacen("P/", "p/", 1),
                _ => name,
            };
            let keys = names("hexadecimal", count).into_iter().map(upper);
            let mut service = Service::new(keys, ignoring_case);
            (service.uneven, service.begins) = (true, seed > 1);
            service.mistake = Some(Mistake::Bytes);
            let error = list(&service, "p/", 32).await.unwrap_err();
            assert!(error.is::<Misfit>(), "{error:#}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_page_that_fails_after_its_first_names_fails_the_listing() {
    for kind in KINDS {
        for breaks in [1, 2, 3, 7] {
            let mut service = Service::new(names(kind, 5000), bytes);
            (service.begins, service.breaks, service.fails) = (true, breaks, true);
            match list(&service, "p/", 16).await {
                // It can be a guess that nothing came of.
                Ok(listed) => {
                    assert!(breaks > 1);
                    exact(&service, "p/", listed, kind);
                }
                Err(error) => assert_eq!(error.to_string(), "the connection was lost"),
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn directories_in_directories_take_few_requests() {
    let deep = (0..128).map(|i| format!("d{i}/")).collect::<String>();
    let service = Service::new((0..1001).map(|i| format!("p/{deep}{i:04}")), bytes);
    let listed = list(&service, "p/", 32).await.unwrap();
    exact(&service, "p/", listed, "deep");
    let calls = service.calls.borrow().len();
    assert!(calls <= 30, "{calls}");
}

#[tokio::test(start_paused = true)]
async fn keys_that_stay_are_listed_once_while_others_come_and_go() {
    for kind in KINDS {
        for seed in 0..8 {
            let mut random = Random(seed);
            let all: BTreeSet<String> = names(kind, 20_000).into_iter().collect();
            let (mut stay, mut go, mut come) = (Vec::new(), Vec::new(), Vec::new());
            for key in all {
                match random.below(100) {
                    0 => go.push(key),
                    1 => come.push(key),
                    _ => stay.push(key),
                }
            }
            let mut service = Service::new(stay.iter().chain(&go).cloned(), bytes);
            (service.uneven, service.begins, service.breaks) = (true, seed > 0, 5);
            let other: HashSet<String> = go.iter().chain(&come).cloned().collect();
            for keys in [&mut go, &mut come] {
                keys.sort_by_cached_key(|_| random.next());
            }
            *service.changes.borrow_mut() = (go, come);
            let mut listed = list(&service, "p/", 16).await.unwrap();
            let count = listed.len();
            listed.sort();
            listed.dedup();
            assert_eq!(listed.len(), count, "{kind}: listed twice");
            listed.retain(|key| !other.contains(key));
            assert!(listed == stay, "{kind}: {} of {}", listed.len(), stay.len());
        }
    }
}

/// Everything that a good service can do, at random.
#[tokio::test(start_paused = true)]
async fn keys_that_stay_are_listed_once_whatever_comes_together() {
    for seed in 0..500 {
        let mut random = Random(seed);
        let count = [1, 900, 2500, 9000][random.below(4)];
        let mut all = BTreeSet::new();
        for _ in 0..=random.below(2) {
            all.extend(names(KINDS[random.below(KINDS.len())], count));
        }
        if random.below(2) == 0 {
            let directory = |key: &String| Some(key[..=key.rfind('/')?].to_owned());
            let markers: Vec<_> = all.iter().filter_map(directory).collect();
            all.extend(markers);
        }
        let (mut go, mut come) = (Vec::new(), Vec::new());
        let changing = random.below(4);
        // Many that are next to each other can go, as where a program cleans up.
        let cleaned = match changing == 3 {
            true => random.below(all.len())..all.len().min(random.below(all.len()) + 300),
            false => 0..0,
        };
        let mut stay: Vec<String> = Vec::new();
        for (at, key) in all.into_iter().enumerate() {
            match random.below(50) {
                _ if cleaned.contains(&at) => go.push(key),
                0 if changing > 0 => go.push(key),
                1 if changing > 0 => come.push(key),
                _ => stay.push(key),
            }
        }
        let other: HashSet<String> = go.iter().chain(&come).cloned().collect();
        let noted = [stay.clone(), go.clone(), come.clone()].concat();
        if changing < 3 {
            go.sort_by_cached_key(|_| random.next());
        }
        let many = if changing == 3 { 10 } else { 1 };
        if changing == 1 {
            come.sort_by_cached_key(|_| random.next());
        }
        let order: Rank = [bytes, composed][random.below(2)];
        let mut service = Service::new(stay.iter().chain(&go).cloned(), order);
        service.many = many;
        if service.order == Order::Documented && random.below(3) == 0 {
            service.order = Order::Bytes;
        }
        service.changes = RefCell::new((go, come));
        service.uneven = random.below(4) > 0;
        service.begins = random.below(3) > 0;
        service.breaks = [usize::MAX, 3][random.below(2)];
        service.blanks = random.below(4) == 0;
        service.short = random.below(4) == 0;
        service.random = RefCell::new(Random(seed));
        service.round = [None, Some(1), Some(40)][seed as usize % 3].map(Duration::from_millis);
        (service.early, service.unused) = (seed % 4 > 0, [0, 8, 16][seed as usize % 5 % 3]);
        service.piece = [16, 50][seed as usize % 7 % 2];
        (service.near, service.whole) = (seed % 11 % 2 == 1, seed % 13 == 1);
        let prefix = ["p/", "", "p/1"][random.below(8).saturating_sub(5)];
        if random.below(2) == 0 {
            // Some of these are there, and some are not.
            let parts = 1 + random.below(60);
            let mut after: Vec<_> = (0..parts.min(noted.len()))
                .map(|_| noted[random.below(noted.len())].clone())
                .chain(["p/", "p/~", "p/1", "a", "p/1é"].map(str::to_owned))
                .collect();
            after.sort_by_cached_key(|key| order(key));
            let each = [10, count / parts, 2000][random.below(3)];
            service.starts = Starts { after, each };
        }
        let listed = list(&service, prefix, 2 + random.below(31)).await;
        let mut listed = match listed {
            Ok(listed) => listed,
            // Where a range begins, all keys by which to know it can go at once. Where the
            // order is documented, they are not needed.
            Err(error) => {
                assert!(changing > 0 && error.is::<Misfit>(), "{seed}: {error:#}");
                assert_ne!(service.order, Order::Documented, "{seed}");
                continue;
            }
        };
        listed.sort();
        let twice = listed.windows(2).find(|pair| pair[0] == pair[1]);
        assert!(twice.is_none(), "{seed}: {twice:?}");
        listed.retain(|key| !other.contains(key));
        stay.retain(|key| key.starts_with(prefix));
        assert!(listed == stay, "{seed}: {} of {}", listed.len(), stay.len());
    }
}

/// Once it is known where the keys are, a round of requests is enough, each no larger than
/// it needs to be.
#[tokio::test(start_paused = true)]
async fn a_listing_that_was_noted_takes_one_round() {
    for kind in KINDS {
        for (count, parts) in [(2000, 8), (6000, 24), (20_000, 32)] {
            for order in [Order::Documented, Order::Bytes] {
                for (begins, uneven) in [(false, false), (true, false), (true, true)] {
                    let mut service = Service::new(names(kind, count), bytes);
                    service.note("p/", parts);
                    (service.order, service.begins, service.uneven) = (order, begins, uneven);
                    let start = tokio::time::Instant::now();
                    let listed = list(&service, "p/", 32).await.unwrap();
                    exact(&service, "p/", listed, kind);
                    let (calls, took) = (service.calls.borrow().len(), start.elapsed());
                    assert_eq!(calls, parts, "{kind} {count} {begins} {uneven}");
                    let most = if uneven { 300 } else { 130 };
                    assert!(took.as_millis() <= most, "{kind} {count}: {took:?}");
                }
            }
        }
    }
}

/// Many pages to a range do not take more requests than they have to, nor does a service
/// that refuses to start after a key.
#[tokio::test(start_paused = true)]
async fn a_listing_that_was_noted_takes_few_requests() {
    for (count, parts, mistake, most, requests) in [
        (256_000, 32, None, 32, 290),
        (256_000, 2, None, 2, 260),
        (20_000, 80, Some(Mistake::Refuses), 2, 25),
        (20_000, 80, Some(Mistake::Ignores), 2, 25),
    ] {
        let mut service = Service::new(names("hexadecimal", count), bytes);
        service.note("p/", parts);
        (service.mistake, service.begins) = (mistake, true);
        let listed = list(&service, "p/", most).await.unwrap();
        exact(&service, "p/", listed, "hexadecimal");
        let calls = service.calls.borrow().len();
        assert!(calls <= requests, "{count} {parts} {mistake:?}: {calls}");
    }
}

/// A tenth of the keys has gone, a tenth is new, and some parts have many new ones.
#[tokio::test(start_paused = true)]
async fn a_listing_that_was_noted_long_ago_is_whole() {
    for kind in KINDS {
        for count in [2000, 20_000, 100_000] {
            let all = names(kind, count);
            let mut service = Service::new(all.iter().cloned(), bytes);
            service.note("p/", (count / 250).min(64));
            let keys = all.iter().enumerate().filter(|(at, _)| at % 10 > 0);
            let mut keys: Vec<String> = keys.map(|(_, key)| key.clone()).collect();
            let more = keys.iter().step_by(9).map(|key| format!("{key}-new"));
            let many = (0..2500).map(|i| format!("{}-{i}", all[count / 2]));
            keys.extend(more.chain(many).collect::<Vec<_>>());
            let mut now = Service::new(keys, bytes);
            (now.starts, now.begins, now.uneven) = (service.starts, true, true);
            now.order = Order::Bytes;
            let start = tokio::time::Instant::now();
            let listed = list(&now, "p/", 32).await.unwrap();
            exact(&now, "p/", listed, kind);
            let (calls, rounds) = (now.calls.borrow().len(), start.elapsed().as_millis() / 100);
            eprintln!("{kind} {count}: {calls} requests, {rounds} rounds");
        }
    }
}

/// A range can have to ask for its first page again after it has shown where it begins. A key
/// that is new before that is listed once, also if it has gone again when the next range
/// looks.
#[tokio::test(start_paused = true)]
async fn a_new_key_before_a_range_that_asks_again_is_listed_once() {
    struct Changing(&'static str);
    impl Store for Changing {
        fn starts(&self) -> Starts {
            let after = ["p/k50", "p/k60"].map(str::to_owned).into();
            Starts { after, each: 2 }
        }
        async fn page(&self, _: &str, _: bool, _: Option<&str>, _: Option<&str>) -> Result<Page> {
            unreachable!("there are no directories")
        }
        async fn keys(
            &self,
            _: &str,
            _: Option<&str>,
            after: Option<&str>,
            _: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
            let piece = |names: &[&str]| -> Piece {
                let entry = |name: &&str| Entry {
                    key: (*name).into(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    revision: None,
                };
                names.iter().map(entry).collect::<Block>().into()
            };
            let (new, rest) = (self.0, ["p/k65", "p/k71"]);
            let objects = match after {
                None => {
                    wait(300).await;
                    piece(&["p/k01", "p/k50", new, rest[0], rest[1]])
                }
                Some("p/k50") => {
                    let objects = piece(&rest);
                    let more = false;
                    let next = None;
                    begun
                        .send(Begun {
                            objects,
                            more,
                            next,
                        })
                        .unwrap();
                    // The connection breaks off.
                    wait(50).await;
                    piece(&[new, rest[0], rest[1]])
                }
                _ => {
                    wait(if new < "p/k60" { 100 } else { 400 }).await;
                    piece(&rest)
                }
            };
            Ok(Keys {
                objects,
                told: 0,
                next: None,
                complete: true,
            })
        }
    }
    for order in [Order::Documented, Order::Bytes] {
        for new in ["p/k55", "p/k62"] {
            let store = Changing(new);
            let mut listed = Vec::new();
            let mut emit = |objects: Piece| {
                listed.extend(objects.keys().map(str::to_owned));
                Ok(())
            };
            enumerate(&store, "p/", order, 8, &mut emit).await.unwrap();
            listed.sort();
            assert_eq!(listed, ["p/k01", "p/k50", new, "p/k65", "p/k71"]);
        }
    }
}

/// Such as where a program writes its logs, named by the time.
#[tokio::test(start_paused = true)]
async fn keys_that_come_at_the_end_do_not_stop_a_listing() {
    for seed in 0..40 {
        for count in [1500, 5000, 20_000] {
            let all = names("numbers", count + 3000);
            let (there, later) = all.split_at(count);
            let mut service = Service::new(there.iter().cloned(), bytes);
            (service.uneven, service.begins) = (true, seed % 2 == 0);
            service.random = RefCell::new(Random(seed));
            // They are taken from the end.
            let later = later.iter().rev().cloned().collect();
            *service.changes.borrow_mut() = (Vec::new(), later);
            let mut listed = list(&service, "p/", 16).await.unwrap();
            listed.sort();
            let (old, new) = listed.split_at(count);
            assert!(
                old == there && new.is_sorted_by(|a, b| a < b),
                "{seed} {count}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn pages_without_keys_do_not_end_a_range() {
    for kind in KINDS {
        let mut service = Service::new(names(kind, 15_000), bytes);
        (service.blanks, service.uneven, service.begins) = (true, true, true);
        let listed = list(&service, "p/", 16).await.unwrap();
        exact(&service, "p/", listed, kind);
    }
}

#[tokio::test(start_paused = true)]
async fn the_marker_of_a_directory_comes_before_what_is_in_it() {
    let mut keys = names("dates", 40_000);
    keys.extend(names("small directories", 10_000));
    keys.extend(names("one large directory", 20_000));
    let parents = |key: &str| -> Vec<String> {
        let slashes = key.match_indices('/');
        slashes.map(|(slash, _)| key[..=slash].to_owned()).collect()
    };
    let markers: HashSet<String> = keys.iter().flat_map(|key| parents(key)).collect();
    keys.extend(markers.iter().cloned());
    for seed in 0..5 {
        let mut service = Service::new(keys.iter().cloned(), bytes);
        (service.uneven, service.random) = (true, RefCell::new(Random(seed)));
        (service.begins, service.breaks) = (seed > 1, 7);
        let listed = list(&service, "p/", 32).await.unwrap();
        let mut seen = HashSet::new();
        for key in &listed {
            for marker in parents(key) {
                assert!(
                    marker == *key || seen.contains(&marker),
                    "{key} before {marker}"
                );
            }
            seen.insert(key.clone());
        }
        exact(&service, "p/", listed, "markers");
    }
}

#[tokio::test(start_paused = true)]
async fn a_policy_can_allow_only_the_prefix() {
    for (prefix, kind) in [
        ("p/", "dates"),
        ("p/", "hexadecimal"),
        ("p/img_1", "short numbers"),
    ] {
        let mut service = Service::new(names(kind, 30_000), bytes);
        service.only = Some(prefix);
        let listed = list(&service, prefix, 16).await.unwrap();
        exact(&service, prefix, listed, kind);
        assert!(service.calls.borrow().len() > 10);
    }
}

/// From far away, a page's first objects arrive long before the last.
#[tokio::test(start_paused = true)]
async fn the_next_requests_do_not_wait_for_a_whole_page() {
    for (count, share) in [(3000, 100), (30_000, 75)] {
        let mut total = [0, 0];
        for kind in KINDS {
            let mut took = [0, 0];
            for begins in [false, true] {
                // The marker of the directory is not like the other names.
                let keys = names(kind, count).into_iter().chain(["p/".to_owned()]);
                let mut service = Service::new(keys, bytes);
                service.begins = begins;
                let start = tokio::time::Instant::now();
                let listed = list(&service, "p/", 32).await.unwrap();
                exact(&service, "p/", listed, kind);
                took[usize::from(begins)] = start.elapsed().as_millis();
            }
            // A guess from fewer names can be worse.
            assert!(took[1] <= took[0] + 100, "{count} {kind}: {took:?} ms");
            total = [total[0] + took[0], total[1] + took[1]];
        }
        assert!(total[1] * 100 <= total[0] * share, "{count}: {total:?} ms");
    }
}

#[tokio::test(start_paused = true)]
async fn short_listings_take_few_requests_and_long_ones_few_rounds() {
    for kind in KINDS {
        // The pages needed, the most requests, and the most rounds of 100 ms.
        for (count, requests, rounds) in [
            (900, [1, 1], [1, 1]),
            (1900, [12, 14], [2, 3]),
            (8000, [45, 54], [8, 8]),
            (200_000, [480, 600], [45, 49]),
        ] {
            // Where new connections are known to cost little, there can be more, for fewer
            // keys each. That pays where small pages take less time than here.
            for (round, (requests, rounds)) in [None, Some(Duration::from_millis(1))]
                .into_iter()
                .zip(requests.into_iter().zip(rounds))
            {
                let mut service = Service::new(names(kind, count), bytes);
                service.round = round;
                let start = tokio::time::Instant::now();
                let listed = list(&service, "p/", 32).await.unwrap();
                exact(&service, "p/", listed, kind);
                let took = start.elapsed().as_millis() / 100;
                let calls = service.calls.borrow().len();
                assert!(
                    calls <= requests && took <= rounds,
                    "{count} {kind} {round:?}: {calls} requests, {took} rounds"
                );
            }
        }
    }
}

/// A listing in ranges can send more requests at a time than others, if the store says so.
/// With one at a time, there are no ranges.
#[tokio::test(start_paused = true)]
async fn a_large_listing_can_be_wider_than_others() {
    struct Wide(Service, Option<usize>);
    impl Store for Wide {
        fn order(&self) -> Option<Order> {
            Some(Order::Bytes)
        }
        fn most_ranges(&self) -> Option<usize> {
            self.1
        }
        fn round_trip(&self) -> Option<Duration> {
            self.0.round
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            after: Option<&str>,
        ) -> Result<Page> {
            self.0.page(prefix, delimiter, token, after).await
        }
        async fn keys(
            &self,
            prefix: &str,
            token: Option<&str>,
            after: Option<&str>,
            most: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            self.0.keys(prefix, token, after, most, begun).await
        }
    }
    for kind in KINDS {
        for (wide, concurrency, least, most) in [
            (Some(64), 32, 33, 64),
            (None, 32, 17, 32),
            (Some(64), 1, 1, 1),
        ] {
            let mut service = Service::new(names(kind, 120_000), bytes);
            (service.begins, service.uneven) = (true, true);
            service.round = Some(Duration::from_millis(1));
            let store = Wide(service, wide);
            let mut listed = Vec::new();
            let all = engine::enumerate_prefix(&store, "p/", concurrency, None, |entry| {
                listed.push(entry.key);
                Ok(())
            });
            all.await.unwrap();
            exact(&store.0, "p/", listed, kind);
            let peak = store.0.peak.get();
            assert!((least..=most).contains(&peak), "{kind} {wide:?}: {peak}");
        }
    }
}

/// New connections pay if the service takes long for a page, and less if it is far away.
#[test]
fn new_connections_are_weighed_by_what_was_measured() {
    let ms = Duration::from_millis;
    let weighed = |round: Option<u64>, pages: &[(u64, bool)]| {
        let mut ranges = Ranges::new("", Order::Bytes, 64, Starts::default());
        for (took, opened) in pages {
            ranges.weigh(round.map(ms), ms(*took), *opened);
        }
        [ranges.cold, ranges.part].map(|keys| keys.round() as i64)
    };
    let most = [4000, 1500];
    for (round, took, found) in [
        // Nothing is known, or the page was there already.
        (None, 200, most),
        (Some(160), 1, most),
        (Some(160), 220, most),
        (Some(160), 650, [1354, 508]),
        (Some(33), 260, [698, 500]),
        (Some(55), 950, [318, 500]),
        (Some(1), 30, [183, 500]),
    ] {
        assert_eq!(weighed(round, &[(took, false)]), found, "{round:?} {took}");
        // It makes no difference if a connection was opened first, or if a later page
        // takes longer.
        let opened = (took + 3 * round.unwrap_or(0), true);
        assert_eq!(weighed(round, &[opened]), found, "{round:?} {took}");
        for later in [took + 30, 3 * took] {
            let pages = [(took, false), (later, false)];
            assert_eq!(weighed(round, &pages), found, "{round:?} {took} {later}");
        }
    }
    let after: Vec<_> = (1..4).map(|k| format!("p/{k}")).collect();
    let mut ranges = Ranges::new("p/", Order::Bytes, 3, Starts { after, each: 1 });
    let opens = |ranges: &mut Ranges| -> Vec<_> {
        let requests = ranges.requests().into_iter();
        requests
            .map(|(request, opens)| (request.id, opens))
            .collect()
    };
    // The first request can find a connection, and those that go on have one.
    let first = opens(&mut ranges);
    assert_eq!(
        first.iter().map(|r| r.1).collect::<Vec<_>>(),
        [false, true, true]
    );
    for (at, (id, _)) in first.into_iter().enumerate() {
        let next = (at == 0).then(|| "p/0".to_owned());
        let page = Page {
            complete: next.is_none(),
            next,
            ..Default::default()
        };
        ranges.active -= 1;
        ranges.page(id, page.into(), &mut Vec::new()).unwrap();
    }
    assert!(opens(&mut ranges).starts_with(&[(0, false)]));
    // A page over an open connection tells more.
    let pages = [(4 * 55, true), (950, false), (300, true)];
    assert_eq!(weighed(Some(55), &pages), [318, 500]);
}

/// If a service tells only at the end of a page whether others follow, ranges start in the
/// directories before that, unless it is noted that one page is enough.
#[tokio::test(start_paused = true)]
async fn directories_are_used_before_the_first_page_is_there() {
    // How many keys are in how many directories, the most requests, and the most time.
    for (count, directories, requests, most) in [
        // Here the first page takes as long as everything else.
        (2000_usize, 256, 17, 275),
        (6000, 256, 20, 300),
        (2000, 8, 12, 275),
        (30_000, 64, 60, 760),
        // It has all of these, so nothing waits for the others.
        (600, 100, 17, 181),
        (40, 5, 6, 69),
        // And there is nothing to start in.
        (900, 0, 2, 241),
        (1900, 0, 6, 450),
    ] {
        let name = |i| match directories {
            0 => format!("p/{:08x}", i * 7919),
            _ => format!("p/d{:03}/{:08x}", i % directories, i * 7919),
        };
        for noted in [false, true] {
            let mut service = Service::new((0..count).map(name), bytes);
            (service.near, service.round) = (true, Some(Duration::from_millis(4)));
            if noted {
                service.note("p/", count.div_ceil(900));
            }
            let start = tokio::time::Instant::now();
            let listed = list(&service, "p/", 64).await.unwrap();
            exact(&service, "p/", listed, "directories");
            let (took, calls) = (start.elapsed().as_millis(), service.calls.borrow());
            let case = format!(
                "{count} in {directories}: {took} ms, {} requests",
                calls.len()
            );
            match noted {
                false => assert!(took <= most && calls.len() <= requests, "{case}"),
                true => assert!(calls.iter().all(|(delimiter, _)| !delimiter), "{case}"),
            }
        }
    }
}

/// The last page of a range that was noted is as small as it can be, whatever range has it.
#[test]
fn noted_pages_keep_their_size() {
    let after = vec!["p/1300".to_owned(), "p/2600".to_owned()];
    let mut ranges = Ranges::new("p/", Order::Bytes, 8, Starts { after, each: 1300 });
    let first = ranges.requests();
    for (range, (request, _)) in first.into_iter().enumerate() {
        assert_eq!(request.most, PAGE);
        let keys = (1..=PAGE).map(|i| format!("p/{:04}", 1300 * range + i));
        let service = Service::new(keys, bytes);
        let mut page = service.answer("p/", false, None, None, PAGE);
        page.next = Some("more".to_owned());
        ranges.active -= 1;
        ranges
            .page(request.id, page.into(), &mut Vec::new())
            .unwrap();
    }
    let sizes: Vec<_> = ranges.requests().iter().map(|(r, _)| r.most).collect();
    assert_eq!(sizes, [397; 3]);
}

/// A policy can allow only pages of the usual size. Then they are asked for.
#[tokio::test(start_paused = true)]
async fn smaller_pages_can_be_refused() {
    for kind in KINDS {
        for near in [false, true] {
            let mut requests = [0, 0];
            for whole in [false, true] {
                let mut service = Service::new(names(kind, 8000), bytes);
                (service.near, service.whole) = (near, whole);
                service.round = Some(Duration::from_millis(1));
                let listed = list(&service, "p/", 32).await.expect(kind);
                exact(&service, "p/", listed, kind);
                requests[usize::from(whole)] = service.calls.borrow().len();
            }
            // All that are on their way with the first one are refused too.
            assert!(requests[1] <= 2 * requests[0] + 32, "{kind}: {requests:?}");
        }
    }
}

/// The directory that is listed can have its marker under another name. That comes before
/// what is in it too, if it comes before that on the page.
#[tokio::test(start_paused = true)]
async fn another_marker_of_the_prefix_comes_first() {
    for marker in ["p/", "p//", "p///", "p/./", "p/.//"] {
        let name = |i| format!("p/d{:02}/{i:05}", i % 40);
        let keys = (0..2000).map(name).chain([marker.to_owned()]);
        let mut service = Service::new(keys, bytes);
        (service.near, service.round) = (true, Some(Duration::from_millis(4)));
        let listed = list(&service, "p/", 64).await.unwrap();
        assert_eq!(listed[0], marker);
        exact(&service, "p/", listed, marker);
    }
}

/// Ranges that are not needed do not hold up those before them for long.
#[tokio::test(start_paused = true)]
async fn a_range_that_does_not_answer_is_not_waited_for() {
    for directories in [2, 40] {
        // The first page reaches the second range, and goes on.
        let directory = |i| if i < 800 { 0 } else { i % directories };
        let name = |i| format!("p/d{:02}/{i:06}", directory(i));
        let mut service = Service::new((0..1800).map(name), bytes);
        (service.near, service.mistake) = (true, Some(Mistake::Hangs));
        service.round = Some(Duration::from_millis(4));
        let start = tokio::time::Instant::now();
        let listed = list(&service, "p/", 64).await.unwrap();
        exact(&service, "p/", listed, "held up");
        let took = start.elapsed();
        assert!(took < 4 * PATIENCE, "{directories}: {took:?}");
    }
}

/// Names that give nothing to go by come in full pages, also if there is room for no other
/// request.
#[tokio::test(start_paused = true)]
async fn pages_that_follow_each_other_are_full() {
    for (most, requests) in [(2, 19), (3, 20), (32, 45)] {
        let mut service = Service::new(names("letters", 12_000), bytes);
        (service.near, service.round) = (true, Some(Duration::from_millis(1)));
        let listed = list(&service, "p/", most).await.unwrap();
        exact(&service, "p/", listed, "letters");
        let calls = service.calls.borrow().len();
        assert!(calls <= requests, "{most} at once: {calls} requests");
    }
}

/// Where a service refuses to start after a string, or fails to, that is tried once.
#[tokio::test(start_paused = true)]
async fn ranges_in_directories_are_refused_once() {
    for mistake in [Mistake::Refuses, Mistake::Fails] {
        let name = |i| format!("p/d{:02}/{i:06}", i % 40);
        let mut service = Service::new((0..900).map(name), bytes);
        (service.near, service.mistake) = (true, Some(mistake));
        service.round = Some(Duration::from_millis(4));
        let listed = list(&service, "p/", 64).await.unwrap();
        exact(&service, "p/", listed, "refused");
        let calls = service.calls.borrow().len();
        // With a refusal, the size of the page could be the reason.
        let tries = if mistake == Mistake::Refuses { 2 } else { 1 };
        assert_eq!(calls, 2 + tries * (SPREAD - 1), "{mistake:?}");
    }
}

/// A first page that has everything ends the listing, also where ranges have shown some of it.
#[tokio::test(start_paused = true)]
async fn a_first_page_with_everything_is_enough() {
    for (count, small) in [(900_usize, 90), (1000, 15), (999, 3)] {
        let name = |i| match i % 10 {
            0 => format!("p/{}{:02}/{i:06}", ["a", "z"][i / 10 % 2], i / 10 % small),
            _ => format!("p/m/{i:06}"),
        };
        let mut service = Service::new((0..count).map(name), bytes);
        (service.near, service.round) = (true, Some(Duration::from_millis(2)));
        let start = tokio::time::Instant::now();
        let listed = list(&service, "p/", 64).await.unwrap();
        exact(&service, "p/", listed, "one large directory");
        let (took, calls) = (start.elapsed().as_millis(), service.calls.borrow().len());
        assert!(
            took <= 261 && calls <= 18,
            "{count}: {took} ms, {calls} requests"
        );
    }
}

/// Near a service, names with numbers are found as soon as others. A range that feels for the
/// next ones does not start where the page on its way ends anyway.
#[tokio::test(start_paused = true)]
async fn numbered_names_near_a_service_take_few_rounds() {
    for (count, requests, most) in [(4000, 28, 790), (10_000, 28, 790), (20_000, 72, 1500)] {
        let mut service = Service::new(names("numbers", count), bytes);
        (service.near, service.round) = (true, Some(Duration::from_millis(2)));
        let start = tokio::time::Instant::now();
        let listed = list(&service, "p/", 64).await.unwrap();
        exact(&service, "p/", listed, "numbers");
        let (took, calls) = (start.elapsed().as_millis(), service.calls.borrow().len());
        let case = format!("{count}: {took} ms, {calls} requests");
        assert!(took <= most && calls <= requests, "{case}");
    }
}

/// How many keys are expected in a directory is not taken from a few large ones among many
/// that are small.
#[test]
fn a_large_directory_says_little_about_many_small_ones() {
    let mut ranges = Ranges::new("p/", Order::Bytes, 1, Starts::default());
    let mut expected = Vec::new();
    for page in 0..12 {
        let (request, _) = ranges.requests().remove(0);
        let name = |i| match page {
            0 => format!("p/a{i:04}/x"),
            _ => format!("p/b/{:05}", page * PAGE + i),
        };
        let entry = |key| Entry {
            key,
            size: 1,
            last_modified: None,
            etag: None,
            storage_class: None,
            revision: None,
        };
        let page = Page {
            entries: (0..PAGE).map(name).map(entry).collect(),
            next: Some("more".to_owned()),
            ..Default::default()
        };
        ranges.active -= 1;
        ranges
            .page(request.id, page.into(), &mut Vec::new())
            .unwrap();
        expected.push(ranges.expected_in("p/c"));
    }
    assert!(expected[0] < 1.1, "{expected:?}");
    assert!(expected[3] < 20.0 && expected[11] > 500.0, "{expected:?}");
}

/// Where the service tells the token of the next page with the first objects of one, that page
/// is asked for right away, if a connection is open. That takes hardly more requests.
#[tokio::test(start_paused = true)]
async fn the_next_page_is_asked_for_as_soon_as_its_token_is_known() {
    for count in [2500, 6000] {
        let (mut took, mut requests) = ([0, 0], [0, 0]);
        for kind in KINDS {
            for early in [false, true] {
                let mut service = Service::new(names(kind, count), bytes);
                (service.begins, service.early) = (true, early);
                service.unused = if early { 8 } else { 0 };
                service.round = Some(Duration::from_millis(40));
                let start = tokio::time::Instant::now();
                let listed = list(&service, "p/", 32).await.unwrap();
                exact(&service, "p/", listed, kind);
                took[usize::from(early)] += start.elapsed().as_millis();
                requests[usize::from(early)] += service.calls.borrow().len();
            }
        }
        assert!(took[1] * 10 < took[0] * 9, "{count}: {took:?} ms");
        assert!(
            requests[1] * 10 <= requests[0] * 11,
            "{count}: {requests:?} requests"
        );
    }
}

fn objects(names: &[&str]) -> Piece {
    names
        .iter()
        .map(|&name| Entry {
            key: name.to_owned(),
            size: 1,
            last_modified: None,
            etag: None,
            storage_class: None,
            revision: None,
        })
        .collect::<Block>()
        .into()
}

/// A name after that could be out of order, and the next range would not have it.
#[tokio::test(start_paused = true)]
async fn a_page_is_checked_beyond_the_start_of_the_next_range() {
    struct StoreWithDisorder;
    impl Store for StoreWithDisorder {
        fn starts(&self) -> Starts {
            Starts {
                after: vec!["p/x".to_owned()],
                each: 250,
            }
        }

        async fn page(&self, _: &str, _: bool, _: Option<&str>, _: Option<&str>) -> Result<Page> {
            unreachable!("there are no subdirectories")
        }

        async fn keys(
            &self,
            _: &str,
            _: Option<&str>,
            after: Option<&str>,
            _: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            if after.is_some() {
                return Ok(Keys {
                    objects: objects(&["p/y", "p/z"]),
                    told: 0,
                    next: None,
                    complete: true,
                });
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            begun
                .send(Begun {
                    objects: objects(&["p/a", "p/y"]),
                    more: false,
                    next: None,
                })
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(Keys {
                objects: objects(&["p/b", "p/z"]),
                told: 2,
                next: None,
                complete: true,
            })
        }
    }

    let mut keys = Vec::new();
    let result = enumerate(&StoreWithDisorder, "p/", Order::Bytes, 2, &mut |piece| {
        keys.extend(piece.keys().map(str::to_owned));
        Ok(())
    })
    .await;
    assert!(
        matches!(result, Err(ref e) if e.is::<Misfit>()),
        "{result:?}, {keys:?}"
    );
}

/// A range comes to the start of the next one, so the page it has asked for early is of no
/// use. Then its own page breaks off, comes again and ends before that.
#[tokio::test(start_paused = true)]
async fn a_page_that_comes_again_does_not_go_on_with_what_was_thrown_away() {
    struct StoreWithRetry;
    impl Store for StoreWithRetry {
        fn starts(&self) -> Starts {
            Starts {
                after: ["p/k19", "p/k89"].map(str::to_owned).to_vec(),
                each: 3000,
            }
        }

        fn unused(&self) -> usize {
            4
        }

        async fn page(&self, _: &str, _: bool, _: Option<&str>, _: Option<&str>) -> Result<Page> {
            unreachable!("there are no subdirectories")
        }

        async fn keys(
            &self,
            _: &str,
            token: Option<&str>,
            after: Option<&str>,
            _: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
            let tell = |names: &[&str], more, next: Option<&str>| {
                begun
                    .send(Begun {
                        objects: objects(names),
                        more,
                        next: next.map(str::to_owned),
                    })
                    .unwrap();
            };
            let (names, told, next): (&[&str], _, _) = match (token, after) {
                (None, None) => {
                    wait(10).await;
                    (&["p/k00", "p/k20"], 0, Some("root-rest"))
                }
                (None, Some("p/k19")) => {
                    tell(&["p/k20", "p/k30"], true, Some("rest"));
                    wait(20).await;
                    tell(&["p/k90"], true, None);
                    wait(10).await;
                    // The retry scans the same interval. The last object in it has been deleted.
                    (&["p/k20", "p/k30"], 0, Some("rest"))
                }
                (None, Some("p/k89")) => {
                    tell(&["p/k90"], false, None);
                    wait(50).await;
                    (&["p/k95"], 1, None)
                }
                (Some("rest"), None) => (&["p/k95"], 0, None),
                other => panic!("unexpected request {other:?}"),
            };
            Ok(Keys {
                objects: objects(names),
                told,
                next: next.map(str::to_owned),
                complete: next.is_none(),
            })
        }
    }

    let mut keys = Vec::new();
    enumerate(&StoreWithRetry, "p/", Order::Documented, 3, &mut |piece| {
        keys.extend(piece.keys().map(str::to_owned));
        Ok(())
    })
    .await
    .unwrap();
    keys.sort();
    assert_eq!(keys, ["p/k00", "p/k20", "p/k30", "p/k90", "p/k95"]);
}

/// The same where the service sorts in another way than it starts after a string.
#[tokio::test(start_paused = true)]
async fn disorder_after_the_start_of_the_next_range_is_noticed() {
    let keys = (0..49)
        .map(|i| format!("p/a{i:02}"))
        .chain(["p/m", "p/Z"].map(str::to_owned));
    let mut store = Service::new(keys, ignoring_case);
    store.order = Order::Bytes;
    store.mistake = Some(Mistake::Bytes);
    store.begins = true;
    store.starts = Starts {
        after: vec!["p/l".into()],
        each: 256,
    };
    let result = list(&store, "p/", 2).await;
    match result {
        Ok(listed) => exact(&store, "p/", listed, "disorder past the overlap"),
        Err(error) => assert!(error.is::<Misfit>()),
    }
}

/// A page comes again and goes on elsewhere, while all requests that are allowed are on their
/// way. What was asked for early must not pass for the page after it.
#[tokio::test(start_paused = true)]
async fn an_early_page_that_was_thrown_away_is_not_taken_for_another() {
    struct Changed;
    impl Store for Changed {
        fn starts(&self) -> Starts {
            Starts {
                after: vec!["p/a0999".into(), "p/b0999".into()],
                each: 1088,
            }
        }
        async fn page(&self, _: &str, _: bool, _: Option<&str>, _: Option<&str>) -> Result<Page> {
            unreachable!("no directories")
        }
        async fn keys(
            &self,
            _: &str,
            token: Option<&str>,
            after: Option<&str>,
            _: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
            let piece = |a: usize, b: usize| -> Piece {
                (a..b)
                    .map(|i| Entry {
                        key: format!("p/{}{:04}", ["a", "b", "c", "d"][i / 1000], i % 1000),
                        size: 1,
                        last_modified: None,
                        etag: None,
                        storage_class: None,
                        revision: None,
                    })
                    .collect::<Block>()
                    .into()
            };
            let (objects, told, next) = match (token, after) {
                (None, None) => {
                    // b0000 is deleted before B gets its answer.
                    wait(1).await;
                    (piece(1, 1001), 0, Some("A2".to_owned()))
                }
                (None, Some("p/a0999")) => {
                    wait(40).await;
                    begun
                        .send(Begun {
                            objects: piece(1001, 1051),
                            more: true,
                            next: None,
                        })
                        .unwrap();
                    wait(200).await;
                    (piece(1051, 2001), 50, Some("B2".to_owned()))
                }
                (None, Some("p/b0999")) => {
                    wait(20).await;
                    begun
                        .send(Begun {
                            objects: piece(2000, 2050),
                            more: true,
                            next: Some("old".into()),
                        })
                        .unwrap();
                    // A retry receives a shorter page ending in c0998.
                    wait(50).await;
                    (piece(2000, 2999), 0, Some("new".to_owned()))
                }
                (Some("A2"), _) => {
                    wait(250).await;
                    (piece(1001, 2001), 0, Some("B2".to_owned()))
                }
                (Some("old"), _) => {
                    wait(100).await;
                    (piece(3000, 3010), 0, None)
                }
                (Some("new"), _) => (piece(2999, 3010), 0, None),
                _ => panic!("unexpected request {token:?} {after:?}"),
            };
            Ok(Keys {
                objects,
                told,
                complete: next.is_none(),
                next,
            })
        }
    }
    let mut keys = Vec::new();
    enumerate(&Changed, "p/", Order::Bytes, 3, &mut |piece| {
        keys.extend(piece.keys().map(str::to_owned));
        Ok(())
    })
    .await
    .unwrap();
    assert!(
        keys.iter().any(|k| k == "p/c0999"),
        "lost c0999 out of {} listed keys",
        keys.len()
    );
}

/// A directory is known to be large after a page or two, however few names a page has.
#[tokio::test(start_paused = true)]
async fn a_large_directory_is_divided_where_pages_are_short() {
    struct Capped(Service);
    impl Store for Capped {
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            after: Option<&str>,
        ) -> Result<Page> {
            let (page, _) = self
                .0
                .ask(prefix, delimiter, token, after, (100, None))
                .await?;
            Ok(page)
        }
    }
    let mut counts = Vec::new();
    for prefix in ["p/d/", "p/"] {
        let store = Capped(Service::new(
            (0..20000).map(|i| format!("p/d/{i:05}")),
            bytes,
        ));
        let mut keys = Vec::new();
        let start = tokio::time::Instant::now();
        enumerate(&store, prefix, Order::Bytes, 16, &mut |piece| {
            keys.extend(piece.keys().map(str::to_owned));
            Ok(())
        })
        .await
        .unwrap();
        exact(&store.0, prefix, keys, "short pages");
        let calls = store.0.calls.borrow();
        counts.push((
            prefix,
            calls.len(),
            calls.iter().filter(|(_, after)| after.is_some()).count(),
            start.elapsed(),
        ));
    }
    assert!(counts[1].2 > 0, "never divided {counts:?}");
}

/// Nothing is asked for about what is in a directory that is small like the others. All of it
/// is on a page anyway.
#[tokio::test(start_paused = true)]
async fn small_directories_within_each_other_take_few_requests() {
    for in_each in [25, 32] {
        for (count, requests) in [(2000, 8), (6000, 18), (30_000, 75)] {
            let name = |i| format!("p/user-{:06}/sub/sub/file-{i:05}", i / in_each);
            let mut service = Service::new((0..count).map(name), bytes);
            (service.begins, service.early, service.unused) = (true, true, 16);
            service.round = Some(Duration::from_millis(40));
            let listed = list(&service, "p/", 32).await.unwrap();
            exact(&service, "p/", listed, "small directories");
            let calls = service.calls.borrow().len();
            assert!(calls <= requests, "{count} by {in_each}: {calls} requests");
        }
    }
}

/// Requests for directories have to wait for each other, so a listing does not go by them if
/// each names little of it.
#[tokio::test(start_paused = true)]
async fn many_small_directories_are_listed_at_the_same_time() {
    let name = |i| format!("p/s{:06}/{i:07}.png", i / 17);
    let mut service = Service::new((0..400_000).map(name), bytes);
    (service.begins, service.early, service.unused) = (true, true, 16);
    service.round = Some(Duration::from_millis(40));
    let start = tokio::time::Instant::now();
    let listed = list(&service, "p/", 64).await.unwrap();
    exact(&service, "p/", listed, "many small directories");
    let (took, calls) = (start.elapsed().as_millis(), service.calls.borrow().len());
    assert!(took < 1500 && calls < 550, "{took} ms, {calls} requests");
}

/// Which directories there are shows while a page is on its way, if its service takes long for
/// that.
#[tokio::test(start_paused = true)]
async fn directories_are_noticed_before_a_page_is_whole() {
    let name = |i| format!("p/d{:02}/{:08x}", i % 37, i * 7919);
    let mut service = Service::new((0..6000).map(name), bytes);
    (service.begins, service.early, service.unused) = (true, true, 16);
    service.round = Some(Duration::from_millis(40));
    let start = tokio::time::Instant::now();
    let listed = list(&service, "p/", 64).await.unwrap();
    exact(&service, "p/", listed, "directories");
    let (took, calls) = (start.elapsed().as_millis(), service.calls.borrow().len());
    assert!(took < 300 && calls < 12, "{took} ms, {calls} requests");
    // They are asked for before anything else.
    assert!(service.calls.borrow()[1].0);
}
