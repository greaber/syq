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
    /// Or not.
    fails: bool,
    /// What an earlier listing has noted.
    starts: Starts,
    /// How long a round trip is said to take. A page takes 100 ms.
    round: Option<Duration>,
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
            blanks: false,
            short: false,
            changes: RefCell::default(),
            many: 1,
            random: RefCell::new(Random(1)),
            uneven: false,
            begins: false,
            early: false,
            unused: 0,
            breaks: usize::MAX,
            fails: false,
            starts: Starts::default(),
            round: None,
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
            false => 100,
        };
        let time = Duration::from_millis(time as u64);
        tokio::time::sleep(time / 4).await;
        if after.is_some() && self.mistake == Some(Mistake::Fails) {
            return Err(anyhow::Error::msg("the connection was lost"));
        }
        let refused = self.only.is_some_and(|only| delimiter || prefix != only)
            || (after.is_some() && self.mistake == Some(Mistake::Refuses));
        if refused {
            let failure = crate::s3::client::RequestFailure::refused_for_test("S3 listing");
            return Err(anyhow::Error::msg("AccessDenied").context(failure));
        }
        self.change();
        let mut page = self.answer(prefix, delimiter, token, after, most);
        let Some(begun) = begun.filter(|_| self.begins) else {
            tokio::time::sleep(time * 3 / 4).await;
            return Ok((page, 0));
        };
        // More and more of it comes at a time, and can end anywhere.
        let breaks = self.calls.borrow().len().is_multiple_of(self.breaks);
        let (mut some, mut left) = (50, 1 + self.random.borrow_mut().below(5));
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
                for most in [2, 32] {
                    let mut service = Service::new(names(kind, count.max(1)), rank);
                    if count == 0 {
                        service.keys.borrow_mut().clear();
                    }
                    service.uneven = true;
                    service.begins = most == 32;
                    let case = format!("{count} {kind}, {order}, {most} at once");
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
    for seed in 0..300 {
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
            (900, [1, 1], 1),
            (1900, [12, 14], 2),
            (8000, [45, 50], 8),
            (200_000, [480, 600], 45),
        ] {
            // Where new connections are known to cost little, there can be more.
            for (round, requests) in [None, Some(Duration::from_millis(1))]
                .into_iter()
                .zip(requests)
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
        (Some(55), 950, [500, 500]),
        (Some(1), 30, [500, 500]),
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
    assert_eq!(weighed(Some(55), &pages), [500, 500]);
}

/// Where the service tells the token of the next page with the first objects of one, that page
/// is asked for right away, if a connection is open. That takes no more requests.
#[tokio::test(start_paused = true)]
async fn the_next_page_is_asked_for_as_soon_as_its_token_is_known() {
    let mut sum = [0, 0];
    for kind in KINDS {
        let mut took = Vec::new();
        for (early, unused) in [(false, 0), (true, 8)] {
            let mut service = Service::new(names(kind, 6000), bytes);
            (service.begins, service.early, service.unused) = (true, early, unused);
            service.round = Some(Duration::from_millis(40));
            let start = tokio::time::Instant::now();
            let listed = list(&service, "p/", 32).await.unwrap();
            exact(&service, "p/", listed, kind);
            took.push((start.elapsed().as_millis(), service.calls.borrow().len()));
        }
        let [late, early] = took[..] else { panic!() };
        sum = [0, 1].map(|i| sum[i] + [late, early][i].0 as usize);
        assert!(
            early.0 <= late.0 + 40 && early.1 <= late.1 + 2,
            "{kind}: {late:?}, {early:?}"
        );
    }
    assert!(sum[1] * 4 < sum[0] * 3, "{sum:?} ms");
}
