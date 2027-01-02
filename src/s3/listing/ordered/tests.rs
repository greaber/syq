//! The listing in byte order, through stores that do and do not document
//! that order (`Store::divides`).
use super::*;
use crate::s3::listing::engine::Entry;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    ops::Bound,
    time::Duration,
};

/// What a request asked for.
#[derive(Clone, Debug)]
struct Call {
    prefix: String,
    delimiter: bool,
    token: Option<String>,
    start_after: Option<String>,
}

struct Memory {
    keys: BTreeSet<String>,
    calls: RefCell<Vec<Call>>,
    active: Cell<usize>,
    peak: Cell<usize>,
    divides: Cell<bool>,
    /// Refuse listings with a delimiter, as a policy may.
    refuse_children: Cell<bool>,
    /// Return this key on the page after the first, out of order.
    late: RefCell<Option<String>>,
    /// Panic on the request with this number, counted from one.
    panic_at: Cell<usize>,
    /// Fail the request with this number, counted from one.
    fail_at: Cell<usize>,
    /// Pages hold at most this many keys, and the last page the store
    /// gives does not say that the listing ends with it.
    undecided_after: Cell<usize>,
}

impl Memory {
    fn new(keys: impl IntoIterator<Item = String>) -> Self {
        Self {
            keys: keys.into_iter().collect(),
            calls: RefCell::default(),
            active: Cell::new(0),
            peak: Cell::new(0),
            divides: Cell::new(true),
            refuse_children: Cell::new(false),
            late: RefCell::default(),
            panic_at: Cell::new(0),
            fail_at: Cell::new(0),
            undecided_after: Cell::new(0),
        }
    }

    fn under(&self, prefix: &str) -> Vec<String> {
        self.keys
            .iter()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect()
    }

    /// The requests a listing of everything under `prefix` makes one page
    /// after another.
    fn pages(&self, prefix: &str) -> usize {
        self.under(prefix).len().div_ceil(1000).max(1)
    }
}

impl Store for Memory {
    fn divides(&self) -> bool {
        self.divides.get()
    }

    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        self.calls.borrow_mut().push(Call {
            prefix: prefix.to_owned(),
            delimiter,
            token: token.map(str::to_owned),
            start_after: start_after.map(str::to_owned),
        });
        let number = self.calls.borrow().len();
        /// Counts a request in flight until it ends or is dropped.
        struct Active<'a>(&'a Cell<usize>);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() - 1);
            }
        }
        self.active.set(self.active.get() + 1);
        let active = Active(&self.active);
        self.peak.set(self.peak.get().max(self.active.get()));
        tokio::time::sleep(Duration::from_millis(1)).await;
        drop(active);
        assert!(number != self.panic_at.get(), "the store panicked");
        anyhow::ensure!(number != self.fail_at.get(), "the store failed");
        if delimiter && self.refuse_children.get() {
            anyhow::bail!("the policy refused a listing with a delimiter");
        }
        assert!(
            token.is_none() || start_after.is_none(),
            "a page continues or starts, never both"
        );
        assert!(
            !(delimiter && start_after.is_some()),
            "children are never asked for from a start"
        );
        // A token names its query and where the next page starts: after a
        // key, or at the first key past a directory.
        let marker = format!("{}:{prefix}:", u8::from(delimiter));
        let mut cursor = match (token, start_after) {
            (Some(token), _) => {
                let position = token
                    .strip_prefix(&marker)
                    .expect("token must stay with its original query");
                match position.split_at(1) {
                    ("+", at) => Bound::Included(at.to_owned()),
                    (_, after) => Bound::Excluded(after.to_owned()),
                }
            }
            (None, Some(after)) if after >= prefix => Bound::Excluded(after.to_owned()),
            _ => Bound::Included(prefix.to_owned()),
        };
        let mut page = Page::default();
        if token.is_some() && !delimiter {
            if let Some(late) = self.late.borrow_mut().take() {
                page.entries.push(entry(late));
            }
        }
        loop {
            let Some(key) = self.keys.range((cursor.clone(), Bound::Unbounded)).next() else {
                break;
            };
            if !key.starts_with(prefix) {
                break;
            }
            let held = page.entries.len() + page.prefixes.len();
            if held != 0 && held == self.undecided_after.get() {
                // The store stops here without a token or a word on whether
                // more follows.
                return Ok(page);
            }
            if page.entries.len() + page.prefixes.len() == 1000 {
                page.next = Some(match &cursor {
                    Bound::Included(at) => format!("{marker}+{at}"),
                    Bound::Excluded(after) => format!("{marker}-{after}"),
                    Bound::Unbounded => unreachable!(),
                });
                break;
            }
            let child = delimiter
                .then(|| key[prefix.len()..].find('/'))
                .flatten()
                .map(|slash| &key[..prefix.len() + slash]);
            if let Some(child) = child {
                page.prefixes.push(format!("{child}/"));
                // '0' follows '/': the first key past the directory.
                cursor = Bound::Included(format!("{child}0"));
            } else {
                page.entries.push(entry(key.clone()));
                cursor = Bound::Excluded(key.clone());
            }
        }
        page.complete = page.next.is_none();
        Ok(page)
    }
}

fn entry(key: String) -> Entry {
    Entry {
        // Directory markers are empty.
        size: u64::from(!key.ends_with('/')),
        key,
        last_modified: None,
        etag: None,
        storage_class: None,
        metageneration: None,
    }
}

/// List everything under `prefix`, taking each batch as it comes. Returns
/// the keys in the order they arrived and the round trips the listing took.
async fn listed(store: &Memory, prefix: &str, concurrency: usize) -> Result<(Vec<String>, u128)> {
    listed_after(store, prefix, None, concurrency).await
}

/// As [`listed`], for the keys after `after`.
async fn listed_after(
    store: &Memory,
    prefix: &str,
    after: Option<&str>,
    concurrency: usize,
) -> Result<(Vec<String>, u128)> {
    store.peak.set(0);
    let started = tokio::time::Instant::now();
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let mut keys = Vec::new();
    let mut last = false;
    let listing = list(store, prefix, after.map(str::to_owned), concurrency, sender);
    let reading = async {
        while let Some(batch) = receiver.recv().await {
            assert!(!last, "a batch followed the one marked last");
            last = batch.last;
            keys.extend(batch.objects.into_iter().map(|object| object.key));
        }
    };
    let (result, ()) = tokio::join!(listing, reading);
    result?;
    assert!(store.peak.get() <= concurrency);
    assert!(last || keys.is_empty(), "the last batch was not marked");
    Ok((keys, started.elapsed().as_millis()))
}

/// The listing of `prefix` holds every key of the store once, in byte order.
/// Returns the requests it made and the round trips it took.
async fn checked(store: &Memory, prefix: &str, concurrency: usize) -> (usize, u128) {
    let before = store.calls.borrow().len();
    let (keys, elapsed) = listed(store, prefix, concurrency).await.unwrap();
    assert!(
        keys == store.under(prefix),
        "listing of {prefix:?} differs from the store"
    );
    (store.calls.borrow().len() - before, elapsed)
}

/// A tree of `directories` directories under each of `levels` levels, with
/// about `files` objects in each of the last level's: a few more or fewer
/// from one directory to the next, as real directories rarely fill their
/// last page.
fn tree(levels: usize, directories: usize, files: usize) -> Vec<String> {
    let mut paths = vec![String::from("data")];
    for _ in 0..levels {
        paths = paths
            .iter()
            .flat_map(|path| (0..directories).map(move |d| format!("{path}/d{d:03}")))
            .collect();
    }
    paths
        .iter()
        .enumerate()
        .flat_map(|(index, path)| {
            let files = files * (80 + index * 37 % 40) / 100;
            (0..files.max(1)).map(move |f| format!("{path}/f{f:05}"))
        })
        .collect()
}

/// [`tree`] with exactly `files` objects in each directory.
fn even(levels: usize, directories: usize, files: usize) -> Vec<String> {
    let mut paths = vec![String::from("data")];
    for _ in 0..levels {
        paths = paths
            .iter()
            .flat_map(|path| (0..directories).map(move |d| format!("{path}/d{d:03}")))
            .collect();
    }
    paths
        .iter()
        .flat_map(|path| (0..files).map(move |f| format!("{path}/f{f:05}")))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn every_key_comes_once_in_byte_order_at_any_concurrency() {
    // Names that sort around the '/' of a directory, at range boundaries.
    let mut keys = tree(2, 12, 400);
    keys.extend(
        [
            "data",
            "data!",
            "data/",
            "data/d000",
            "data/d000!",
            "data/d000-x/y",
            "data/d000.txt",
            "data/d000/",
            "data/d0000",
            "data/d001/d005/",
            "data/d001/d005.x",
            "data/d001/d0050",
            "data/d011/zz",
            "data/é/文",
            "data/zz",
            "data0",
            "datum/a",
        ]
        .map(String::from),
    );
    let store = Memory::new(keys);
    for divides in [true, false] {
        store.divides.set(divides);
        for concurrency in [1, 2, 3, 8, 32] {
            for prefix in ["", "data", "data/", "data/d001/", "data/d001/d005", "none/"] {
                checked(&store, prefix, concurrency).await;
            }
        }
    }
}

/// A page without a token that does not say the listing ends with it may
/// have keys after it. The listing fails instead of ending there: a copy
/// that prunes would take every later key to be gone from the source.
#[tokio::test(start_paused = true)]
async fn a_page_that_neither_continues_nor_ends_the_listing_fails_it() {
    let store = Memory::new(even(1, 4, 100));
    for divides in [true, false] {
        store.divides.set(divides);
        store.undecided_after.set(150);
        let error = listed(&store, "data/", 4).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("incomplete S3 listing"),
            "{error:#}"
        );
        store.undecided_after.set(0);
        checked(&store, "data/", 4).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_store_without_documented_order_is_listed_by_its_tokens_alone() {
    let store = Memory::new(tree(1, 30, 400));
    store.divides.set(false);
    let (requests, elapsed) = checked(&store, "data/", 32).await;
    assert_eq!(requests, store.pages("data/"));
    assert_eq!(elapsed, requests as u128);
    let calls = store.calls.borrow();
    assert!(calls
        .iter()
        .all(|call| !call.delimiter && call.start_after.is_none()));
    // Every page after the first carries the token of the one before.
    assert!(calls[0].token.is_none());
    assert!(calls[1..].iter().all(|call| call.token.is_some()));
}

#[tokio::test(start_paused = true)]
async fn a_listing_after_a_key_holds_exactly_the_keys_after_it() {
    let mut keys = tree(2, 12, 400);
    keys.extend(["data/d000", "data/d000/", "data/d0000", "data/zz"].map(String::from));
    let store = Memory::new(keys);
    let under = store.under("data/");
    for divides in [true, false] {
        store.divides.set(divides);
        for concurrency in [1, 3, 32] {
            // A key the store holds, one it does not, a directory's name,
            // the last key, and one past every key.
            for after in [
                under[0].as_str(),
                under[under.len() / 3].as_str(),
                "data/d003/d007/f00100x",
                "data/d005/",
                under[under.len() - 1].as_str(),
                "data/zzz",
            ] {
                let before = store.calls.borrow().len();
                let (listed, _) = listed_after(&store, "data/", Some(after), concurrency)
                    .await
                    .unwrap();
                let expected: Vec<&String> =
                    under.iter().filter(|key| key.as_str() > after).collect();
                assert!(
                    listed.iter().eq(expected),
                    "after {after:?}, dividing {divides}, {concurrency} at a time"
                );
                // Only the listing's first request names the key: the pages
                // after it follow their tokens, and ranges listed ahead
                // start at directories past it.
                let calls = store.calls.borrow();
                let calls = &calls[before..];
                assert_eq!(calls[0].start_after.as_deref(), Some(after));
                assert!(calls[0].token.is_none() && !calls[0].delimiter);
                assert!(calls[1..]
                    .iter()
                    .filter_map(|call| call.start_after.as_deref())
                    .all(|start| start > after));
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_listing_after_a_key_is_still_listed_ahead_in_ranges() {
    let store = Memory::new(tree(2, 30, 3000));
    let under = store.under("data/");
    let after = under[under.len() / 2].clone();
    let remaining = under.len() - under.len() / 2 - 1;
    let before = store.calls.borrow().len();
    let (listed, elapsed) = listed_after(&store, "data/", Some(&after), 32)
        .await
        .unwrap();
    assert_eq!(listed.len(), remaining);
    let pages = remaining.div_ceil(1000);
    let requests = store.calls.borrow().len() - before;
    // Within the same share of extra requests as a listing from the start,
    // and well ahead of one page after another.
    assert!(
        requests <= pages + EXTRA_REQUESTS + pages / PAGES_PER_EXTRA + 32,
        "{requests} requests for {pages} pages"
    );
    assert!(
        elapsed * 4 < pages as u128,
        "{elapsed} round trips for {pages} pages"
    );
}

#[tokio::test(start_paused = true)]
async fn a_store_that_ignores_the_starting_key_is_reported() {
    /// Lists from the start of the prefix whatever it is asked.
    struct Forgetful(Memory);
    impl Store for Forgetful {
        fn divides(&self) -> bool {
            self.0.divides()
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _start_after: Option<&str>,
        ) -> Result<Page> {
            self.0.page(prefix, delimiter, token, None).await
        }
    }
    let store = Forgetful(Memory::new(tree(1, 3, 10)));
    let after = store.0.under("data/")[5].clone();
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let listing = list(&store, "data/", Some(after), 4, sender);
    let (result, ()) = tokio::join!(listing, async { while receiver.recv().await.is_some() {} });
    assert!(result.unwrap_err().is::<Misordered>());
}

#[tokio::test(start_paused = true)]
async fn a_range_follows_its_tokens_and_starts_only_at_a_boundary() {
    let store = Memory::new(tree(2, 16, 700));
    checked(&store, "data/", 16).await;
    let calls = store.calls.borrow();
    let starts: Vec<&str> = calls
        .iter()
        .filter(|call| !call.delimiter)
        .filter_map(|call| call.start_after.as_deref())
        .collect();
    assert!(!starts.is_empty(), "the listing was never divided");
    // A range starts after a directory's name, never after a key it listed.
    assert!(starts.iter().all(|start| start.ends_with('/')));
    let unique: BTreeSet<&&str> = starts.iter().collect();
    assert_eq!(unique.len(), starts.len(), "a range was started twice");
    assert!(calls
        .iter()
        .filter(|call| !call.delimiter)
        .all(|call| call.prefix == "data/"));
}

#[tokio::test(start_paused = true)]
async fn large_trees_are_listed_ahead_within_a_share_of_extra_requests() {
    for (keys, prefix) in [
        // Many directories of a few pages each.
        (tree(1, 200, 2500), "data/"),
        // A few large directories whose own directories divide them.
        (tree(2, 20, 1200), "data/"),
        // Directories far smaller than a page.
        (tree(2, 60, 40), "data/"),
        // A single chain down to the directories that divide.
        (
            tree(1, 40, 3000)
                .into_iter()
                .map(|key| format!("deep/er/{key}"))
                .collect(),
            "deep/",
        ),
    ] {
        let store = Memory::new(keys);
        let pages = store.pages(prefix);
        let (requests, elapsed) = checked(&store, prefix, 32).await;
        let extra = requests - pages;
        assert!(
            extra <= EXTRA_REQUESTS + pages / PAGES_PER_EXTRA + 1,
            "{extra} extra requests for {pages} pages"
        );
        assert!(
            elapsed * 4 <= pages as u128,
            "{pages} pages took {elapsed} round trips"
        );
        assert!(store.peak.get() > 8, "at most {} at once", store.peak.get());
    }
}

/// Round trips the listing in parts takes for the same prefix, which
/// reports keys in any order.
async fn in_parts(store: &Memory, prefix: &str, concurrency: usize) -> u128 {
    let started = tokio::time::Instant::now();
    let mut keys = 0;
    crate::s3::listing::engine::enumerate_prefix(store, prefix, concurrency, None, |_| {
        keys += 1;
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys, store.under(prefix).len());
    started.elapsed().as_millis()
}

#[tokio::test(start_paused = true)]
async fn listing_in_order_keeps_pace_with_listing_in_parts() {
    for (name, keys) in [
        ("many directories", tree(1, 200, 2500)),
        ("nested directories", tree(2, 20, 1200)),
        ("small directories", tree(2, 60, 40)),
        ("dated", tree(3, 12, 300)),
        (
            "chain",
            tree(1, 40, 3000)
                .into_iter()
                .map(|key| format!("data/deep/er/{key}"))
                .collect(),
        ),
        ("uneven", {
            let mut keys = tree(1, 30, 6000);
            keys.extend(
                tree(2, 40, 90)
                    .into_iter()
                    .map(|key| format!("data/z{key}")),
            );
            keys
        }),
    ] {
        let store = Memory::new(keys);
        let (_, ordered) = checked(&store, "data/", 32).await;
        let parts = in_parts(&store, "data/", 32).await;
        assert!(
            ordered <= parts * 3 / 2 + 8,
            "{name}: in order {ordered} round trips, in parts {parts}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn short_and_flat_listings_cost_nothing_extra() {
    // Two pages need only their continuation.
    let store = Memory::new(even(1, 4, 500));
    let (requests, _) = checked(&store, "data/", 32).await;
    assert_eq!(requests, 2);
    // A directory with no directories below it cannot be divided: one
    // request finds that out.
    let flat = Memory::new((0..20_000).map(|i| format!("flat/f{i:06}")));
    let (requests, _) = checked(&flat, "flat/", 32).await;
    assert!(requests <= flat.pages("flat/") + 2, "{requests} requests");
}

#[tokio::test(start_paused = true)]
async fn a_slow_consumer_bounds_the_pages_listed_ahead() {
    let store = Memory::new(tree(2, 30, 1500));
    let concurrency = 8;
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let listing = list(&store, "data/", None, concurrency, sender);
    let reading = async {
        // Take one batch, then leave the listing to run ahead.
        receiver.recv().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let before = store.calls.borrow().len();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(
            store.calls.borrow().len(),
            before,
            "the listing went on without its consumer"
        );
        // Pages of keys in memory: those the ranges hold and those waiting.
        let pages = store
            .calls
            .borrow()
            .iter()
            .filter(|call| !call.delimiter)
            .count();
        assert!(
            pages <= concurrency * RANGE_PAGES + concurrency + BATCHES + 1,
            "{pages} pages listed ahead"
        );
        let mut keys = 1000;
        while let Some(batch) = receiver.recv().await {
            keys += batch.objects.len();
        }
        assert_eq!(keys, store.keys.len());
    };
    let (result, ()) = tokio::join!(listing, reading);
    result.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_key_out_of_order_behind_a_token_is_reported() {
    for divides in [true, false] {
        let mut keys: Vec<String> = (0..1500).map(|i| format!("tree/k{i:05}")).collect();
        keys.push("tree/z".into());
        let store = Memory::new(keys);
        store.divides.set(divides);
        // The second page begins with a key that sorts before the first's.
        *store.late.borrow_mut() = Some("tree/a".into());
        let error = listed(&store, "tree/", 8).await.unwrap_err();
        assert!(error.is::<Misordered>(), "{error:#}");
    }
}

/// List everything under `prefix` for a caller that has read the first
/// page itself, as `syq map` has when it checks a selector. Returns the
/// keys in the order they arrived.
async fn listed_from_a_first_page(
    store: &Memory,
    prefix: &str,
    concurrency: usize,
) -> Result<Vec<String>> {
    let first = store.page(prefix, false, None, None).await?;
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let mut keys = Vec::new();
    let listing = list_from(store, prefix, None, Some(first), concurrency, sender);
    let reading = async {
        while let Some(batch) = receiver.recv().await {
            keys.extend(batch.objects.into_iter().map(|object| object.key));
        }
    };
    let (result, ()) = tokio::join!(listing, reading);
    result?;
    Ok(keys)
}

#[tokio::test(start_paused = true)]
async fn a_first_page_the_caller_read_is_the_listings_own() {
    for keys in [tree(2, 12, 400), tree(1, 3, 100), tree(3, 6, 40)] {
        for concurrency in [1, 8, 32] {
            let store = Memory::new(keys.clone());
            let listed = listed_from_a_first_page(&store, "data/", concurrency)
                .await
                .unwrap();
            assert_eq!(listed, store.under("data/"), "{concurrency}");
            let calls = store.calls.borrow();
            // The first page is asked for once, by the caller, and the
            // listing goes on with its token.
            let firsts = calls
                .iter()
                .filter(|call| {
                    !call.delimiter && call.token.is_none() && call.start_after.is_none()
                })
                .count();
            assert_eq!(firsts, 1);
            if store.keys.len() > 1000 {
                assert!(
                    calls[1].token.is_some() || calls[1].delimiter,
                    "{:?}",
                    calls[1]
                );
                assert!(calls
                    .iter()
                    .any(|call| !call.delimiter && call.token.is_some()));
            } else {
                // A page that ended the prefix takes no further request.
                assert_eq!(calls.len(), 1);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_out_of_order_behind_the_callers_first_page_is_reported() {
    for divides in [true, false] {
        let mut keys: Vec<String> = (0..1500).map(|i| format!("tree/k{i:05}")).collect();
        keys.push("tree/z".into());
        let store = Memory::new(keys);
        store.divides.set(divides);
        // The page behind the first page's token begins with a key that
        // sorts before the first's. A listing that started after the first
        // page's last key would never be given it.
        *store.late.borrow_mut() = Some("tree/a".into());
        let error = listed_from_a_first_page(&store, "tree/", 8)
            .await
            .unwrap_err();
        assert!(error.is::<Misordered>(), "{error:#}");
    }
    // A first page that is itself out of order is reported before any
    // request.
    let store = Memory::new(["tree/a".to_owned(), "tree/b".to_owned()]);
    let mut first = store.page("tree/", false, None, None).await.unwrap();
    first.entries.reverse();
    let (sender, _receiver) = mpsc::channel(BATCHES);
    let error = list_from(&store, "tree/", None, Some(first), 8, sender)
        .await
        .unwrap_err();
    assert!(error.is::<Misordered>(), "{error:#}");
    assert_eq!(store.calls.borrow().len(), 1);
}

#[test]
fn a_key_out_of_order_past_the_end_of_a_range_is_reported() {
    let page = |keys: &[&str]| Page {
        entries: keys.iter().map(|key| entry((*key).to_owned())).collect(),
        prefixes: Vec::new(),
        next: None,
        complete: true,
    };
    // Two ranges, both being listed: up to `b/`, and after it.
    let divided = || {
        let mut walk = Walk::new("", None, 4);
        assert_eq!(walk.cut(0, "", vec!["b/".into()], 1, None), 1);
        walk.ranges[1].started = true;
        walk.in_flight = 1;
        (walk.ranges[0].id, walk)
    };
    // The first range's page goes past its end, which the second range
    // has: the range ends there, and hands over only its own keys.
    let (first, mut walk) = divided();
    walk.keys(first, page(&["a/1", "a/2", "b/1", "b/2"]))
        .unwrap();
    assert!(walk.ranges[0].finished);
    let keys: Vec<&str> = walk.ranges[0].buffered[0]
        .iter()
        .map(|object| object.key.as_str())
        .collect();
    assert_eq!(keys, ["a/1", "a/2"]);
    // A key of the first range after one of the second is out of order,
    // though the range was about to stop reading.
    for keys in [
        &["a/1", "b/1", "a/2"][..],
        &["a/1", "b/1", "b/2", "a/2", "b/3"],
        &["b/1", "a/1"],
        &["a/1", "b/2", "b/1"],
    ] {
        let (first, mut walk) = divided();
        let error = walk.keys(first, page(keys)).unwrap_err();
        assert!(error.is::<Misordered>(), "{keys:?}: {error:#}");
    }
}

#[tokio::test(start_paused = true)]
async fn children_out_of_order_are_reported() {
    struct Unsorted(Memory);
    impl Store for Unsorted {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            start_after: Option<&str>,
        ) -> Result<Page> {
            let mut page = self.0.page(prefix, delimiter, token, start_after).await?;
            page.prefixes.reverse();
            Ok(page)
        }
    }
    let store = Unsorted(Memory::new(tree(1, 30, 400)));
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let listing = list(&store, "data/", None, 8, sender);
    let reading = async { while receiver.recv().await.is_some() {} };
    let (result, ()) = tokio::join!(listing, reading);
    assert!(result.unwrap_err().is::<Misordered>());
}

#[tokio::test(start_paused = true)]
async fn refused_children_leave_the_listing_whole() {
    let store = Memory::new(tree(1, 30, 400));
    store.refuse_children.set(true);
    let (requests, _) = checked(&store, "data/", 32).await;
    // One refused request, and then one page after another.
    assert_eq!(requests, store.pages("data/") + 1);
    assert!(store
        .calls
        .borrow()
        .iter()
        .all(|call| call.start_after.is_none()));
}

#[tokio::test(start_paused = true)]
async fn a_failed_page_fails_the_listing() {
    for request in [1, 2, 9] {
        let store = Memory::new(tree(1, 30, 400));
        store.refuse_children.set(true);
        store.fail_at.set(request);
        let error = listed(&store, "data/", 8).await.unwrap_err();
        assert!(format!("{error:#}").contains("the store failed"));
    }
}

/// A store a task can list: [`Memory`] is not shared between threads.
struct Shared {
    keys: BTreeSet<String>,
    requests: std::sync::atomic::AtomicUsize,
    panic_at: usize,
    fail_at: usize,
}

impl Store for Shared {
    async fn page(
        &self,
        prefix: &str,
        _: bool,
        token: Option<&str>,
        _: Option<&str>,
    ) -> Result<Page> {
        let number = self
            .requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        assert!(number != self.panic_at, "the store panicked");
        anyhow::ensure!(number != self.fail_at, "the store failed");
        let after = token.unwrap_or_default().to_owned();
        let mut entries: Vec<Entry> = self
            .keys
            .range((Bound::Excluded(after), Bound::Unbounded))
            .filter(|key| key.starts_with(prefix))
            .take(3)
            .cloned()
            .map(entry)
            .collect();
        let next = (entries.len() == 3).then(|| entries.pop().unwrap().key);
        let next = next.map(|key| {
            // The token is the key before the one held back.
            entries.last().map_or(key, |entry| entry.key.clone())
        });
        Ok(Page {
            entries,
            prefixes: Vec::new(),
            complete: next.is_none(),
            next,
        })
    }
}

fn task(store: Shared) -> Listing {
    let (sender, receiver) = mpsc::channel(BATCHES);
    let task = tokio::spawn(async move { list(&store, "", None, 1, sender).await });
    Listing::from_task(receiver, task)
}

fn shared(panic_at: usize, fail_at: usize) -> Shared {
    Shared {
        keys: ["a", "b", "c", "d", "e"].map(String::from).into(),
        requests: Default::default(),
        panic_at,
        fail_at,
    }
}

#[tokio::test]
async fn a_listing_task_hands_over_its_keys_and_says_when_they_end() {
    let mut listing = task(shared(0, 0));
    let mut keys = Vec::new();
    assert_eq!(listing.peek().await.unwrap().unwrap().key, "a");
    assert_eq!(listing.remaining(), None);
    while let Some(object) = listing.next().await.unwrap() {
        keys.push(object.key);
        if keys.len() == 4 {
            // Once in hand, the last batch is known to be the last.
            assert_eq!(listing.remaining(), None);
            listing.peek().await.unwrap();
            assert_eq!(listing.remaining(), Some(1));
        }
    }
    assert_eq!(keys, ["a", "b", "c", "d", "e"]);
    assert_eq!(listing.remaining(), Some(0));
    assert!(listing.next().await.unwrap().is_none());

    let mut empty = task(Shared {
        keys: BTreeSet::new(),
        ..shared(0, 0)
    });
    assert!(empty.peek().await.unwrap().is_none());
    assert_eq!(empty.remaining(), Some(0));
}

#[tokio::test]
async fn a_listing_task_that_fails_or_panics_never_looks_finished() {
    for (panic_at, fail_at, message) in [
        (2, 0, "S3 listing stopped unexpectedly"),
        (0, 2, "the store failed"),
        (1, 0, "S3 listing stopped unexpectedly"),
        (0, 3, "the store failed"),
    ] {
        let mut listing = task(shared(panic_at, fail_at));
        let mut keys = Vec::new();
        let error = loop {
            match listing.next().await {
                Ok(Some(object)) => keys.push(object.key),
                Ok(None) => panic!("the listing ended after {keys:?}"),
                Err(error) => break error,
            }
        };
        assert!(format!("{error:#}").contains(message), "{error:#}");
        assert!(keys.len() < 5);
        assert_ne!(listing.remaining(), Some(0));
        // It stays failed, rather than ending.
        assert!(listing.next().await.is_err());
        assert!(listing.peek().await.is_err());
    }
}
