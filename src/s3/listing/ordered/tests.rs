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

/// The keys under `prefix` whose top-level names `owns` takes, after
/// `after` if given, in the order they arrived.
async fn owned(
    store: &Memory,
    prefix: &str,
    after: Option<&str>,
    concurrency: usize,
    owns: impl Fn(&str) -> bool + Sync,
) -> Result<Vec<String>> {
    store.peak.set(0);
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let mut keys = Vec::new();
    let mut last = false;
    let listing = list_owned(
        store,
        prefix,
        after.map(str::to_owned),
        concurrency,
        &owns,
        sender,
    );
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
    assert!(last, "the last batch was not marked");
    Ok(keys)
}

/// The top-level name of `key` under `prefix`.
fn name<'a>(prefix: &str, key: &'a str) -> &'a str {
    key[prefix.len()..].split('/').next().unwrap()
}

/// A share of the names, as a shard takes them.
fn share(index: usize, count: usize) -> impl Fn(&str) -> bool + Sync {
    move |name: &str| name.bytes().map(usize::from).sum::<usize>() % count == index
}

/// Directories of every size beside objects of their level, with names
/// that sort around the '/' of a directory.
fn mixed() -> Vec<String> {
    let mut keys = tree(1, 30, 60);
    keys.extend((0..1500).map(|f| format!("data/d005/sub/f{f:05}")));
    keys.extend((0..2500).map(|f| format!("data/root-{f:05}")));
    keys.extend(
        [
            "data/",
            "data/a",
            "data/a/",
            "data/a/child",
            "data/a/deep/er",
            "data/a.txt",
            "data/a0",
            "data/d004!",
            "data/d004",
            "data//slash",
            "other/x",
        ]
        .map(String::from),
    );
    keys
}

#[tokio::test(start_paused = true)]
async fn shards_hold_every_key_once_in_byte_order() {
    let store = Memory::new(mixed());
    let all = store.under("data/");
    for divides in [true, false] {
        store.divides.set(divides);
        for (count, concurrency) in [(1, 1), (2, 8), (3, 32), (8, 4)] {
            let mut together = Vec::new();
            for index in 0..count {
                let owns = share(index, count);
                let keys = owned(&store, "data/", None, concurrency, &owns)
                    .await
                    .unwrap();
                assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
                // A name and everything beneath it go together.
                let expected: Vec<&String> = all
                    .iter()
                    .filter(|key| owns(name("data/", key)))
                    .collect();
                assert!(keys.iter().eq(expected), "shard {index} of {count}");
                together.extend(keys);
            }
            together.sort();
            assert!(together == all, "{count} shards differ from the store");
        }
    }
    // A file, its directory marker and what lies beneath have one name.
    let owns = |name: &str| name == "a";
    assert_eq!(
        owned(&store, "data/", None, 8, owns).await.unwrap(),
        ["data/a", "data/a/", "data/a/child", "data/a/deep/er"]
    );
    // A prefix that holds nothing, and one whose names are all another's.
    assert!(owned(&store, "none/", None, 8, |_| true)
        .await
        .unwrap()
        .is_empty());
    assert!(owned(&store, "data/", None, 8, |_| false)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_shard_lists_only_the_subdirectories_it_owns() {
    let store = Memory::new(mixed());
    let owns = share(1, 4);
    store.calls.borrow_mut().clear();
    let keys = owned(&store, "data/", None, 8, &owns).await.unwrap();
    assert!(!keys.is_empty());
    let calls = store.calls.borrow();
    let mut pages = 0;
    for call in calls.iter() {
        if call.prefix == "data/" {
            // The prefix's own level: with a delimiter, from its start.
            assert!(call.delimiter && call.start_after.is_none());
            pages += 1;
        } else {
            let directory = name("data/", &call.prefix);
            assert!(owns(directory), "listed {:?}", call.prefix);
        }
    }
    // One page for every thousand names of the level, however many keys
    // lie beneath them.
    let names: BTreeSet<&str> = store
        .keys
        .iter()
        .filter(|key| key.starts_with("data/"))
        .map(|key| name("data/", key))
        .collect();
    assert_eq!(pages, (names.len() + 1).div_ceil(1000));
    // And about one request for each subdirectory owned: none here is long.
    let owned_directories = names.iter().filter(|name| owns(name)).count();
    assert!(calls.len() <= pages + owned_directories + 4, "{}", calls.len());
}

#[tokio::test(start_paused = true)]
async fn a_shard_after_a_key_goes_on_inside_its_subdirectory() {
    let store = Memory::new(mixed());
    for divides in [true, false] {
        store.divides.set(divides);
        for (index, count) in [(0, 1), (0, 3), (2, 3)] {
            let owns = share(index, count);
            let all = owned(&store, "data/", None, 8, &owns).await.unwrap();
            // After keys of every kind: an object of the level, a marker,
            // keys in the middle and at the end of a subdirectory, and one
            // deep inside.
            let mut places: Vec<usize> = (0..all.len()).step_by(all.len() / 23 + 1).collect();
            places.extend(all.iter().enumerate().filter_map(|(at, key)| {
                (key.ends_with('/') || key.contains("/sub/f00700") || key.ends_with("f00000"))
                    .then_some(at)
            }));
            places.push(all.len() - 1);
            for at in places {
                store.calls.borrow_mut().clear();
                let after = all[at].as_str();
                let keys = owned(&store, "data/", Some(after), 8, &owns)
                    .await
                    .unwrap();
                assert!(keys == all[at + 1..], "after {after:?}");
                // Nothing before the key's own subdirectory is listed.
                for call in store.calls.borrow().iter().filter(|call| !call.delimiter) {
                    assert!(
                        after.starts_with(&call.prefix) || call.prefix.as_str() > after,
                        "listed {:?} after {after:?}",
                        call.prefix
                    );
                }
            }
        }
    }
    // A key that sorts between two names, held by neither.
    let all = owned(&store, "data/", None, 8, |_| true).await.unwrap();
    let keys = owned(&store, "data/", Some("data/d004/zzz"), 8, |_| true)
        .await
        .unwrap();
    let rest: Vec<&String> = all
        .iter()
        .filter(|key| key.as_str() > "data/d004/zzz")
        .collect();
    assert!(keys.iter().eq(rest));
}

#[tokio::test(start_paused = true)]
async fn a_shard_of_a_flat_prefix_pages_through_it_once() {
    let store = Memory::new((0..5000).map(|f| format!("flat/f{f:05}")));
    let mut together = 0;
    for index in 0..4 {
        store.calls.borrow_mut().clear();
        let keys = owned(&store, "flat/", None, 16, share(index, 4))
            .await
            .unwrap();
        assert!((1000..1500).contains(&keys.len()), "{}", keys.len());
        together += keys.len();
        assert_eq!(store.calls.borrow().len(), 5);
    }
    assert_eq!(together, 5000);
}

#[tokio::test(start_paused = true)]
async fn a_slow_consumer_bounds_the_subdirectories_listed_ahead() {
    let store = Memory::new((0..400).map(|d| format!("data/d{d:03}/f")));
    let (sender, mut receiver) = mpsc::channel(BATCHES);
    let listing = list_owned(&store, "data/", None, 32, &|_: &str| true, sender);
    tokio::pin!(listing);
    // Nothing is taken: the listing stops with a few subdirectories held.
    assert!(
        tokio::time::timeout(Duration::from_secs(60), &mut listing)
            .await
            .is_err()
    );
    let ahead = store.calls.borrow().len();
    assert!(ahead <= 1 + SUBTREES + BATCHES + 1, "{ahead} requests");
    // And goes on as its keys are taken.
    let reading = async {
        let mut keys = 0;
        while let Some(batch) = receiver.recv().await {
            keys += batch.objects.len();
        }
        keys
    };
    let (result, keys) = tokio::join!(listing, reading);
    result.unwrap();
    assert_eq!(keys, 400);
    assert_eq!(store.calls.borrow().len(), 401);
}

#[tokio::test(start_paused = true)]
async fn a_shard_fails_when_a_subdirectory_does() {
    // A key out of order behind a token, deep in a subdirectory.
    let mut keys: Vec<String> = (0..2500).map(|f| format!("data/big/f{f:05}")).collect();
    keys.push("data/a".into());
    keys.push("data/z/f".into());
    let store = Memory::new(keys.clone());
    store.divides.set(false);
    *store.late.borrow_mut() = Some("data/big/f00000".into());
    let error = owned(&store, "data/", None, 8, |_| true).await.unwrap_err();
    assert!(error.is::<Misordered>(), "{error:#}");
    // A request that fails, at the prefix's level or beneath it.
    for fail_at in 1..=5 {
        let store = Memory::new(keys.clone());
        store.fail_at.set(fail_at);
        let error = owned(&store, "data/", None, 8, |_| true).await.unwrap_err();
        assert!(format!("{error:#}").contains("the store failed"), "{error:#}");
    }
}
