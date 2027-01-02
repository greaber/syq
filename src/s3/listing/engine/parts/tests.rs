//! The listing in parts, through stores that divide (`Store::divides`).
use super::*;
use crate::s3::listing::engine;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    ops::Bound,
    time::Duration,
};

struct Memory {
    keys: BTreeSet<String>,
    calls: RefCell<Vec<(String, bool)>>,
    /// Listings of keys that were read to their last page.
    ended: RefCell<BTreeSet<String>>,
    active: Cell<usize>,
    peak: Cell<usize>,
    /// Milliseconds a page of keys takes; a page of children takes one.
    key_delay: Cell<u64>,
    /// Unless this is 0, pages take from one to thirty instead, at random, and some
    /// have no keys.
    random: Cell<u64>,
    /// Whether the store is taken to list in byte order (`Store::divides`).
    divides: Cell<bool>,
    /// Make Tigris's mistake: after a page of children that ends with the
    /// common prefix `P/`, start the next page past the key `P0`.
    skips: Cell<bool>,
}
impl Memory {
    fn new(keys: impl IntoIterator<Item = String>) -> Self {
        Self {
            keys: keys.into_iter().collect(),
            calls: RefCell::default(),
            ended: RefCell::default(),
            active: Cell::new(0),
            peak: Cell::new(0),
            key_delay: Cell::new(1),
            random: Cell::new(0),
            divides: Cell::new(true),
            skips: Cell::new(false),
        }
    }
    /// The requests a listing of everything under `prefix` makes one page
    /// after another.
    fn pages(&self, prefix: &str) -> usize {
        let keys = self.keys.iter().filter(|key| key.starts_with(prefix));
        keys.count().div_ceil(1000).max(1)
    }
    /// The prefixes whose keys were listed, and those among them whose
    /// listing stopped before its last page.
    fn listings(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        let calls = self.calls.borrow();
        let listed: BTreeSet<_> = calls
            .iter()
            .filter(|(_, delimiter)| !delimiter)
            .map(|(prefix, _)| prefix.clone())
            .collect();
        let cut = listed.difference(&self.ended.borrow()).cloned().collect();
        (listed, cut)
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
        _: Option<&str>,
    ) -> Result<Page> {
        self.calls.borrow_mut().push((prefix.into(), delimiter));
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
        let delay = match (random(&self.random), delimiter) {
            (Some(random), _) => 1 + random % 30,
            (None, true) => 1,
            (None, false) => self.key_delay.get(),
        };
        tokio::time::sleep(Duration::from_millis(delay)).await;
        drop(active);
        // A token names its query and where the next page starts: after a
        // key, or at the first key past a directory.
        let marker = format!("{}:{prefix}:", u8::from(delimiter));
        let mut cursor = match token {
            Some(token) => {
                let position = token
                    .trim_start_matches('e')
                    .strip_prefix(&marker)
                    .expect("token must stay with its original query");
                match position.split_at(1) {
                    ("+", at) => Bound::Included(at.to_owned()),
                    (_, after) => Bound::Excluded(after.to_owned()),
                }
            }
            None => Bound::Included(prefix.to_owned()),
        };
        let mut page = Page::default();
        if !delimiter && random(&self.random).is_some_and(|random| random % 3 == 0) {
            // A service can answer without keys although more follow. The next page
            // starts at the same place, but has another token.
            let start = format!("{marker}+{prefix}");
            page.next = Some(format!("e{}", token.unwrap_or(&start)));
            return Ok(page);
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
                    Bound::Included(at) if self.skips.get() => format!("{marker}-{at}"),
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
                page.entries.push(Entry {
                    // Directory markers are empty.
                    size: u64::from(!key.ends_with('/')),
                    key: key.clone(),
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    metageneration: None,
                });
                cursor = Bound::Excluded(key.clone());
            }
        }
        page.complete = page.next.is_none();
        if page.next.is_none() && !delimiter {
            self.ended.borrow_mut().insert(prefix.to_owned());
        }
        Ok(page)
    }
}

/// The next of a sequence of random numbers, unless its `state` is 0.
fn random(state: &Cell<u64>) -> Option<u64> {
    let mut next = state.get();
    next ^= next << 13;
    next ^= next >> 7;
    next ^= next << 17;
    state.set(next);
    (next != 0).then_some(next)
}

/// List everything under `prefix`, checking the keys against the store.
/// Returns the requests made and the round trips the listing took.
async fn walked(
    store: &Memory,
    prefix: &str,
    concurrency: usize,
    prune: Option<&engine::Prune<'_>>,
) -> (usize, u128) {
    let before = store.calls.borrow().len();
    store.peak.set(0);
    let started = tokio::time::Instant::now();
    let mut keys = Vec::new();
    engine::enumerate_prefix(store, prefix, concurrency, prune, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    let elapsed = started.elapsed().as_millis();
    keys.sort();
    let expected: Vec<_> = store
        .keys
        .iter()
        .filter(|key| key.starts_with(prefix))
        .cloned()
        .collect();
    assert!(
        keys == expected,
        "listing of {prefix:?} differs from the store"
    );
    assert!(store.peak.get() <= concurrency);
    (store.calls.borrow().len() - before, elapsed)
}

async fn listed(store: &Memory, input: &str, concurrency: usize) -> Vec<String> {
    let pattern = Pattern::parse(&format!("s3://bucket/{input}")).unwrap();
    let mut keys = Vec::new();
    engine::enumerate(store, &pattern, concurrency, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    let unique: BTreeSet<_> = keys.iter().collect();
    assert_eq!(unique.len(), keys.len(), "duplicate keys for {input}");
    keys.sort();
    keys
}

#[tokio::test]
async fn optimized_enumeration_equals_full_key_filter() {
    let mut keys: Vec<_> = (0..8)
        .flat_map(|d| (0..180).map(move |i| format!("logs/day{d}/file{i:03}")))
        .collect();
    keys.extend(
        [
            "logs",
            "logs/",
            "logs/file",
            "logs//file",
            "logs/day0/",
            "logs/day0/nested/file",
            "logs-old/a",
            "a/b",
            "ab",
            "a%2Fb",
            "[a]",
            "é/文",
            "logs/a\nb",
        ]
        .map(String::from),
    );
    let store = Memory::new(keys);
    for input in [
        "logs",
        "logs/",
        "logs/*",
        "logs/**",
        "logs/**/file",
        "logs**",
        "logs/day?/*",
        "logs/day*/**file*",
        "logs/d*y?/file0?0",
        "**",
        "*",
        "a**b",
        "é/?",
        "a%2Fb",
        "[a]",
        "missing/**",
    ] {
        let pattern = Pattern::parse(&format!("s3://bucket/{input}")).unwrap();
        let expected: Vec<_> = store
            .keys
            .iter()
            .filter(|key| pattern.matches(key))
            .cloned()
            .collect();
        for concurrency in [1, 4] {
            assert_eq!(
                listed(&store, input, concurrency).await,
                expected,
                "{input}"
            );
        }
    }
    assert!(store.peak.get() > 1);
    assert!(store.peak.get() <= 4);
}

#[tokio::test]
async fn selective_patterns_push_literals_into_requests() {
    let store =
        Memory::new((0..8).flat_map(|d| (0..2).map(move |t| format!("logs/day{d}/type{t}/file"))));
    let keys = listed(&store, "logs/day*/type0/*", 4).await;
    assert_eq!(keys.len(), 8);
    let calls = store.calls.borrow();
    assert_eq!(calls.len(), 9);
    assert_eq!(calls[0], ("logs/day".into(), true));
    assert!(calls[1..]
        .iter()
        .all(|(prefix, _)| prefix.ends_with("/type0/")));
}

#[tokio::test]
async fn flat_wide_and_deep_fallbacks_preserve_pagination() {
    for keys in [
        (0..2100)
            .map(|i| format!("flat/file{i:04}"))
            .collect::<Vec<_>>(),
        (0..1100).map(|i| format!("wide/dir{i:04}/file")).collect(),
        (0..2100)
            .map(|i| format!("deep/a/b/c/d/e/f/file{i:04}"))
            .collect(),
    ] {
        let store = Memory::new(keys);
        assert_eq!(listed(&store, "**", 4).await.len(), store.keys.len());
        assert!(
            store.calls.borrow().len() <= 15,
            "discovery must stop on deep or unhelpful trees"
        );
    }
    let store = Memory::new((0..1100).map(|i| format!("wide/dir{i:04}/file")));
    assert_eq!(listed(&store, "wide/*/file", 4).await.len(), 1100);
}

#[tokio::test]
async fn partial_listing_and_output_failures_propagate() {
    struct Fault;
    impl Store for Fault {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            _: &str,
            _: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            anyhow::ensure!(token.is_none(), "injected page failure");
            Ok(Page {
                entries: vec![Entry {
                    key: "a".into(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    metageneration: None,
                }],
                next: Some("next".into()),
                ..Page::default()
            })
        }
    }
    let pattern = Pattern::parse("s3://bucket/**").unwrap();
    let mut emitted = 0;
    let error = engine::enumerate(&Fault, &pattern, 1, |_| {
        emitted += 1;
        Ok(())
    })
    .await
    .unwrap_err();
    assert_eq!(emitted, 1);
    assert!(error.to_string().contains("injected page failure"));
    let error = engine::enumerate(&Fault, &pattern, 1, |_| {
        anyhow::bail!("injected output failure")
    })
    .await
    .unwrap_err();
    assert!(error.to_string().contains("injected output failure"));
}

#[tokio::test]
async fn malformed_pages_fail() {
    struct Bad(bool);
    impl Store for Bad {
        fn divides(&self) -> bool {
            true
        }
        async fn page(&self, _: &str, _: bool, _: Option<&str>, _: Option<&str>) -> Result<Page> {
            Ok(if self.0 {
                Page {
                    next: Some(String::new()),
                    ..Page::default()
                }
            } else {
                Page {
                    entries: vec![Entry {
                        key: "outside".into(),
                        size: 1,
                        last_modified: None,
                        etag: None,
                        storage_class: None,
                        metageneration: None,
                    }],
                    ..Page::default()
                }
            })
        }
    }
    let pattern = Pattern::parse("s3://bucket/prefix/**").unwrap();
    for bad in [Bad(false), Bad(true)] {
        assert!(engine::enumerate(&bad, &pattern, 1, |_| Ok(()))
            .await
            .is_err());
    }
}

#[tokio::test]
async fn literal_prefix_enumeration_preserves_metacharacters_and_overlap() {
    let prefix = "literal*?**[x]/";
    let mut keys: Vec<_> = (0..8)
        .flat_map(|d| (0..1200).map(move |i| format!("{prefix}day{d}/file{i:03}")))
        .collect();
    keys.extend([
        prefix.to_owned(),
        format!("{prefix}day0"),
        format!("{prefix}day0/"),
        "literal-other/file".into(),
        "literal*?**[x]-other/file".into(),
    ]);
    let store = Memory::new(keys);
    let expected: Vec<_> = store
        .keys
        .iter()
        .filter(|key| key.starts_with(prefix))
        .cloned()
        .collect();
    for concurrency in [1, 4] {
        let mut actual = Vec::new();
        engine::enumerate_prefix(&store, prefix, concurrency, None, |entry| {
            actual.push(entry.key);
            Ok(())
        })
        .await
        .unwrap();
        actual.sort();
        assert_eq!(actual, expected);
    }
    assert!(store.peak.get() > 1);
    assert!(store.peak.get() <= 4);
}

#[tokio::test]
async fn nested_probes_respect_the_actual_request_limit() {
    let store = Memory::new((0..4).flat_map(|a| {
        (0..2).flat_map(move |b| (0..2000).map(move |i| format!("tree/{a}/{b}/file{i:04}")))
    }));
    assert_eq!(listed(&store, "tree/**", 2).await.len(), 16000);
    assert_eq!(store.peak.get(), 2);
}

#[tokio::test]
async fn unordered_stores_do_not_apply_exact_key_shortcut() {
    struct Unordered;
    impl Store for Unordered {
        fn divides(&self) -> bool {
            true
        }
        fn ordered(&self) -> bool {
            false
        }
        async fn page(
            &self,
            _: &str,
            _: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            Ok(Page {
                entries: vec![Entry {
                    key: if token.is_none() {
                        "exact-other"
                    } else {
                        "exact"
                    }
                    .into(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    metageneration: None,
                }],
                next: token.is_none().then(|| "next".into()),
                ..Page::default()
            })
        }
    }
    let mut keys = Vec::new();
    engine::enumerate(
        &Unordered,
        &Pattern::parse("s3://bucket/exact").unwrap(),
        32,
        |entry| {
            keys.push(entry.key);
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(keys, ["exact"]);
}

#[tokio::test]
async fn directory_markers_do_not_stop_pruning_an_ignored_first_page() {
    let ignored = |key: &str, _directory: bool| {
        ["tree/d3/", "tree/a/d3/"]
            .into_iter()
            .find(|dir| key.starts_with(dir))
            .map(|dir| dir.len() - 1)
    };
    // The listed prefix's own marker, and a kept directory's marker, sort
    // before the ignored objects that fill the rest of the first page.
    for (marker, ignored_dir, kept, calls) in [
        (
            "tree/",
            "tree/d3/",
            ["tree/d4/a", "tree/top"],
            &[("tree/", false), ("tree/", true), ("tree/d4/", false)][..],
        ),
        (
            "tree/a/",
            "tree/a/d3/",
            ["tree/a/top", "tree/a/z/b"],
            &[
                ("tree/", false),
                ("tree/", true),
                ("tree/a/", true),
                ("tree/a/z/", false),
            ][..],
        ),
    ] {
        let store = Memory::new(
            (0..5000)
                .map(|i| format!("{ignored_dir}file{i:04}"))
                .chain([marker.to_owned()])
                .chain(kept.map(str::to_owned)),
        );
        let prune = engine::Prune {
            subtree: &ignored,
            probes: 4.into(),
        };
        let mut keys = Vec::new();
        let pruned = engine::enumerate_prefix(&store, "tree/", 8, Some(&prune), |entry| {
            keys.push(entry.key);
            Ok(())
        })
        .await
        .unwrap();
        keys.sort();
        let mut expected = vec![marker.to_owned()];
        expected.extend(kept.map(str::to_owned));
        assert_eq!(keys, expected);
        assert_eq!(pruned, [ignored_dir]);
        assert_eq!(
            *store.calls.borrow(),
            calls
                .iter()
                .map(|(prefix, delimiter)| (prefix.to_string(), *delimiter))
                .collect::<Vec<_>>()
        );
    }
}

fn tree(directories: usize, keys: usize) -> impl Iterator<Item = String> {
    (0..directories).flat_map(move |d| (0..keys).map(move |i| format!("t/d{d:04}/f{i:05}")))
}

/// The most requests a listing of `pages` sequential pages may make.
fn allowance(pages: usize) -> usize {
    pages + 2 + pages / 4
}

#[tokio::test(start_paused = true)]
async fn wide_and_deep_trees_list_in_parts_within_the_request_allowance() {
    let deep = (0..243usize).flat_map(|leaf| {
        let path: Vec<_> = (0..5)
            .rev()
            .map(|level| format!("n{}", (leaf / 3usize.pow(level)) % 3))
            .collect();
        let path = format!("t/a/b/c/d/{}", path.join("/"));
        (0..600).map(move |i| format!("{path}/f{i:03}"))
    });
    let partitioned = (0..3).flat_map(|year| {
        (0..12).flat_map(move |month| {
            (0..30).flat_map(move |day| {
                (0..200).map(move |i| format!("t/y={year}/m={month:02}/d={day:02}/part-{i:03}"))
            })
        })
    });
    // name, keys, the least factor by which round trips must fall
    let shapes: Vec<(&str, Vec<String>, usize)> = vec![
        ("few large directories", tree(8, 40_000).collect(), 5),
        ("a thousand shards", tree(1000, 300).collect(), 8),
        (
            "twenty thousand directories",
            tree(20_000, 100).collect(),
            8,
        ),
        ("date partitions", partitioned.collect(), 4),
        ("deep and narrow", deep.collect(), 2),
    ];
    for (name, keys, faster) in shapes {
        let store = Memory::new(keys);
        let pages = store.pages("t/");
        let (requests, trips) = walked(&store, "t/", 32, None).await;
        assert!(
            requests <= allowance(pages),
            "{name}: {requests} requests for {pages} pages"
        );
        assert!(
            trips as usize * faster <= pages,
            "{name}: {trips} round trips for {pages} pages"
        );
        // Every listing runs to its end, except those that handed part of
        // their keys to a listing of a longer prefix.
        let (listed, cut) = store.listings();
        for prefix in &cut {
            assert!(
                listed
                    .iter()
                    .any(|part| part.len() > prefix.len() && part.starts_with(prefix)),
                "{name}: the listing of {prefix:?} was cut short for nothing"
            );
        }
        // Without concurrency the listing is the sequential one.
        let (requests, _) = walked(&store, "t/", 1, None).await;
        assert_eq!(requests, pages, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn small_sparse_and_flat_trees_cost_at_most_two_more_requests() {
    // name, keys, the most requests beyond the sequential pages
    let shapes: Vec<(&str, Vec<String>, usize)> = vec![
        ("one page", tree(5, 10).collect(), 0),
        ("two sparse pages", tree(256, 4).collect(), 0),
        ("eleven sparse pages", tree(256, 40).collect(), 2),
        ("two dense pages", tree(1, 1001).collect(), 1),
        ("three sparse pages", tree(30, 90).collect(), 0),
        // One more request when the children of `t/` arrive before the
        // second page, which then asks for those of `t/d0000/`.
        ("three pages in one directory", tree(1, 2500).collect(), 2),
        ("four pages in two directories", tree(2, 1700).collect(), 1),
        ("one flat directory", tree(1, 30_000).collect(), 2),
        ("two keys a directory", tree(30_000, 2).collect(), 2),
        (
            "a dense directory before sparse ones",
            tree(1, 2001)
                .chain((0..200).map(|d| format!("t/z{d:03}/only")))
                .collect(),
            2,
        ),
        (
            "seven dense directories before a thousand sparse ones",
            tree(7, 300)
                .chain((0..993).map(|d| format!("t/z{d:03}/only")))
                .collect(),
            2,
        ),
    ];
    for (name, keys, extra) in shapes {
        let store = Memory::new(keys);
        let pages = store.pages("t/");
        let (requests, _) = walked(&store, "t/", 32, None).await;
        assert!(
            requests <= pages + extra,
            "{name}: {requests} requests for {pages} pages"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn dense_directories_under_a_narrow_prefix_are_listed_at_once() {
    // Two dense directories within three pages and at most 64 children:
    // unfiltered listings give every remaining child a listing of its own.
    let store = Memory::new(tree(64, 400));
    let (requests, trips) = walked(&store, "t/", 32, None).await;
    assert!(requests <= 63, "{requests} requests");
    assert!(trips <= 5, "{trips} round trips");
    assert!(store.peak.get() > 16);
    // The directories the first pages covered are not listed again.
    let (listed, _) = store.listings();
    for d in 0..4 {
        assert!(!listed.contains(&format!("t/d{d:04}/")));
    }
    // A third page finds the second dense directory.
    let store = Memory::new(tree(8, 2000));
    let (requests, trips) = walked(&store, "t/", 32, None).await;
    assert!(requests <= allowance(16) + 6, "{requests} requests");
    assert!(trips <= 6, "{trips} round trips");
    // Filtered listings keep to the allowance: sparse siblings of two dense
    // directories would cost a request each.
    let keys = || tree(2, 1500).chain((2..64).map(|d| format!("t/e{d:02}/file")));
    let kept = |_: &str, _: bool| None;
    let prune = engine::Prune {
        subtree: &kept,
        probes: 4.into(),
    };
    let store = Memory::new(keys());
    let (requests, _) = walked(&store, "t/", 32, Some(&prune)).await;
    assert!(requests <= 4 + 2, "{requests} requests");
    let store = Memory::new(keys());
    let (requests, _) = walked(&store, "t/", 32, None).await;
    assert!(requests <= 4 + 2 + 62, "{requests} requests");
}

#[tokio::test(start_paused = true)]
async fn objects_beside_directories_are_reported_once() {
    // Objects of the listed directory sort among, and after, the children
    // that parts take over, and some share a child's name or its start.
    let keys = tree(40, 1500)
        .chain(
            [
                "t/",
                "t/d0003",
                "t/d0003.txt",
                "t/d0005/",
                "t/d001",
                "t/d002-notes",
                "t/d0039/",
                "t/d0039x",
                "t/d1",
                "t/zz",
                "t/é/文",
                "t/é文",
                "t-other/file",
            ]
            .map(String::from),
        )
        .chain((0..1500).map(|i| format!("t/e é/sp +%{i:04}")))
        .chain((0..1500).map(|i| format!("t/e é文/{i:04}")));
    let store = Memory::new(keys);
    for concurrency in [2, 32] {
        // Forty children, the first of them dense: each gets its own listing.
        let (requests, _) = walked(&store, "t/", concurrency, None).await;
        assert!(requests <= allowance(store.pages("t/")) + 40);
        assert!(store.listings().0.len() > 4, "the tree was listed in parts");
    }
    // A pattern's recursive part can start in the middle of a name.
    let expected: Vec<_> = store
        .keys
        .iter()
        .filter(|key| key.starts_with("t/d00"))
        .cloned()
        .collect();
    assert_eq!(listed(&store, "t/d00**", 32).await, expected);
}

#[tokio::test]
async fn parts_take_the_shortest_prefix_the_listing_has_not_passed() {
    for (inside, name, expected) in [
        ("t/s0006/", "t/s0999/", "t/s09"),
        ("t/s0006/", "t/s0007/", "t/s0007"),
        ("t/s0006/", "t/x/", "t/x"),
        ("t/a", "t/a/", "t/a/"),
        ("t/a/", "t/ab/", "t/ab"),
        ("t/file", "t/zebra/", "t/z"),
        ("t/é/", "t/ê/", "t/ê"),
        ("t/é/", "t/é文/", "t/é文"),
    ] {
        assert_eq!(block(inside, name), expected, "{inside} {name}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_children_listing_that_misses_a_directory_ahead_loses_nothing() {
    struct Incomplete(Memory);
    impl Store for Incomplete {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            let mut page = self.0.page(prefix, delimiter, token, None).await?;
            if delimiter {
                page.prefixes.retain(|prefix| prefix != "t/d0001/");
            }
            Ok(page)
        }
    }
    // The listing has yet to reach the directory when it hands the later
    // ones over, and stops only where the first of those begins.
    let store = Incomplete(Memory::new(tree(8, 2000)));
    let mut keys = Vec::new();
    engine::enumerate_prefix(&store, "t/", 32, None, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 16000);
    assert_eq!(keys.into_iter().collect::<BTreeSet<_>>(), store.0.keys);
    assert!(
        store.0.listings().0.len() > 1,
        "the tree was listed in parts"
    );
}

#[tokio::test(start_paused = true)]
async fn keys_out_of_order_stop_a_listing_in_parts() {
    /// Returns the keys of each page of `t/` in reverse from the given page on.
    struct Reversed {
        inner: Memory,
        from: usize,
        pages: Cell<usize>,
    }
    impl Store for Reversed {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            let mut page = self.inner.page(prefix, delimiter, token, None).await?;
            if prefix == "t/" && !delimiter {
                self.pages.set(self.pages.get() + 1);
                if self.pages.get() >= self.from {
                    page.entries.reverse();
                }
            }
            Ok(page)
        }
    }
    let list = |from, concurrency| async move {
        let store = Reversed {
            inner: Memory::new(tree(100, 300)),
            from,
            pages: Cell::new(0),
        };
        let mut keys = BTreeSet::new();
        let outcome = engine::enumerate_prefix(&store, "t/", concurrency, None, |entry| {
            assert!(keys.insert(entry.key));
            Ok(())
        })
        .await;
        (
            outcome,
            keys == store.inner.keys,
            store.inner.listings().0.len(),
        )
    };
    // Out of order from the start: the listing is never divided.
    let (outcome, complete, listings) = list(1, 32).await;
    assert!(outcome.is_ok() && complete);
    assert_eq!(listings, 1);
    // Out of order once parts were handed over: where to stop is unknown.
    let (outcome, _, listings) = list(4, 32).await;
    assert!(outcome.unwrap_err().is::<engine::Unordered>());
    assert!(listings > 1);
    // One request at a time relies on no order.
    let (outcome, complete, listings) = list(4, 1).await;
    assert!(outcome.is_ok() && complete);
    assert_eq!(listings, 1);
}

#[tokio::test(start_paused = true)]
async fn stores_without_key_order_are_listed_whole() {
    struct Unordered(Memory);
    impl Store for Unordered {
        fn divides(&self) -> bool {
            true
        }
        fn ordered(&self) -> bool {
            false
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            self.0.page(prefix, delimiter, token, None).await
        }
    }
    let store = Unordered(Memory::new(tree(100, 300)));
    let mut keys = 0;
    engine::enumerate_prefix(&store, "t/", 32, None, |_| {
        keys += 1;
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys, 30_000);
    // Nor is it listed by directory: a directory bucket takes only prefixes
    // that end in a slash, and it has more directories than listings start
    // at once.
    let calls = store.0.calls.borrow();
    assert!(calls.iter().all(|(prefix, _)| prefix == "t/"));
    assert_eq!(calls.iter().filter(|(_, delimiter)| !delimiter).count(), 30);
}

#[tokio::test(start_paused = true)]
async fn filtered_listings_leave_out_pruned_directories_at_the_end() {
    let ignored = |key: &str, _directory: bool| {
        ["t/d0003/", "t/d0006/", "t/d0007/"]
            .into_iter()
            .find(|directory| key.starts_with(directory))
            .map(|directory| directory.len() - 1)
    };
    let prune = engine::Prune {
        subtree: &ignored,
        probes: 4.into(),
    };
    let store = Memory::new(tree(8, 5000).chain(["t/d0007.txt".to_owned(), "t/zz".to_owned()]));
    let mut keys = Vec::new();
    let mut pruned = engine::enumerate_prefix(&store, "t/", 32, Some(&prune), |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    pruned.sort();
    // The last directories are never listed. The one in the middle is left
    // out once everything after it has a listing of its own.
    assert_eq!(pruned, ["t/d0003/", "t/d0006/", "t/d0007/"]);
    keys.sort();
    let expected: Vec<_> = store
        .keys
        .iter()
        .filter(|key| ignored(key, false).is_none())
        .cloned()
        .collect();
    assert!(keys == expected);
    assert!(store.calls.borrow().len() <= allowance(25));
}

#[tokio::test(start_paused = true)]
async fn a_part_never_covers_a_pruned_directory_that_starts_like_it() {
    // `t/build/` is left out; the part for the directories before it must
    // not be `t/b`, which would list it whole.
    let ignored = |key: &str, _directory: bool| key.starts_with("t/build/").then_some(7);
    let prune = engine::Prune {
        subtree: &ignored,
        probes: 4.into(),
    };
    let keys = (0..12_000)
        .map(|i| format!("t/a/f{i:05}"))
        .chain((0..3).flat_map(|d| (0..300).map(move |i| format!("t/b{d:02}/f{i:03}"))))
        .chain((0..20_000).map(|i| format!("t/build/f{i:05}")));
    let store = Memory::new(keys);
    let mut keys = Vec::new();
    let pruned = engine::enumerate_prefix(&store, "t/", 32, Some(&prune), |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(pruned, ["t/build/"]);
    assert!(keys.iter().all(|key| !key.starts_with("t/build/")));
    assert_eq!(keys.len(), 12_900);
    assert!(store.calls.borrow().len() <= allowance(13));
}

#[tokio::test(start_paused = true)]
async fn a_two_page_listing_never_bursts_whichever_reply_comes_first() {
    // Two dense directories and 62 others of one key: two pages.
    let keys: Vec<_> = tree(2, 500)
        .chain((2..64).map(|d| format!("t/e{d:02}/file")))
        .collect();
    for key_delay in [1, 5] {
        let store = Memory::new(keys.clone());
        store.key_delay.set(key_delay);
        let (requests, _) = walked(&store, "t/", 32, None).await;
        // A page, then the children and the second page together, and when
        // the children come first, one part for the directories after the
        // dense ones; not a listing for each of the 62.
        assert!(
            requests <= 4,
            "{requests} requests, pages taking {key_delay} ms"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn keys_out_of_order_in_any_part_fail_a_divided_listing() {
    /// Returns the keys of every listing but the first in reverse.
    struct Reversed(Memory);
    impl Store for Reversed {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            let mut page = self.0.page(prefix, delimiter, token, None).await?;
            if prefix != "t/" && !delimiter {
                page.entries.reverse();
            }
            Ok(page)
        }
    }
    let store = Reversed(Memory::new(tree(100, 300)));
    let outcome = engine::enumerate_prefix(&store, "t/", 32, None, |_| Ok(())).await;
    // The first listing stopped where it handed keys over, so a part out of
    // order may hide keys the first listing would have reached.
    assert!(outcome.unwrap_err().is::<engine::Unordered>());
}

#[tokio::test(start_paused = true)]
async fn a_refused_request_for_children_leaves_the_listing_whole() {
    /// Refuses every request with a delimiter.
    struct Refusing(Memory);
    impl Store for Refusing {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            let page = self.0.page(prefix, delimiter, token, None).await?;
            anyhow::ensure!(!delimiter, "access denied");
            Ok(page)
        }
    }
    let flat = (0..3001).map(|i| format!("t/f{i:04}"));
    for keys in [flat.collect::<Vec<_>>(), tree(100, 300).collect()] {
        let store = Refusing(Memory::new(keys));
        let mut listed = BTreeSet::new();
        engine::enumerate_prefix(&store, "t/", 32, None, |entry| {
            assert!(listed.insert(entry.key));
            Ok(())
        })
        .await
        .unwrap();
        assert!(listed == store.0.keys);
        let calls = store.0.calls.borrow();
        assert!(calls.iter().filter(|(_, delimiter)| *delimiter).count() <= 1);
        assert_eq!(
            calls.iter().filter(|(_, delimiter)| !delimiter).count(),
            store.0.pages("t/")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn objects_out_of_order_beside_children_stop_dividing() {
    /// Returns the objects of every children page in reverse.
    struct Reversed(Memory);
    impl Store for Reversed {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            let mut page = self.0.page(prefix, delimiter, token, None).await?;
            if delimiter {
                page.entries.reverse();
            }
            Ok(page)
        }
    }
    let keys = tree(100, 300).chain(["t/a.txt".to_owned(), "t/b.txt".to_owned()]);
    let store = Reversed(Memory::new(keys));
    let mut listed = BTreeSet::new();
    engine::enumerate_prefix(&store, "t/", 32, None, |entry| {
        assert!(listed.insert(entry.key));
        Ok(())
    })
    .await
    .unwrap();
    assert!(listed == store.0.keys);
    assert_eq!(store.0.listings().0.len(), 1, "the listing must stay whole");
}

#[tokio::test(start_paused = true)]
async fn the_burst_needs_a_dense_first_page() {
    // Four directories under the dense size on the first page, two large
    // ones after them, then 58 of one key: four pages.
    let keys: Vec<_> = (0..4)
        .flat_map(|d| (0..250).map(move |i| format!("t/a{d}/f{i:04}")))
        .chain((0..2).flat_map(|d| (0..1000).map(move |i| format!("t/b{d}/f{i:04}"))))
        .chain((0..58).map(|d| format!("t/c{d:02}/only")))
        .collect();
    for key_delay in [1, 5] {
        let store = Memory::new(keys.clone());
        store.key_delay.set(key_delay);
        let (requests, _) = walked(&store, "t/", 32, None).await;
        // The pages, the children and at most one part, within the
        // allowance; not a listing for each of the 58.
        assert!(
            requests <= 6,
            "{requests} requests, pages taking {key_delay} ms"
        );
    }
}

#[test]
fn a_late_children_page_out_of_order_fails_a_divided_walk() {
    let object = |key: &str| Entry {
        key: key.to_owned(),
        size: 1,
        last_modified: None,
        etag: None,
        storage_class: None,
        metageneration: None,
    };
    // The first listing stopped where it handed `t/z` over; that part has
    // finished when the children it asked for arrive.
    let walk = || {
        let mut walk = Walk::new("t/".to_owned(), true, false);
        walk.parts[0].stop = Some("t/z".to_owned());
        let mut part = Part::new("t/z".to_owned(), Some(2));
        part.done = true;
        walk.parts.push(part);
        walk
    };
    let page = |keys: [&str; 2]| Page {
        entries: keys.map(object).into(),
        prefixes: Vec::new(),
        next: None,
        complete: true,
    };
    let error = walk()
        .children(1, "t/", Some((page(["t/zy", "t/zx"]), Gap::default())))
        .unwrap_err();
    assert!(error.is::<Unordered>());
    assert!(walk()
        .children(1, "t/", Some((page(["t/zx", "t/zy"]), Gap::default())))
        .is_ok());
    // A continuation that starts before the page it continues, after the
    // part has finished.
    let mut late = walk();
    late.parts[1].directory = "t/".to_owned();
    late.parts[1].children = Children::Asked;
    late.parts[1].children_end = "t/zz".to_owned();
    let error = late
        .children(1, "t/", Some((page(["t/zm", "t/zn"]), Gap::default())))
        .unwrap_err();
    assert!(error.is::<Unordered>());
}

#[test]
fn walks_that_cannot_burst_keep_no_sample() {
    let page = |keys: std::ops::Range<usize>, next: Option<&str>| Page {
        entries: keys
            .map(|i| Entry {
                key: format!("t/d{i:04}/only"),
                size: 1,
                last_modified: None,
                etag: None,
                storage_class: None,
                metageneration: None,
            })
            .collect(),
        prefixes: Vec::new(),
        next: next.map(str::to_owned),
        complete: next.is_none(),
    };
    let mut walk = Walk::new("t/".to_owned(), true, true);
    // A sparse first page rules the burst out.
    walk.keys(0, 0, page(0..1000, Some("next"))).unwrap();
    walk.decide_burst();
    assert!(walk.sample.is_none());
    // So does the end of the listing.
    let mut walk = Walk::new("t/".to_owned(), true, true);
    walk.keys(0, 0, page(0..10, None)).unwrap();
    walk.decide_burst();
    assert!(walk.sample.is_none());
}

#[tokio::test(start_paused = true)]
async fn keys_a_store_skips_after_a_common_prefix_are_listed() {
    let dir = |name: &str| {
        (0..300)
            .map(|i| format!("tree/{name}/{i:03}"))
            .collect::<Vec<_>>()
    };
    // `edge/`: the first page of children ends with `edge/z/`. `tree/`: a
    // dense directory, 40 more, and objects, so that the first page of
    // children ends with `tree/g/`. The object `tree/g0` and the directory
    // `tree/g1/` follow, and a part handed `tree/g` leaves its objects to
    // the children.
    let store = Memory::new(
        (0..999)
            .map(|i| format!("edge/k{i:03}"))
            .chain(["edge/z/a", "edge/z0", "edge/z1/a"].map(String::from))
            .chain(dir("a"))
            .chain((0..40).flat_map(|d| dir(&format!("d{d:02}"))))
            .chain((0..958).map(|i| format!("tree/e{i:03}")))
            .chain(dir("g"))
            .chain(["tree/g0".to_owned()])
            .chain(dir("g1")),
    );
    store.skips.set(true);
    for divides in [false, true] {
        store.divides.set(divides);
        for concurrency in [1, 8] {
            for input in ["edge/*", "tree/*", "*/*"] {
                let pattern = Pattern::parse(&format!("s3://bucket/{input}")).unwrap();
                let expected: Vec<_> = store
                    .keys
                    .iter()
                    .filter(|key| pattern.matches(key))
                    .cloned()
                    .collect();
                assert_eq!(
                    listed(&store, input, concurrency).await,
                    expected,
                    "{input} divides={divides} concurrency={concurrency}"
                );
            }
            store.calls.borrow_mut().clear();
            walked(&store, "tree/", concurrency, None).await;
            // The walk hands `tree/g` over, leaving `tree/g0` to the children.
            assert_eq!(
                store.calls.borrow().contains(&("tree/g".to_owned(), false)),
                divides && concurrency > 1
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_the_glob_cannot_match_needs_no_check() {
    /// Refuses listings of every prefix but `edge/`, as a policy can.
    struct OnlyEdge(Memory);
    impl Store for OnlyEdge {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            anyhow::ensure!(prefix == "edge/", "refused");
            self.0.page(prefix, delimiter, token, None).await
        }
    }
    // The first page of `edge/` ends with `p/`.
    let store = OnlyEdge(Memory::new(
        (0..999)
            .map(|i| format!("edge/i{i:03}.jpg"))
            .chain(["edge/p/x", "edge/zz.jpg"].map(String::from)),
    ));
    let mut keys = Vec::new();
    let pattern = Pattern::parse("s3://bucket/edge/*.jpg").unwrap();
    engine::enumerate(&store, &pattern, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1000);
    assert!(store
        .0
        .calls
        .borrow()
        .iter()
        .all(|(prefix, _)| prefix == "edge/"));
    // `edge/p0` would match `edge/*`: the check is made, and its refusal
    // fails the listing rather than leave a key out unnoticed.
    let pattern = Pattern::parse("s3://bucket/edge/*").unwrap();
    let error = engine::enumerate(&store, &pattern, 1, |_| Ok(()))
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("\"edge/p0\" to check for a key the store may have skipped")
    );
    // Where the order is unknown, delimiter pagination still checks the
    // boundary key without falling back to a flat listing, even when a
    // policy refuses listings without a delimiter.
    struct DelimiterOnly(Memory);
    impl Store for DelimiterOnly {
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            if !delimiter {
                return Err(anyhow::Error::msg("AccessDenied").context(
                    crate::s3::client::RequestFailure::refused_for_test("S3 listing"),
                ));
            }
            self.0.page(prefix, delimiter, token, None).await
        }
    }
    let store = DelimiterOnly(Memory::new(store.0.keys.iter().cloned()));
    store.0.skips.set(true);
    let mut keys = Vec::new();
    let pattern = Pattern::parse("s3://bucket/edge/*.jpg").unwrap();
    engine::enumerate(&store, &pattern, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1000);
    let pattern = Pattern::parse("s3://bucket/edge/*").unwrap();
    let mut keys = Vec::new();
    engine::enumerate(&store, &pattern, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1000);
    assert!(store
        .0
        .calls
        .borrow()
        .iter()
        .all(|(_, delimiter)| *delimiter));
    // A page of nothing but objects leaves nothing out after it, so the
    // delimiter listing goes on while the pages hold no common prefix.
    let store = DelimiterOnly(Memory::new((0..1001).map(|i| format!("edge/f{i:04}"))));
    let mut keys = Vec::new();
    engine::enumerate(&store, &pattern, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1001);
    // Nor after a common prefix whose key the glob cannot match.
    let store = DelimiterOnly(Memory::new(
        (0..999)
            .map(|i| format!("edge/x{i:03}-2020"))
            .chain(["edge/p/a", "edge/z-2020"].map(String::from)),
    ));
    let mut keys = Vec::new();
    let suffixed = Pattern::parse("s3://bucket/edge/*-2020").unwrap();
    engine::enumerate(&store, &suffixed, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1000);
    // Nor after a common prefix whose key the page already holds.
    let store = DelimiterOnly(Memory::new(
        (0..998)
            .map(|i| format!("edge/f{i:03}"))
            .chain(["edge/p/x", "edge/p0", "edge/z"].map(String::from)),
    ));
    let mut keys = Vec::new();
    engine::enumerate(&store, &pattern, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1000);
    // A later page that holds a common prefix recovers the skipped key with a
    // delimiter check while never sending a flat listing request.
    let store = DelimiterOnly(Memory::new(
        (0..1000)
            .map(|i| format!("edge/a{i:04}"))
            .chain((0..999).map(|i| format!("edge/b{i:03}")))
            .chain(["edge/q/x", "edge/q0", "edge/zz"].map(String::from)),
    ));
    store.0.skips.set(true);
    let mut keys = Vec::new();
    engine::enumerate(&store, &pattern, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 2001);
    assert!(keys.contains(&"edge/q0".to_owned()));
    assert!(store
        .0
        .calls
        .borrow()
        .iter()
        .all(|(_, delimiter)| *delimiter));
    // Nor can a literal name be the key, which is longer than the prefix.
    let store = DelimiterOnly(Memory::new(
        std::iter::once("runs/day/f0".to_owned())
            .chain((0..1000).map(|i| format!("runs/day/f0{i:03}/x"))),
    ));
    store.0.skips.set(true);
    let mut keys = Vec::new();
    let pattern = Pattern::parse("s3://bucket/runs/*/f0").unwrap();
    engine::enumerate(&store, &pattern, 8, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys, ["runs/day/f0"]);
}

#[tokio::test]
async fn an_empty_page_settles_nothing_about_a_skipped_key() {
    /// Pages by prefix and token.
    struct Scripted(HashMap<(&'static str, Option<&'static str>), Result<Page, ()>>);
    impl Store for Scripted {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            _: bool,
            token: Option<&str>,
            _: Option<&str>,
        ) -> Result<Page> {
            let page = self
                .0
                .iter()
                .find(|((p, t), _)| *p == prefix && *t == token)
                .map(|(_, page)| page)
                .expect("an unexpected request");
            let page = page.as_ref().map_err(|()| anyhow::anyhow!("refused"))?;
            Ok(Page {
                entries: page.entries.clone(),
                prefixes: page.prefixes.clone(),
                next: page.next.clone(),
                complete: page.complete,
            })
        }
    }
    let page = |entries: &[&str], prefixes: &[&str], next: Option<&str>| {
        Ok(Page {
            entries: entries
                .iter()
                .map(|key| Entry {
                    key: (*key).to_owned(),
                    size: 1,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    metageneration: None,
                })
                .collect(),
            prefixes: prefixes.iter().map(|p| (*p).to_owned()).collect(),
            next: next.map(str::to_owned),
            complete: next.is_none(),
        })
    };
    let first: Vec<String> = (0..999).map(|i| format!("edge/k{i:03}")).collect();
    let first: Vec<&str> = first.iter().map(String::as_str).collect();
    let cases = [
        // An empty page before `p0`: listed once.
        vec![
            (("edge/", Some("1")), page(&[], &[], Some("2"))),
            (
                ("edge/", Some("2")),
                page(&["edge/p0", "edge/z"], &[], None),
            ),
            (("edge/p0", None), page(&["edge/p0"], &[], None)),
        ],
        // `p0` skipped, and the check's first page empty.
        vec![
            (("edge/", Some("1")), page(&["edge/z"], &[], None)),
            (("edge/p0", None), page(&[], &[], Some("c"))),
            (("edge/p0", Some("c")), page(&["edge/p0"], &[], None)),
        ],
        // The page holds `p0`; the check's refusal does not matter.
        vec![
            (
                ("edge/", Some("1")),
                page(&["edge/p0", "edge/z"], &[], None),
            ),
            (("edge/p0", None), Err(())),
        ],
    ];
    // A page that holds `p0` settles it without waiting for the check.
    struct Hangs(Scripted);
    impl Store for Hangs {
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
            if prefix == "edge/p0" {
                std::future::pending::<()>().await;
            }
            self.0.page(prefix, delimiter, token, start_after).await
        }
    }
    let store = Hangs(Scripted(HashMap::from([
        (("edge/", None), page(&first, &["edge/p/"], Some("1"))),
        (
            ("edge/", Some("1")),
            page(&["edge/p0", "edge/z"], &[], None),
        ),
    ])));
    let mut keys = Vec::new();
    let pattern = Pattern::parse("s3://bucket/edge/*").unwrap();
    engine::enumerate(&store, &pattern, 2, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1001);
    // Nor does an empty first page of an exact key's listing.
    let store = Scripted(HashMap::from([
        (("edge/p0", None), page(&[], &[], Some("x"))),
        (("edge/p0", Some("x")), page(&["edge/p0"], &[], None)),
    ]));
    let mut keys = Vec::new();
    let exact = Pattern::parse("s3://bucket/edge/p0").unwrap();
    engine::enumerate(&store, &exact, 1, |entry| {
        keys.push(entry.key);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(keys, ["edge/p0"]);
    // In byte order the first page that holds anything settles it: an
    // absent key does not cost a request per page of longer keys.
    let store = Scripted(HashMap::from([
        (("edge/log", None), page(&[], &[], Some("x"))),
        (
            ("edge/log", Some("x")),
            page(&["edge/log-0000"], &[], Some("y")),
        ),
    ]));
    let exact = Pattern::parse("s3://bucket/edge/log").unwrap();
    engine::enumerate(&store, &exact, 1, |_| panic!("listed an absent key"))
        .await
        .unwrap();
    for case in cases {
        let mut pages: HashMap<_, _> = case.into_iter().collect();
        pages.insert(("edge/", None), page(&first, &["edge/p/"], Some("1")));
        let store = Scripted(pages);
        let mut keys = Vec::new();
        let pattern = Pattern::parse("s3://bucket/edge/*").unwrap();
        engine::enumerate(&store, &pattern, 1, |entry| {
            keys.push(entry.key);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(keys.len(), 1001);
        assert_eq!(keys.iter().filter(|key| *key == "edge/p0").count(), 1);
    }
}

/// A copy begins while the listing goes on, and a directory's marker can make it
/// private. So whichever page comes first, each marker is reported before anything that
/// is in its directory.
#[tokio::test(start_paused = true)]
async fn markers_come_before_what_is_in_their_directories() {
    let mut divided = 0;
    for seed in 1..=60 {
        let numbers = Cell::new(0x9e37_79b9_7f4a_7c15 ^ seed);
        let number = |below: u64| random(&numbers).unwrap() % below;
        let mut keys = Vec::new();
        let mut directories = vec!["d/".to_owned()];
        for _ in 0..5 + number(40) {
            // Some names begin like others, and some directories hold no more than others.
            let parent = &directories[number(directories.len() as u64) as usize];
            let name = ["a", "b", "ba", "bb", "c-", "c0"][number(6) as usize];
            directories.push(format!("{parent}{name}{}/", number(12)));
        }
        directories.sort();
        directories.dedup();
        for directory in &directories {
            if number(4) > 0 {
                keys.push(directory.clone());
            }
            // Before what is in other directories, and after it.
            let files = [0, 3, 300, 2500][number(4) as usize];
            keys.extend((0..files).map(|file| {
                let last = if file % 3 == 0 { "z" } else { "" };
                format!("{directory}{last}{file:04}")
            }));
        }
        let store = Memory::new(keys);
        store.random.set(number(u64::MAX - 1) + 1);
        let mut reported = BTreeSet::new();
        let concurrency = 2 + number(60) as usize;
        // Leave some directories out, or none.
        let ignored = ["a", "bb", "none"][number(3) as usize];
        let left_out = |key: &str, _: bool| {
            let mut names = key.split_inclusive('/').scan(0, |end, name| {
                *end += name.len();
                Some((*end, name))
            });
            let at = names.find(|(_, name)| name.starts_with(ignored) && name.ends_with('/'));
            at.map(|(end, _)| end)
        };
        let prune = engine::Prune {
            subtree: &left_out,
            probes: 4.into(),
        };
        // Without ignored directories, a listing can hand all of them over at once.
        let prune = (ignored != "none").then_some(&prune);
        engine::enumerate_prefix(&store, "d/", concurrency, prune, |entry| {
            for (slash, _) in entry.key.match_indices('/') {
                let marker = &entry.key[..=slash];
                let early = store.keys.contains(marker) && !reported.contains(marker);
                assert!(
                    !early || marker == entry.key || left_out(marker, true).is_some(),
                    "{} before {marker}, seed {seed}",
                    entry.key
                );
            }
            assert!(reported.insert(entry.key), "twice, seed {seed}");
            Ok(())
        })
        .await
        .unwrap();
        let wanted = |key: &&String| left_out(key, false).is_none();
        let missing = store
            .keys
            .iter()
            .filter(wanted)
            .find(|key| !reported.contains(*key));
        assert_eq!(missing, None, "seed {seed}");
        divided += usize::from(store.listings().0.len() > 1);
    }
    assert!(divided > 30, "{divided} listings in parts");
}
