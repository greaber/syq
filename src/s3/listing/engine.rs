//! Prefix-directed discovery inspired by s3glob v0.4.17:
//! <https://github.com/quodlibetor/s3glob/blob/v0.4.17/src/glob_matcher.rs>
//! This implementation uses bounded page-sized work and the listing command's
//! own pattern semantics; no upstream source is copied.
use super::{
    block::{Block, Piece},
    pattern::Pattern,
};
use crate::s3::{google::Revision, spelling::composed};
use anyhow::{ensure, Context, Result};
use futures_util::{stream::FuturesUnordered, StreamExt};
use serde::Serialize;
use std::{
    collections::{HashSet, VecDeque},
    future::Future,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::sync::mpsc::UnboundedSender;

pub(in crate::s3) mod levels;
mod parts;
mod ranges;
pub(in crate::s3) use ranges::{Misfit, Starts};
pub(in crate::s3) mod split;

const MAX_CHILDREN: usize = 256;
const SPLIT_QUEUE_LIMIT: usize = 4096;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(in crate::s3) struct Entry {
    pub key: String,
    pub size: u64,
    /// Seconds and nanoseconds since the Unix epoch.
    #[serde(serialize_with = "serialize_time")]
    pub last_modified: Option<(i64, u32)>,
    pub etag: Option<String>,
    #[serde(skip)]
    pub storage_class: Option<aws_sdk_s3::types::ObjectStorageClass>,
    #[serde(skip)]
    pub revision: Option<Revision>,
}

fn serialize_time<S: serde::Serializer>(
    time: &Option<(i64, u32)>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match time {
        Some((secs, nanos)) => serializer.serialize_str(
            &aws_smithy_types::DateTime::from_secs_and_nanos(*secs, *nanos)
                .fmt(aws_smithy_types::date_time::Format::DateTime)
                .map_err(serde::ser::Error::custom)?,
        ),
        None => serializer.serialize_none(),
    }
}

/// Directories to skip while listing, such as subtrees a copy ignores.
pub(in crate::s3) struct Prune<'a> {
    /// The byte length of the topmost pruned directory containing `key`, or
    /// of `key` itself when it names a directory (a common prefix or a marker).
    pub subtree: &'a (dyn Fn(&str, bool) -> Option<usize> + Sync),
    /// Delimiter requests left for looking past a first page in which every
    /// object lies in a pruned directory. Shared by the whole enumeration.
    pub probes: AtomicUsize,
}
impl Prune<'_> {
    fn take_probe(&self) -> bool {
        self.probes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }
}

#[derive(Debug, Default)]
pub(in crate::s3) struct Page {
    pub entries: Vec<Entry>,
    pub prefixes: Vec<String>,
    pub next: Option<String>,
    /// Whether the response said that the listing ends here: it was not
    /// truncated and gave no continuation token. A page that leaves out
    /// whether it was truncated is an error, unless a lookup asks for what it
    /// shows ([`Self::shown`]). It is not complete then, and `next` is `None`.
    pub complete: bool,
}

impl Page {
    /// The page that a request gave, also if it does not say whether the
    /// listing goes on. Only for a lookup that takes no key to be absent
    /// unless the page is `complete`, and asks about the others.
    pub fn shown(page: Result<Self>) -> Result<Self> {
        page.or_else(
            |error| match error.downcast::<super::InvalidPagination>()? {
                super::InvalidPagination(_, Some(page)) => Ok(page),
                error => Err(error.into()),
            },
        )
    }
    /// Fail unless the response said whether the listing goes on: it gave
    /// the token of the next page, or said that this page is the last. A
    /// service that leaves out whether a page was truncated or sends an
    /// empty token may hold keys after it. A nonempty token contradicting
    /// its flag is rejected before reaching here. A
    /// listing that takes those keys to be absent, to prune them from a
    /// destination or to write without asking, calls this first.
    pub fn ensure_decided(&self) -> Result<()> {
        anyhow::ensure!(
            self.next.is_some() || self.complete,
            "incomplete S3 listing"
        );
        Ok(())
    }
}

/// Some objects of a page, before the rest of it.
#[derive(Debug)]
pub(in crate::s3) struct Begun {
    pub objects: Piece,
    /// Whether other pages follow.
    pub more: bool,
    /// The token of the next one, with the first of them, if the service tells it this soon.
    pub next: Option<String>,
}

/// A page without a delimiter.
pub(in crate::s3) struct Keys {
    pub objects: Piece,
    /// How many were told before, which these come after. If the page had to be asked for
    /// again, it has all.
    pub told: usize,
    pub next: Option<String>,
    pub complete: bool,
}

impl From<Page> for Keys {
    fn from(page: Page) -> Self {
        let objects: Block = page.entries.into_iter().collect();
        Self {
            objects: objects.into(),
            told: 0,
            next: page.next,
            complete: page.complete,
        }
    }
}

impl Keys {
    /// As [`Page::ensure_decided`].
    pub fn ensure_decided(&self) -> Result<()> {
        ensure!(
            self.next.is_some() || self.complete,
            "incomplete S3 listing"
        );
        Ok(())
    }
}

/// An order in which a service lists keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub(in crate::s3) enum Order {
    /// That of their bytes, as the service documents.
    Documented,
    /// The same, as far as tests have shown. So a listing has to show that it keeps to
    /// it, as far as it can.
    Bytes,
    /// Also as tests have shown, that of their bytes once accents are composed.
    /// Cloudflare R2 lists like this, but has had another order.
    Composed,
}

impl Order {
    /// Whether `key` comes after `other`.
    fn follows(self, key: &str, other: &str) -> bool {
        match self {
            Self::Documented | Self::Bytes => key > other,
            Self::Composed => composed(key) > composed(other),
        }
    }
    /// Put `keys` in this order, each once.
    fn sort(self, keys: &mut Vec<String>) {
        use std::cmp::Ordering;
        keys.sort_by(|a, b| match (self.follows(a, b), self.follows(b, a)) {
            (true, _) => Ordering::Greater,
            (_, true) => Ordering::Less,
            _ => Ordering::Equal,
        });
        keys.dedup_by(|b, a| !self.follows(b, a));
    }
    /// Whether `objects` are in this order, and after `start`.
    fn sorted(self, start: &str, objects: &Piece) -> bool {
        let mut keys = objects.keys();
        keys.try_fold(start, |last, key| self.follows(key, last).then_some(key))
            .is_some()
    }
    /// Whether what has been listed can be used before a page is whole, or where it
    /// cannot be taken back.
    pub fn is_settled(self) -> bool {
        self != Self::Composed
    }
}

pub(in crate::s3) trait Store {
    fn ordered(&self) -> bool {
        true
    }

    /// Whether prefixes passed to [`Self::page`] must end in a slash (or be
    /// empty), as for AWS directory buckets and their access points.
    fn slash_only(&self) -> bool {
        !self.ordered()
    }

    /// Whether a listing may rely on the store returning keys in UTF-8 byte
    /// order. Only stores whose provider documents that order divide: a
    /// listing with more than one request slot is then divided into parts
    /// that run at the same time (`parts`), and an exact key is looked for on
    /// the first page only. Every part but the last stops at the first key
    /// handed over, so a key that the store returns out of order after that
    /// point would be missed without an error. With more than one request
    /// slot, other stores list each directory by itself (`split`), which does
    /// not depend on the order; with one, they list one page after another.
    fn divides(&self) -> bool {
        false
    }

    /// The order of the keys, if the store is known to keep to it, and to return the
    /// rest of the whole listing from any string on. Only then is a prefix listed in
    /// ranges.
    fn order(&self) -> Option<Order> {
        None
    }

    /// Whether [`Self::order`] can become known with the first page.
    fn may_tell_order(&self) -> bool {
        false
    }

    /// Where ranges can start at once, if nothing goes on with keys before all are there.
    fn starts(&self) -> Starts {
        Starts::default()
    }

    /// Whether a page tells only at its end whether others follow.
    fn tells_last(&self) -> bool {
        false
    }

    /// The most requests at a time for a listing in ranges, if that can be more than for
    /// others.
    fn most_ranges(&self) -> Option<usize> {
        None
    }

    /// How long a round trip to the service takes, once a connection has shown that.
    fn round_trip(&self) -> Option<Duration> {
        None
    }

    /// How many connections are open that nothing has used yet.
    fn unused(&self) -> usize {
        0
    }

    fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> impl Future<Output = Result<Page>>;

    /// [`Self::page`] without a delimiter, of up to `most` keys. This may tell `begun`
    /// objects of the page before the rest has arrived, in their order.
    fn keys(
        &self,
        prefix: &str,
        token: Option<&str>,
        start_after: Option<&str>,
        most: usize,
        begun: UnboundedSender<Begun>,
    ) -> impl Future<Output = Result<Keys>> {
        drop((most, begun));
        async move {
            let page = self.page(prefix, false, token, start_after).await?;
            Ok(page.into())
        }
    }
}

/// A store of which the first page of a prefix may be there already.
struct First<'a, S> {
    store: &'a S,
    page: std::sync::Mutex<Option<(String, Page)>>,
}
impl<S> First<'_, S> {
    fn take(&self, prefix: &str, other: bool) -> Option<Page> {
        let mut page = self.page.lock().unwrap();
        let first = page.take_if(|(of, _)| !other && of == prefix);
        first.map(|(_, page)| page)
    }
}
impl<S: Store> Store for First<'_, S> {
    fn ordered(&self) -> bool {
        self.store.ordered()
    }
    fn slash_only(&self) -> bool {
        self.store.slash_only()
    }
    fn divides(&self) -> bool {
        self.store.divides()
    }
    fn order(&self) -> Option<Order> {
        self.store.order()
    }
    fn may_tell_order(&self) -> bool {
        self.store.may_tell_order()
    }
    fn starts(&self) -> Starts {
        self.store.starts()
    }
    fn tells_last(&self) -> bool {
        self.store.tells_last() && self.page.lock().unwrap().is_none()
    }
    fn most_ranges(&self) -> Option<usize> {
        self.store.most_ranges()
    }
    fn round_trip(&self) -> Option<Duration> {
        self.store.round_trip()
    }
    fn unused(&self) -> usize {
        self.store.unused()
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        let other = delimiter || token.is_some() || start_after.is_some();
        match self.take(prefix, other) {
            Some(page) => Ok(page),
            None => {
                let page = self.store.page(prefix, delimiter, token, start_after);
                page.await
            }
        }
    }
    async fn keys(
        &self,
        prefix: &str,
        token: Option<&str>,
        start_after: Option<&str>,
        most: usize,
        begun: UnboundedSender<Begun>,
    ) -> Result<Keys> {
        match self.take(prefix, token.is_some() || start_after.is_some()) {
            Some(page) => Ok(page.into()),
            None => {
                let keys = self.store.keys(prefix, token, start_after, most, begun);
                keys.await
            }
        }
    }
}

// A task can overlap a delimiter probe and a continuation page; bound actual
// HTTP requests as well as task count, including with an explicit limit of two.
struct LimitedStore<'a, S> {
    inner: &'a S,
    slots: tokio::sync::Semaphore,
}
impl<S: Store> Store for LimitedStore<'_, S> {
    fn ordered(&self) -> bool {
        self.inner.ordered()
    }
    fn slash_only(&self) -> bool {
        self.inner.slash_only()
    }
    fn divides(&self) -> bool {
        self.inner.divides()
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        let _permit = self.slots.acquire().await?;
        self.inner.page(prefix, delimiter, token, start_after).await
    }
}

/// Keys arrived out of order after part of a listing was handed to other
/// listings, so the listing may have stopped before its last key. A listing
/// that is not divided does not depend on the order.
#[derive(Debug)]
pub(in crate::s3) struct Unordered;
impl std::fmt::Display for Unordered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "S3 listing returned keys out of order; a listing with a concurrency of 1 does not rely on the order",
        )
    }
}
impl std::error::Error for Unordered {}

/// Whether a listing that divides a prefix failed because the keys did not come as it
/// relies on. Another one can do without that.
pub(in crate::s3) fn is_out_of_order(error: &anyhow::Error) -> bool {
    error.is::<Unordered>() || error.is::<Misfit>()
}

/// The context of a failed listing of a narrower prefix that a listing in
/// parts made: a policy may allow listing only the prefix itself.
#[derive(Debug)]
pub(in crate::s3) struct PartFailed;
impl std::fmt::Display for PartFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("listing part of the prefix by itself failed")
    }
}

/// Whether a request failed because a policy refused it.
fn refused(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::s3::client::RequestFailure>()
        .is_some_and(crate::s3::client::RequestFailure::denied)
}

/// Whether the service understood a request and turned it down for good, as one
/// that does not know a parameter can.
fn turned_down(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::s3::client::RequestFailure>()
        .is_some_and(crate::s3::client::RequestFailure::turned_down)
}

/// Whether a policy refuses this request.
fn denied(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::s3::client::RequestFailure>()
        .is_some_and(crate::s3::client::RequestFailure::denied)
}

/// Whether the store's listings may rely on UTF-8 byte order.
fn byte_ordered(store: &impl Store) -> bool {
    store.ordered() && store.divides()
}

/// Whether this listing is divided into parts rather than listed as below.
fn in_parts(store: &impl Store, concurrency: usize) -> bool {
    concurrency > 1 && byte_ordered(store)
}

#[derive(Clone)]
enum Job {
    Discover {
        prefix: String,
        component: usize,
    },
    Recursive {
        prefix: String,
    },
    Scan {
        prefix: String,
        delimiter: bool,
        token: String,
        gap: Gap,
    },
}

struct Batch<J = Job> {
    entries: Vec<Entry>,
    jobs: Vec<J>,
    pruned: Vec<String>,
}

/// A page and the request for the next one. `gap` is the key that request
/// must make sure of (`Gap::after`).
fn scan_batch(prefix: String, delimiter: bool, page: Page, gap: Gap) -> Batch {
    Batch {
        entries: page.entries,
        jobs: page
            .next
            .map(|token| Job::Scan {
                prefix,
                delimiter,
                token,
                gap,
            })
            .into_iter()
            .collect(),
        pruned: Vec::new(),
    }
}

/// The key a store may leave out of the page after one that ends with a
/// common prefix.
///
/// After a delimiter page that ends with the common prefix `P/`, Tigris
/// resumes the listing past the key `P0` instead of at it, so that key, if it
/// exists, is missing from the next page. In byte order nothing else can come
/// between the two, and a single non-empty page listing `P0` suffices; stopping
/// after the first non-empty page also prevents unbounded scans on other orders
/// when many siblings share the `P0` prefix, and `injected` keeps a later page
/// from reporting an injected key twice. Stores that allow only prefixes ending
/// with `/` (`slash_only`) refuse `P0`.
#[derive(Clone, Default)]
pub(super) struct Gap {
    /// The key to make sure of on the next page.
    key: Option<String>,
    /// Keys already injected on an earlier page, so a later page from a
    /// store that does not list in byte order never duplicates them.
    injected: HashSet<String>,
}

impl Gap {
    /// The key to make sure of after `page`, if it ends with a common prefix
    /// and the key is `wanted`.
    pub(super) fn after(store: &impl Store, page: &Page, wanted: impl Fn(&str) -> bool) -> Self {
        Self::with_injected(store, page, wanted, HashSet::new())
    }

    fn with_injected(
        store: &impl Store,
        page: &Page,
        wanted: impl Fn(&str) -> bool,
        injected: HashSet<String>,
    ) -> Self {
        let key = if store.slash_only() {
            // Directory buckets refuse prefixes that do not end with '/'.
            None
        } else {
            page.next
                .as_ref()
                .and(page.prefixes.last())
                .filter(|last| page.entries.last().is_none_or(|entry| entry.key < **last))
                .and_then(|last| last.strip_suffix('/'))
                .map(|stem| format!("{stem}0"))
                .filter(|key| {
                    wanted(key)
                        && !injected.contains(key)
                        && page.entries.iter().all(|entry| entry.key != *key)
                })
        };
        Self { key, injected }
    }

    /// Read the page at `token`, adding the key if the store left it out,
    /// and return it with what to make sure of on the page after it.
    pub(super) async fn read(
        self,
        store: &impl Store,
        prefix: &str,
        delimiter: bool,
        token: &str,
        wanted: impl Fn(&str) -> bool,
    ) -> Result<(Page, Gap)> {
        let Gap { key, mut injected } = self;
        let page = match key {
            None => {
                let mut page = read(store, prefix, delimiter, Some(token)).await?;
                if !injected.is_empty() {
                    page.entries.retain(|entry| !injected.contains(&entry.key));
                }
                page
            }
            Some(key) => {
                debug_assert!(
                    !store.slash_only(),
                    "directory buckets refuse non-slash prefixes"
                );
                // The check runs while the page is read, and is dropped
                // unfinished if the page settles the question.
                let (mut page, empty, found) = {
                    let main = read(store, prefix, delimiter, Some(token));
                    let check = read(store, &key, true, None);
                    tokio::pin!(main, check);
                    let mut checked = None;
                    let mut page = loop {
                        tokio::select! {
                            // With one request slot free, the page goes first.
                            biased;
                            page = &mut main => break page?,
                            result = &mut check, if checked.is_none() => checked = Some(result),
                        }
                    };
                    let empty =
                        page.entries.is_empty() && page.prefixes.is_empty() && page.next.is_some();
                    let found = if empty {
                        None
                    } else {
                        if !injected.is_empty() {
                            page.entries.retain(|entry| !injected.contains(&entry.key));
                        }
                        if page.entries.iter().all(|entry| entry.key != key) {
                            let check = match checked {
                                Some(check) => check,
                                None => check.await,
                            };
                            Self::find(store, &key, check).await?
                        } else {
                            None
                        }
                    };
                    (page, empty, found)
                };
                if empty {
                    // An empty page shows nothing; the next one starts at
                    // the key or past it.
                    return Ok((
                        page,
                        Gap {
                            key: Some(key),
                            injected,
                        },
                    ));
                }
                if let Some(entry) = found {
                    injected.insert(key);
                    page.entries.insert(0, entry);
                }
                page
            }
        };
        let next = Self::with_injected(store, &page, wanted, injected);
        Ok((page, next))
    }

    /// The object `key`, from a listing of it whose first page is `first`.
    async fn find(store: &impl Store, key: &str, first: Result<Page>) -> Result<Option<Entry>> {
        let context = || {
            format!("listing {key:?} to check for a key the store may have skipped after the common prefix before it")
        };
        let mut page = first.with_context(context)?;
        // In byte order the key comes first, but an empty page shows nothing.
        // Stop at the first non-empty page so dense sibling prefixes starting
        // with `key` on another order never trigger an unbounded scan.
        while page.entries.is_empty() && page.prefixes.is_empty() {
            let Some(token) = page.next else {
                break;
            };
            page = read(store, key, true, Some(&token))
                .await
                .with_context(context)?;
        }
        Ok(page.entries.into_iter().find(|entry| entry.key == key))
    }
}

pub(in crate::s3) async fn read(
    store: &impl Store,
    prefix: &str,
    delimiter: bool,
    token: Option<&str>,
) -> Result<Page> {
    read_after(store, prefix, delimiter, token, None).await
}

/// [`read`], for a first page that starts after the key `start_after`.
pub(in crate::s3) async fn read_after(
    store: &impl Store,
    prefix: &str,
    delimiter: bool,
    token: Option<&str>,
    start_after: Option<&str>,
) -> Result<Page> {
    let page = store.page(prefix, delimiter, token, start_after).await?;
    check_page(page, prefix, delimiter, token)
}

/// Whether a page can have so many names.
fn check_size(names: usize) -> Result<()> {
    ensure!(names <= 1000, "S3 listing exceeded the requested page size");
    Ok(())
}

/// The same for what is left of a page without a delimiter.
fn check_keys(keys: Keys, prefix: &str, token: Option<&str>) -> Result<Keys> {
    let none = Page {
        next: keys.next,
        ..Page::default()
    };
    let next = check_page(none, prefix, false, token)?.next;
    check_size(keys.told + keys.objects.len())?;
    ensure!(
        keys.objects.keys().all(|key| key.starts_with(prefix)),
        "S3 listing returned a key outside the requested prefix"
    );
    Ok(Keys { next, ..keys })
}

/// A page, if it can be the answer to such a request.
fn check_page(page: Page, prefix: &str, delimiter: bool, token: Option<&str>) -> Result<Page> {
    check_size(page.entries.len() + page.prefixes.len())?;
    ensure!(
        page.next
            .as_deref()
            .is_none_or(|next| !next.is_empty() && Some(next) != token),
        "S3 listing returned an invalid continuation token"
    );
    for entry in &page.entries {
        ensure!(
            entry.key.starts_with(prefix),
            "S3 listing returned a key outside the requested prefix"
        );
    }
    for child in &page.prefixes {
        ensure!(
            delimiter
                && child.starts_with(prefix)
                && child.len() > prefix.len()
                && child.ends_with('/'),
            "S3 listing returned an invalid common prefix"
        );
    }
    Ok(page)
}

async fn execute(
    store: &impl Store,
    pattern: Option<&Pattern>,
    prune: Option<&Prune<'_>>,
    job: Job,
    split: bool,
    // Return recursive listings as jobs rather than starting them.
    defer_recursive: bool,
) -> Result<Batch> {
    let (mut prefix, mut component) = match job {
        Job::Recursive { prefix } => return recursive(store, prune, prefix).await,
        Job::Scan {
            prefix,
            delimiter,
            token,
            gap,
        } => {
            // Only the last component of a pattern pages with a delimiter.
            let (page, gap) = gap
                .read(store, &prefix, delimiter, &token, |key| {
                    pattern.is_none_or(|pattern| pattern.matches(key))
                })
                .await?;
            return Ok(scan_batch(prefix, delimiter, page, gap));
        }
        Job::Discover { prefix, component } => (prefix, component),
    };
    let pattern = pattern.expect("discovery jobs require a pattern");
    // Literal intermediate components need no existence probes: the eventual
    // LIST establishes whether the narrowed prefix exists.
    while component + 1 < pattern.components.len() {
        if !pattern.components[component].literal() {
            break;
        }
        prefix.push_str(&pattern.components[component].literal_prefix());
        prefix.push('/');
        component += 1;
    }
    let part = &pattern.components[component];
    // A store that lists only prefixes ending with '/' lists the whole
    // directory instead, and what the part does not match is left out of
    // what it finds.
    let query = if store.slash_only() {
        prefix.clone()
    } else {
        format!("{prefix}{}", part.literal_prefix())
    };
    if part.recursive() && store.slash_only() && !part.literal_prefix().is_empty() {
        // Only the subdirectories whose names start as the part does are
        // listed whole.
        let start = format!("{prefix}{}", part.literal_prefix());
        let page = read(store, &prefix, true, None).await?;
        if page.next.is_some() || page.prefixes.len() > MAX_CHILDREN {
            if defer_recursive {
                return Ok(Batch {
                    entries: Vec::new(),
                    jobs: vec![Job::Recursive { prefix }],
                    pruned: Vec::new(),
                });
            }
            return recursive(store, None, prefix).await;
        }
        return Ok(Batch {
            entries: page.entries,
            jobs: page
                .prefixes
                .into_iter()
                .filter(|child| child.starts_with(&start))
                .map(|prefix| Job::Recursive { prefix })
                .collect(),
            pruned: Vec::new(),
        });
    }
    if part.recursive() {
        if defer_recursive {
            return Ok(Batch {
                entries: Vec::new(),
                jobs: vec![Job::Recursive { prefix: query }],
                pruned: Vec::new(),
            });
        }
        return recursive(store, None, query).await;
    }
    if !split && component + 1 < pattern.components.len() {
        let page = read(store, &query, false, None).await?;
        return Ok(scan_batch(query, false, page, Gap::default()));
    }
    let page = read(store, &query, true, None).await?;
    if component + 1 == pattern.components.len() {
        let gap = Gap::after(store, &page, |key| pattern.matches(key));
        return Ok(scan_batch(query, true, page, gap));
    }
    if page.next.is_some() || page.prefixes.len() > MAX_CHILDREN {
        let flat = read(store, &query, false, None).await?;
        return Ok(scan_batch(query, false, flat, Gap::default()));
    }
    Ok(Batch {
        entries: page.entries,
        jobs: page
            .prefixes
            .into_iter()
            .filter(|child| {
                let segment = child
                    .strip_prefix(&prefix)
                    .unwrap()
                    .strip_suffix('/')
                    .unwrap();
                !segment.contains('/') && part.matches(segment)
            })
            .map(|prefix| Job::Discover {
                prefix,
                component: component + 1,
            })
            .collect(),
        pruned: Vec::new(),
    })
}

/// When every object on a truncated first page, apart from directory markers,
/// lies in a pruned directory, list directories instead, so that the pruned
/// ones need not be enumerated.
/// Follow a single unpruned child at most as deep as the probe budget allows.
/// Returns `None` when probing was not tried or did not pay off.
async fn lookahead(
    store: &impl Store,
    prune: &Prune<'_>,
    query: &str,
    flat: &Page,
) -> Result<Option<Batch>> {
    probe_pruned(store, prune, query, flat, |prefix| Job::Recursive {
        prefix,
    })
    .await
}

// Both listing engines can replace the flat sample only when the optional
// delimiter page accounts for the complete level.
async fn probe_pruned<J>(
    store: &impl Store,
    prune: &Prune<'_>,
    query: &str,
    flat: &Page,
    recursive_job: impl Fn(String) -> J,
) -> Result<Option<Batch<J>>> {
    let budget = prune.probes.load(Ordering::Relaxed);
    let mut reachable = false;
    if budget == 0
        || flat.next.is_none()
        || flat.entries.is_empty()
        || !flat.entries.iter().all(|entry| {
            let directory = entry.size == 0 && entry.key.ends_with('/');
            match (prune.subtree)(&entry.key, directory) {
                Some(boundary) => {
                    reachable |= entry.key[..boundary]
                        .strip_prefix(query)
                        .is_some_and(|relative| relative.matches('/').count() < budget);
                    true
                }
                // A kept directory's marker sorts before the pruned objects
                // under it; the directory listing returns it again.
                None => directory,
            }
        })
        || !reachable
    {
        return Ok(None);
    }
    let mut probe = query.to_owned();
    let mut parents = Vec::new();
    while prune.take_probe() {
        let page = match read(store, &probe, true, None).await {
            Err(error) if error.is::<super::InvalidPagination>() => break,
            result => result?,
        };
        let (pruned, included): (Vec<_>, Vec<_>) = page
            .prefixes
            .into_iter()
            .partition(|child| (prune.subtree)(child, true).is_some());
        if !page.complete || page.next.is_some() || included.len() > 1 {
            break;
        }
        parents.extend(page.entries);
        if !pruned.is_empty() {
            // Objects at the visited levels and the pruned and remaining
            // children together replace the flat sample.
            return Ok(Some(Batch {
                entries: parents,
                jobs: included.into_iter().map(recursive_job).collect(),
                pruned,
            }));
        }
        let Some(child) = included.into_iter().next() else {
            break;
        };
        // The sampled objects all lie in pruned directories under this one
        // child. Follow it rather than refetching the flat sample per level.
        probe = child;
    }
    Ok(None)
}

/// List everything under `query` one page after another, apart from the
/// lookahead when filtered. Any store's order will do.
async fn recursive(store: &impl Store, prune: Option<&Prune<'_>>, query: String) -> Result<Batch> {
    let flat = read(store, &query, false, None).await?;
    if let Some(prune) = prune {
        if let Some(batch) = lookahead(store, prune, &query, &flat).await? {
            return Ok(batch);
        }
    }
    Ok(scan_batch(query, false, flat, Gap::default()))
}

pub(in crate::s3) async fn enumerate(
    store: &impl Store,
    pattern: &Pattern,
    concurrency: usize,
    mut emit: impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    ensure!(
        (1..=256).contains(&concurrency),
        "concurrency must be between 1 and 256"
    );
    if pattern.components.iter().all(|part| part.literal()) {
        let key = pattern
            .components
            .iter()
            .map(|part| part.literal_prefix())
            .collect::<Vec<_>>()
            .join("/");
        if store.slash_only() {
            if let Some(entry) = exact_in_directory(store, &key).await? {
                emit(entry)?;
            }
            return Ok(());
        }
        // Keep LIST permissions (no HEAD). In byte order the exact key, if
        // present, precedes every longer key on the first page that holds
        // anything; an empty page that goes on settles nothing.
        let mut page = read(store, &key, false, None).await?;
        if byte_ordered(store) {
            while page.entries.is_empty() {
                let Some(token) = page.next else {
                    break;
                };
                page = read(store, &key, false, Some(&token)).await?;
            }
        }
        let flat = page.next;
        if let Some(entry) = page.entries.into_iter().find(|entry| entry.key == key) {
            return emit(entry);
        }
        if flat.is_none() || byte_ordered(store) {
            return Ok(());
        }
        // In another order it can come after longer keys. A delimiter
        // listing leaves out the deeper ones; stop at the key. Where a policy
        // refuses delimiter listings, the flat one goes on instead.
        let (mut delimiter, mut token) = (true, None);
        loop {
            let page = match read(store, &key, delimiter, token.as_deref()).await {
                Err(error) if delimiter && token.is_none() && refused(&error) => {
                    (delimiter, token) = (false, flat.clone());
                    continue;
                }
                page => page?,
            };
            if let Some(entry) = page.entries.into_iter().find(|entry| entry.key == key) {
                return emit(entry);
            }
            let Some(next) = page.next else {
                return Ok(());
            };
            token = Some(next);
        }
    }
    if in_parts(store, concurrency) {
        return parts::enumerate(store, pattern, concurrency, &mut emit).await;
    }
    enumerate_jobs(
        store,
        Some(pattern),
        None,
        concurrency,
        Job::Discover {
            prefix: String::new(),
            component: 0,
        },
        &mut emit,
    )
    .await?;
    Ok(())
}

/// The object `key`, looked for with listings only in a store that lists
/// only prefixes ending with '/': the directory that holds it is listed with
/// the delimiter, which leaves out what its subdirectories hold.
pub(in crate::s3) async fn exact_in_directory(
    store: &impl Store,
    key: &str,
) -> Result<Option<Entry>> {
    let directory = &key[..key.rfind('/').map_or(0, |at| at + 1)];
    let mut token = None;
    loop {
        let page = read(store, directory, true, token.as_deref())
            .await
            .with_context(|| format!("looking for the S3 object {key:?}"))?;
        if let Some(entry) = page.entries.into_iter().find(|entry| entry.key == key) {
            return Ok(Some(entry));
        }
        let Some(next) = page.next else {
            return Ok(None);
        };
        token = Some(next);
    }
}

/// Literal prefixes from copy/removal selectors must never be parsed as globs.
/// This only changes request scheduling; callers still validate and interpret
/// object metadata, source types and destination mappings.
///
/// With `prune`, directories it names may be skipped: their common prefixes
/// are returned instead of being listed. Objects in pruned directories may
/// still be emitted, so callers must classify every entry themselves. With a
/// concurrency of one, the listing stays flat apart from the lookahead.
///
/// With more, and without `prune`, it is a listing in `ranges`. This fails with
/// [`Unordered`] if the store does not keep to what it needs. With `prune`,
/// it is divided by directory ([`by_directory`]).
pub(in crate::s3) async fn enumerate_prefix(
    store: &impl Store,
    prefix: &str,
    concurrency: usize,
    prune: Option<&Prune<'_>>,
    mut emit: impl FnMut(Entry) -> Result<()>,
) -> Result<Vec<String>> {
    ensure!(
        (1..=256).contains(&concurrency),
        "concurrency must be between 1 and 256"
    );
    let store = &First {
        store,
        page: std::sync::Mutex::new(None),
    };
    let divides = concurrency > 1 && prune.is_none();
    if divides && store.order().is_none() && store.may_tell_order() {
        // Any listing begins with this page.
        let page = store.store.page(prefix, false, None, None).await?;
        *store.page.lock().unwrap() = Some((prefix.to_owned(), page));
    }
    if let Some(order) = store.order().filter(|_| divides) {
        let mut emit = |objects: Piece| {
            let mut objects = objects.iter();
            objects.try_for_each(|object| emit(object.entry()))
        };
        let most = store.most_ranges().unwrap_or(concurrency);
        ranges::enumerate(store, prefix, order, most, &mut emit).await?;
        return Ok(Vec::new());
    }
    by_directory(store, prefix, concurrency, prune, &mut emit).await
}

/// [`enumerate_prefix`] with directories to skip, and where the order is not known.
///
/// A listing in parts fails with [`Unordered`] when keys arrive out of order
/// after part of it was handed to others; with a concurrency of one, or a
/// store that does not divide, it is never in parts. A listing of a narrower
/// prefix that fails, in parts or by directory, carries [`PartFailed`].
pub(super) async fn by_directory(
    store: &impl Store,
    prefix: &str,
    concurrency: usize,
    prune: Option<&Prune<'_>>,
    emit: &mut impl FnMut(Entry) -> Result<()>,
) -> Result<Vec<String>> {
    if in_parts(store, concurrency) {
        return parts::enumerate_prefix(store, prefix, concurrency, prune, emit).await;
    }
    enumerate_jobs(
        store,
        None,
        prune,
        concurrency,
        Job::Recursive {
            prefix: prefix.to_owned(),
        },
        emit,
    )
    .await
}

async fn enumerate_jobs(
    store: &impl Store,
    pattern: Option<&Pattern>,
    prune: Option<&Prune<'_>>,
    concurrency: usize,
    first: Job,
    emit: &mut impl FnMut(Entry) -> Result<()>,
) -> Result<Vec<String>> {
    ensure!(
        (1..=256).contains(&concurrency),
        "concurrency must be between 1 and 256"
    );
    if concurrency > 1 {
        // Stores that list in byte order were divided into parts instead.
        debug_assert!(!byte_ordered(store));
        return split::enumerate_jobs(store, pattern, prune, concurrency, first, emit).await;
    }
    let store = LimitedStore {
        inner: store,
        slots: tokio::sync::Semaphore::new(concurrency),
    };
    let mut pending = VecDeque::from([first]);
    let mut pruned = Vec::new();
    let mut active = FuturesUnordered::new();
    loop {
        while active.len() < concurrency {
            let Some(job) = pending.pop_front() else {
                break;
            };
            let split = concurrency > 1 && pending.len() + active.len() < SPLIT_QUEUE_LIMIT;
            active.push(execute(&store, pattern, prune, job, split, false));
        }
        let Some(batch) = active.next().await else {
            return Ok(pruned);
        };
        let batch = batch?;
        for entry in batch.entries {
            if pattern.is_none_or(|pattern| pattern.matches(&entry.key)) {
                emit(entry)?;
            }
        }
        pending.extend(batch.jobs);
        pruned.extend(batch.pruned);
    }
}
