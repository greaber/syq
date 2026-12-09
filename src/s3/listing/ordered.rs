//! Every key under a prefix in UTF-8 byte order, with a bounded number of
//! them in memory.
//!
//! A copy between buckets joins its source and destination listings key by
//! key, so neither is ever held whole. [`Listing`] hands the keys over one
//! after another, each greater than the one before, and fails with
//! [`Misordered`] the moment a store returns one that is not.
//!
//! One request after another lists the keys in order: every page but a
//! range's first is asked for with the continuation token of the page before,
//! never from the last key seen, so a key the store returns out of order
//! behind a token is always seen. That is all a store that does not document
//! byte order gets (`Store::divides`).
//!
//! Where the order is documented, the listing also runs ahead of its
//! consumer. The keys after the listing's position are divided into ranges,
//! each of which starts after one key and ends with another, and a window of
//! ranges is listed at the same time (`Walk`). Consecutive ranges share their
//! boundary, so together they cover every key once, wherever the boundaries
//! fall. The ranges hold a few pages each, on average, until the consumer
//! reaches them.
//!
//! The boundaries are the names of directories, asked for with a delimiter
//! listing of the directory a range's listing is in once that range has
//! proved long. A range that reaches its end before the next has started
//! simply goes on into it with its continuation token, so a boundary costs a
//! request only where the next range was listed ahead. The requests the
//! listing has made beyond those of a listing one page after another are
//! counted, and a range starts ahead only while they stay within a share of
//! the pages listed (`Walk::affordable`), as for the listing in parts
//! (`engine::parts`).
//!
//! A copy that takes one shard of a prefix lists only the top-level names
//! it owns ([`list_owned`]): the prefix's own level with a delimiter, one
//! page after another, and each subdirectory it owns as a listing of its
//! own. The keys still arrive in byte order.
use super::engine::{self, Page, Store};
use anyhow::{anyhow, bail, ensure, Context, Result};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::collections::VecDeque;
use tokio::sync::mpsc;

/// Keys in a full ListObjectsV2 page.
const PAGE: usize = 1000;
/// Pages a range is meant to hold, and the pages held for each range of the
/// window until the consumer reaches them. A range listed ahead ends with a
/// page that the next range lists again in part, so shorter ranges would
/// cost more than their share.
const RANGE_PAGES: usize = 5;
// A listing one page after another takes a request for every thousand keys.
// A range that ends short of a full page, and a request for a directory's
// children, are requests beyond those. The listing may have made this many
// more once it has listed `SPARSE_PAGES` pages, and one more for every
// `PAGES_PER_EXTRA` pages of keys, before it starts another range ahead or
// asks for more children. What it has started may still add to them, by at
// most the ranges of one window.
const EXTRA_REQUESTS: usize = 2;
const PAGES_PER_EXTRA: usize = 4;
/// A listing asks for the children of its prefix once it has listed this
/// many pages and needs another: a shorter one finishes as soon by going on.
const SPARSE_PAGES: usize = 2;
/// Pages of a single directory after which its range asks for the
/// directory's children, as the listing in parts does.
const DIRECTORY_PAGES: usize = 3;
/// And once the last such requests found no directories to divide by: the
/// directories here hold objects alone, and only one that goes on for long
/// is worth another request.
const FLAT_PAGES: usize = 2 * RANGE_PAGES;
/// Requests for children in a row that found none, after which the listing
/// asks less readily.
const FLAT_STREAK: usize = 2;
/// Pages waiting for the consumer beyond those the ranges hold.
const BATCHES: usize = 2;

/// A store returned a key that is not greater than the one before it. A
/// listing that relies on byte order cannot go on; nothing it concluded from
/// the order may be relied on either.
#[derive(Debug)]
pub(in crate::s3) struct Misordered;
impl std::fmt::Display for Misordered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3 listing returned keys out of UTF-8 byte order")
    }
}
impl std::error::Error for Misordered {}

/// A listed key, with what a copy plans from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::s3) struct Object {
    pub key: String,
    pub size: u64,
    /// Seconds and nanoseconds since the Unix epoch.
    pub last_modified: Option<(i64, u32)>,
}

/// Consecutive keys, and whether they are the listing's last.
pub(super) struct Batch {
    objects: Vec<Object>,
    last: bool,
}

/// How a range that proves long is divided.
enum Split {
    /// Ask for the children of this directory, which the range's listing is
    /// in.
    Directory(String),
    /// The children of `directory` go on after `token`: `passed` of them lie
    /// behind the listing so far, and `group` of them make a range.
    Children {
        directory: String,
        token: String,
        passed: usize,
        group: usize,
    },
    /// These children of `directory` lie in the range, in order.
    Names {
        directory: String,
        names: Vec<String>,
    },
    /// Nothing is known to divide it by.
    Closed,
}

/// The keys of the prefix after `after`, up to and including `through`.
struct Range {
    id: usize,
    after: Option<String>,
    through: Option<String>,
    started: bool,
    /// Continues the listing, once a page has returned one.
    token: Option<String>,
    finished: bool,
    in_flight: bool,
    /// Whether it started ahead of the consumer and no page has shown yet
    /// that it holds anything.
    unproven: bool,
    /// The request for children it waits for, if any.
    scout: Option<usize>,
    /// The last key listed, or `after` before the first.
    last: String,
    pages: usize,
    /// Pages after which the range has proved long.
    long_at: usize,
    /// Pages listed that the consumer has not reached.
    buffered: VecDeque<Vec<Object>>,
    split: Split,
}

impl Range {
    fn new(id: usize, after: Option<String>, through: Option<String>, split: Split) -> Self {
        let long_at = match split {
            // Its directories are known: it is divided by them as soon as
            // it outgrows the size meant.
            Split::Names { .. } => RANGE_PAGES + 1,
            _ => DIRECTORY_PAGES,
        };
        Self {
            id,
            last: after.clone().unwrap_or_default(),
            after,
            through,
            started: false,
            token: None,
            finished: false,
            in_flight: false,
            unproven: false,
            scout: None,
            pages: 0,
            long_at,
            buffered: VecDeque::new(),
            split,
        }
    }

    fn long(&self) -> bool {
        self.started && !self.finished && self.pages >= self.long_at
    }
}

enum Request {
    /// A range's next page of keys: its first starts after `after`.
    Keys {
        range: usize,
        token: Option<String>,
        after: Option<String>,
    },
    /// A page of a directory's children.
    Children {
        scout: usize,
        directory: String,
        token: Option<String>,
    },
}

enum Done {
    Keys {
        range: usize,
        page: Page,
    },
    /// `None` when the request failed.
    Children {
        scout: usize,
        directory: String,
        page: Option<Page>,
    },
}

async fn run(store: &impl Store, prefix: &str, request: Request) -> Result<Done> {
    match request {
        Request::Keys {
            range,
            token,
            after,
        } => {
            // A page continues from the one before or starts a range,
            // never both.
            debug_assert!(token.is_none() || after.is_none());
            let page = engine::read_after(store, prefix, false, token.as_deref(), after.as_deref())
                .await?;
            Ok(Done::Keys { range, page })
        }
        Request::Children {
            scout,
            directory,
            token,
        } => {
            // Only the choice of ranges needs the children. A policy may
            // allow listing the prefix alone, and then the listing goes on
            // one page after another.
            let page = engine::read(store, &directory, true, token.as_deref())
                .await
                .ok();
            Ok(Done::Children {
                scout,
                directory,
                page,
            })
        }
    }
}

/// The directory directly under `directory` that holds `key`, for a range
/// that has listed `key`.
fn inside(directory: &str, key: &str) -> Split {
    key.strip_prefix(directory)
        .and_then(|rest| rest.find('/'))
        .map_or(Split::Closed, |slash| {
            Split::Directory(key[..directory.len() + slash + 1].to_owned())
        })
}

/// The ranges of a listing, in key order. The consumer takes pages from the
/// first; those after it are listed ahead.
struct Walk {
    ranges: VecDeque<Range>,
    ids: usize,
    /// The most requests at a time, and ranges held at a time.
    window: usize,
    in_flight: usize,
    /// Keys listed, and the requests that have returned.
    keys: usize,
    requests: usize,
    /// Requests in flight that may return nothing a listing one page after
    /// another would not have had: the first of each range started ahead,
    /// and those for children.
    unproven: usize,
    /// Whether the listing may still be divided.
    dividing: bool,
    /// Requests for children in a row that found no directories.
    flat: usize,
}

impl Walk {
    /// The keys of `prefix`, or with `after`, those of them after that key.
    fn new(prefix: &str, after: Option<String>, window: usize) -> Self {
        let mut root = Range::new(0, after, None, Split::Directory(prefix.to_owned()));
        root.long_at = SPARSE_PAGES;
        Self {
            ranges: VecDeque::from([root]),
            ids: 1,
            window,
            in_flight: 0,
            keys: 0,
            requests: 0,
            unproven: 0,
            dividing: window > 1,
            flat: 0,
        }
    }

    fn id(&mut self) -> usize {
        self.ids += 1;
        self.ids
    }

    /// Whether the listing may make a request that one page after another
    /// would not: the extra requests so far, with those that may yet prove
    /// to be extra, are within its allowance.
    fn affordable(&self) -> bool {
        let pages = self.keys / PAGE;
        let extra = self.requests.saturating_sub(pages);
        self.dividing
            && pages >= SPARSE_PAGES
            && extra + self.unproven < EXTRA_REQUESTS + pages / PAGES_PER_EXTRA
    }

    /// The requests there is room for now.
    fn requests(&mut self) -> Vec<Request> {
        let mut requests = Vec::new();
        if self.dividing {
            self.divide_by_names();
        }
        // Ranges added inside one that was dividing lie before ranges
        // already started, so every range is looked at.
        let mut held = self.ranges.iter().filter(|range| range.started).count();
        // Pages the ranges hold or have asked for. The ranges nearest the
        // consumer take the room there is first.
        let room = self.window * RANGE_PAGES;
        let mut pages: usize = self
            .ranges
            .iter()
            .map(|range| range.buffered.len() + usize::from(range.in_flight))
            .sum();
        for index in 0..self.ranges.len() {
            if self.in_flight >= self.window || pages >= room {
                break;
            }
            let affordable = self.affordable();
            let range = &mut self.ranges[index];
            if !range.started {
                // The first range starts the listing. Another starts ahead
                // of the consumer only where the listing can afford it and
                // has room to hold it: otherwise the range before it goes on
                // into it.
                if index > 0 {
                    if !affordable || held >= self.window {
                        continue;
                    }
                    range.unproven = true;
                    self.unproven += 1;
                }
                range.started = true;
                held += 1;
            }
            if !range.finished && !range.in_flight {
                pages += 1;
                range.in_flight = true;
                self.in_flight += 1;
                requests.push(Request::Keys {
                    range: range.id,
                    after: range.token.is_none().then(|| range.after.clone()).flatten(),
                    token: range.token.clone(),
                });
            }
        }
        for index in 0..self.ranges.len().min(self.window) {
            if self.in_flight >= self.window || !self.affordable() {
                break;
            }
            let scout = self.id();
            let patience = if self.flat >= FLAT_STREAK {
                FLAT_PAGES
            } else {
                0
            };
            let range = &mut self.ranges[index];
            if range.scout.is_some() || range.finished {
                continue;
            }
            let (directory, token) = match &range.split {
                Split::Directory(directory) if range.long() && range.pages >= patience => {
                    (directory.clone(), None)
                }
                // The rest of a directory's children are asked for before
                // the listing reaches them.
                Split::Children {
                    directory, token, ..
                } => (directory.clone(), Some(token.clone())),
                _ => continue,
            };
            range.scout = Some(scout);
            self.in_flight += 1;
            self.unproven += 1;
            requests.push(Request::Children {
                scout,
                directory,
                token,
            });
        }
        requests
    }

    /// Divide each long range whose directories are already known.
    fn divide_by_names(&mut self) {
        let mut index = 0;
        while index < self.ranges.len() {
            let range = &mut self.ranges[index];
            if !range.long() || !matches!(range.split, Split::Names { .. }) {
                index += 1;
                continue;
            }
            let Split::Names { directory, names } =
                std::mem::replace(&mut range.split, Split::Closed)
            else {
                unreachable!()
            };
            let added = self.cut(index, &directory, names, 1, None);
            if added == 0 {
                // The listing is in the last of them: look inside it only
                // if the range goes on for long.
                let range = &mut self.ranges[index];
                range.long_at = range.pages + DIRECTORY_PAGES;
            }
            index += added + 1;
        }
    }

    /// End the range at `index` at the first of `children`, the directories
    /// of `directory` that lie ahead of its listing, and add a range for
    /// every `group` of them. `rest` describes the children after these, if
    /// there are more. Returns the number of ranges added.
    fn cut(
        &mut self,
        index: usize,
        directory: &str,
        children: Vec<String>,
        group: usize,
        rest: Option<Split>,
    ) -> usize {
        let range = &self.ranges[index];
        // A boundary lies after every key the range has listed and before
        // its end, so that the ranges on either side stay in order.
        let children: Vec<String> = children
            .into_iter()
            .filter(|child| {
                child.as_str() > range.last.as_str()
                    && range
                        .through
                        .as_deref()
                        .is_none_or(|through| child.as_str() < through)
            })
            .collect();
        if children.is_empty() {
            let range = &mut self.ranges[index];
            range.split = match rest {
                Some(rest) => rest,
                // Nothing lies ahead here: look inside the directory the
                // listing is in.
                None => inside(directory, &range.last),
            };
            range.long_at = range.pages;
            return 0;
        }
        let groups: Vec<&[String]> = children.chunks(group.max(1)).collect();
        let mut through = self.ranges[index].through.take();
        let mut rest = rest;
        let mut added = Vec::with_capacity(groups.len());
        for names in groups.iter().rev() {
            let split = match rest.take() {
                Some(rest) => rest,
                None if names.len() == 1 => Split::Directory(names[0].clone()),
                None => Split::Names {
                    directory: directory.to_owned(),
                    names: names[1..].to_vec(),
                },
            };
            let id = self.id();
            added.push(Range::new(id, Some(names[0].clone()), through, split));
            through = Some(names[0].clone());
        }
        let range = &mut self.ranges[index];
        range.through = through;
        range.split = inside(directory, &range.last);
        range.long_at = range.pages + DIRECTORY_PAGES;
        let count = added.len();
        for range in added {
            self.ranges.insert(index + 1, range);
        }
        count
    }

    /// Take a page of a range's keys.
    fn keys(&mut self, id: usize, page: Page) -> Result<()> {
        self.in_flight -= 1;
        self.requests += 1;
        let index = self
            .ranges
            .iter()
            .position(|range| range.id == id)
            .context("S3 listing lost the range of a page")?;
        self.ranges[index].in_flight = false;
        self.ranges[index].pages += 1;
        if std::mem::take(&mut self.ranges[index].unproven) {
            self.unproven -= 1;
        }
        // The whole page is checked, the keys past the range's end too:
        // those are another range's to hand over, but show the store's
        // order all the same.
        let ascending = page
            .entries
            .first()
            .is_none_or(|entry| entry.key.as_str() > self.ranges[index].last.as_str())
            && page
                .entries
                .windows(2)
                .all(|pair| pair[0].key < pair[1].key);
        if !ascending {
            return Err(Misordered.into());
        }
        let mut objects = Vec::with_capacity(page.entries.len());
        let mut crossed = false;
        'keys: for entry in page.entries {
            while self.ranges[index]
                .through
                .as_deref()
                .is_some_and(|through| entry.key.as_str() > through)
            {
                // The keys from here on are the next range's. Unless that
                // one is being listed already, this listing goes on into it.
                let next = self
                    .ranges
                    .get(index + 1)
                    .context("S3 listing lost the range after a boundary")?;
                if next.started {
                    crossed = true;
                    break 'keys;
                }
                let next = self.ranges.remove(index + 1).unwrap();
                let range = &mut self.ranges[index];
                range.through = next.through;
                range.split = next.split;
                range.scout = next.scout;
                range.long_at = range.pages + DIRECTORY_PAGES;
            }
            self.ranges[index].last.clone_from(&entry.key);
            objects.push(Object {
                key: entry.key,
                size: entry.size,
                last_modified: entry.last_modified,
            });
        }
        self.keys += objects.len();
        let range = &mut self.ranges[index];
        if !objects.is_empty() {
            range.buffered.push_back(objects);
        }
        range.token = None;
        if crossed {
            range.finished = true;
        } else if let Some(token) = page.next {
            range.token = Some(token);
        } else {
            // The prefix holds nothing after this range's last key. Ranges
            // listed ahead find that for themselves; those not started
            // have nothing to list, and the range before each takes its
            // place.
            range.finished = true;
            let mut after = index + 1;
            while after < self.ranges.len() {
                if self.ranges[after].started {
                    after += 1;
                } else {
                    let empty = self.ranges.remove(after).unwrap();
                    self.ranges[after - 1].through = empty.through;
                }
            }
        }
        self.trim();
        Ok(())
    }

    /// Take a page of a directory's children, or `None` when the request for
    /// it failed.
    fn children(&mut self, scout: usize, directory: String, page: Option<Page>) -> Result<()> {
        self.in_flight -= 1;
        self.requests += 1;
        self.unproven -= 1;
        let Some(page) = page else {
            self.dividing = false;
            return Ok(());
        };
        self.flat = if page.prefixes.is_empty() {
            self.flat + 1
        } else {
            0
        };
        // Children and objects come in separate lists, each in order.
        let ascending = page.prefixes.windows(2).all(|pair| pair[0] < pair[1])
            && page
                .entries
                .windows(2)
                .all(|pair| pair[0].key < pair[1].key);
        if !ascending {
            return Err(Misordered.into());
        }
        // The answer is of use only to the range that still waits for it.
        let Some(index) = self
            .ranges
            .iter()
            .position(|range| range.scout == Some(scout))
        else {
            return Ok(());
        };
        let range = &mut self.ranges[index];
        range.scout = None;
        if range.finished {
            return Ok(());
        }
        let (passed, group) = match &range.split {
            Split::Directory(asked) if *asked == directory => (0, None),
            Split::Children {
                directory: asked,
                passed,
                group,
                ..
            } if *asked == directory => (*passed, Some(*group)),
            _ => return Ok(()),
        };
        let position = range.last.as_str();
        let reached = page
            .prefixes
            .partition_point(|child| child.as_str() <= position);
        let passed = passed + reached;
        // Take each child ahead to be as large as those the listing has
        // passed, the one it is in counting as half listed, and group
        // enough of them to fill a range.
        let group = group.unwrap_or_else(|| {
            (RANGE_PAGES * (2 * passed).saturating_sub(1).max(1) / (2 * range.pages.max(1))).max(1)
        });
        let end = page
            .prefixes
            .last()
            .map(String::as_str)
            .max(page.entries.last().map(|entry| entry.key.as_str()));
        let children = page.prefixes[reached..].to_vec();
        let rest = match page.next {
            // Children the listing has already passed are too small to be
            // worth a request for every thousand of them.
            Some(token) if end.is_some_and(|end| end > position) => Some(Split::Children {
                directory: directory.clone(),
                token,
                passed: passed + children.len(),
                group,
            }),
            _ => None,
        };
        // A directory whose only child holds the listing is followed down
        // at once. Otherwise a listing with nothing ahead of it is in the
        // directory's last child, and may be about to end.
        let chain = page.prefixes.len() == 1 && rest.is_none();
        if self.cut(index, &directory, children, group, rest) == 0 && !chain {
            let range = &mut self.ranges[index];
            range.long_at = range.pages + DIRECTORY_PAGES;
        }
        Ok(())
    }

    /// Drop the ranges the consumer has finished with.
    fn trim(&mut self) {
        while self
            .ranges
            .front()
            .is_some_and(|range| range.finished && range.buffered.is_empty())
        {
            self.ranges.pop_front();
        }
    }

    fn ready(&self) -> bool {
        self.ranges
            .front()
            .is_some_and(|range| !range.buffered.is_empty())
    }

    /// The next page for the consumer.
    fn pop(&mut self) -> Batch {
        let objects = self.ranges[0].buffered.pop_front().unwrap();
        self.trim();
        Batch {
            objects,
            last: self.ranges.is_empty(),
        }
    }
}

/// Send every key under `prefix` to `out` in byte order, with at most
/// `concurrency` requests at a time: with `after`, every key after that
/// one. Fails with [`Misordered`] when the store returns a key out of
/// order, a key at or before `after` among them.
pub(super) async fn list(
    store: &impl Store,
    prefix: &str,
    after: Option<String>,
    concurrency: usize,
    out: mpsc::Sender<Batch>,
) -> Result<()> {
    ensure!(
        (1..=256).contains(&concurrency),
        "concurrency must be between 1 and 256"
    );
    // A range ends at the first key past its end, so a key the store
    // returned out of order after that would be missed. Only a store that
    // documents byte order is listed in ranges.
    let window = if store.ordered() && store.divides() {
        concurrency
    } else {
        1
    };
    let mut walk = Walk::new(prefix, after, window);
    let mut active = FuturesUnordered::new();
    loop {
        for request in walk.requests() {
            active.push(run(store, prefix, request));
        }
        if walk.ranges.is_empty() {
            return Ok(());
        }
        let ready = walk.ready();
        if !ready && active.is_empty() {
            bail!("S3 listing stopped before its end");
        }
        tokio::select! {
            biased;
            permit = out.reserve(), if ready => {
                let permit = permit.map_err(|_| anyhow!("S3 listing was abandoned"))?;
                permit.send(walk.pop());
            }
            Some(done) = active.next(), if !active.is_empty() => match done? {
                Done::Keys { range, page } => walk.keys(range, page)?,
                Done::Children { scout, directory, page } => {
                    walk.children(scout, directory, page)?
                }
            },
        }
    }
}

/// Subdirectories that a listing by top-level names holds at a time: the
/// one its consumer is in, and those listed ahead of it.
const SUBTREES: usize = 8;

/// Which top-level names of a prefix a listing takes.
pub(in crate::s3) type Owns = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What a listing by top-level names takes from a page of the prefix's own
/// level, in key order.
enum Owned {
    /// An object directly under the prefix.
    Object(Object),
    /// A subdirectory, and the key its listing starts after, if any.
    Subtree(String, Option<String>),
}

/// A stretch of consecutive keys on its way to the consumer.
enum Segment {
    Objects(Vec<Object>),
    /// A subdirectory, whose listing sends its keys here.
    Subtree(mpsc::Receiver<Batch>),
}

/// A store whose requests, from every listing that shares it, stay within
/// a number at a time.
struct Limited<'a, S> {
    inner: &'a S,
    slots: tokio::sync::Semaphore,
}

impl<S: Store> Store for Limited<'_, S> {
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
        let _slot = self.slots.acquire().await?;
        self.inner.page(prefix, delimiter, token, start_after).await
    }
}

/// The keys the consumer is waiting for: those of the first segment.
async fn first(queue: &mut VecDeque<Segment>) -> Option<Batch> {
    match queue.front_mut() {
        Some(Segment::Subtree(keys)) => keys.recv().await,
        _ => None,
    }
}

/// Send to `out`, in byte order, every key under `prefix` whose top-level
/// name `owns` takes: the part of the key, after the prefix, before its
/// first slash. With `after`, only the keys after that one. At most
/// `concurrency` requests run at a time.
///
/// The prefix's own level is listed with a delimiter, one page after
/// another from its start, and never from a key: stores differ in what a
/// delimiter listing that starts after a key returns. The objects it shows
/// are taken or left by their names. A subdirectory that is taken is listed
/// by [`list`], a few of them at a time ([`SUBTREES`]), and the others are
/// never listed at all. Everything under a subdirectory sorts where its
/// name does among the names of its level, so the keys leave in byte order.
///
/// A listing that starts after a key passes the names before that key's
/// without listing them, and goes on inside the subdirectory that holds
/// the key, from the key, before the names that follow.
///
/// Fails with [`Misordered`] when the store returns names or keys out of
/// order.
pub(super) async fn list_owned(
    store: &impl Store,
    prefix: &str,
    after: Option<String>,
    concurrency: usize,
    owns: &(dyn Fn(&str) -> bool + Sync),
    out: mpsc::Sender<Batch>,
) -> Result<()> {
    ensure!(
        (1..=256).contains(&concurrency),
        "concurrency must be between 1 and 256"
    );
    let store = &Limited {
        inner: store,
        slots: tokio::sync::Semaphore::new(concurrency),
    };
    // The subdirectories listed ahead share the requests with the one the
    // consumer is in.
    let window = (concurrency / 4).max(1);
    let mut subtrees = FuturesUnordered::new();
    // What the page in hand still holds, and the segments started.
    let mut owned: VecDeque<Owned> = VecDeque::new();
    let mut queue: VecDeque<Segment> = VecDeque::new();
    let mut held: Option<Vec<Object>> = None;
    let mut token: Option<String> = None;
    let mut page = None;
    let mut paging = true;
    // The last name of the prefix's own level, to check the order by.
    let mut last: Option<String> = None;
    loop {
        while queue.len() < SUBTREES {
            match owned.pop_front() {
                Some(Owned::Object(object)) => match queue.back_mut() {
                    Some(Segment::Objects(objects)) => objects.push(object),
                    _ => queue.push_back(Segment::Objects(vec![object])),
                },
                Some(Owned::Subtree(directory, from)) => {
                    let (sender, receiver) = mpsc::channel(BATCHES);
                    queue.push_back(Segment::Subtree(receiver));
                    subtrees.push(async move {
                        list(store, &directory, from, window, sender).await
                    });
                }
                None => break,
            }
        }
        if held.is_none() && matches!(queue.front(), Some(Segment::Objects(_))) {
            if let Some(Segment::Objects(objects)) = queue.pop_front() {
                held = Some(objects);
            }
        }
        if paging && page.is_none() && owned.is_empty() {
            let token = token.take();
            page = Some(Box::pin(async move {
                engine::read(store, prefix, true, token.as_deref()).await
            }));
        }
        if page.is_none()
            && owned.is_empty()
            && queue.is_empty()
            && held.is_none()
            && subtrees.is_empty()
        {
            // Nothing follows: the consumer need not wait to learn it.
            let _ = out
                .send(Batch {
                    objects: Vec::new(),
                    last: true,
                })
                .await;
            return Ok(());
        }
        let waiting = held.is_none() && matches!(queue.front(), Some(Segment::Subtree(_)));
        tokio::select! {
            biased;
            permit = out.reserve(), if held.is_some() => {
                let permit = permit.map_err(|_| anyhow!("S3 listing was abandoned"))?;
                permit.send(Batch { objects: held.take().unwrap(), last: false });
            }
            batch = first(&mut queue), if waiting => match batch {
                Some(batch) if batch.objects.is_empty() => {}
                Some(batch) => held = Some(batch.objects),
                // The subdirectory's listing has ended. If it failed, its
                // error is taken below before this listing can end.
                None => {
                    queue.pop_front();
                }
            },
            listed = async { page.as_mut().unwrap().await }, if page.is_some() => {
                page = None;
                let listed: Page = listed?;
                paging = listed.next.is_some();
                token = listed.next;
                // Objects and subdirectories come in separate lists, each
                // in order: take them together in the order of their names.
                let mut objects = listed.entries.into_iter().peekable();
                let mut directories = listed.prefixes.into_iter().peekable();
                loop {
                    let object = match (objects.peek(), directories.peek()) {
                        (None, None) => break,
                        (Some(object), Some(directory)) => object.key < *directory,
                        (object, _) => object.is_some(),
                    };
                    let name = if object {
                        objects.peek().unwrap().key.as_str()
                    } else {
                        directories.peek().unwrap().as_str()
                    };
                    if last.as_deref().is_some_and(|last| name <= last) {
                        return Err(Misordered.into());
                    }
                    last = Some(name.to_owned());
                    if object {
                        let entry = objects.next().unwrap();
                        if owns(&entry.key[prefix.len()..])
                            && after.as_deref().is_none_or(|after| entry.key.as_str() > after)
                        {
                            owned.push_back(Owned::Object(Object {
                                key: entry.key,
                                size: entry.size,
                                last_modified: entry.last_modified,
                            }));
                        }
                        continue;
                    }
                    let directory = directories.next().unwrap();
                    if !owns(&directory[prefix.len()..directory.len() - 1]) {
                        continue;
                    }
                    let from = match after.as_deref() {
                        // The key lies in this subdirectory: go on from it.
                        Some(after) if after.starts_with(directory.as_str()) => {
                            Some(after.to_owned())
                        }
                        // Everything here sorts before the key.
                        Some(after) if directory.as_str() < after => continue,
                        _ => None,
                    };
                    owned.push_back(Owned::Subtree(directory, from));
                }
            }
            Some(listed) = subtrees.next(), if !subtrees.is_empty() => listed?,
        }
    }
}

/// A bucket that outlives the borrow [`super::S3`] takes, for a listing
/// that runs as a task.
struct Bucket {
    client: aws_sdk_s3::Client,
    bucket: String,
    divides: bool,
}

impl Bucket {
    fn store(&self) -> super::S3<'_> {
        super::S3 {
            client: self.client.clone(),
            bucket: &self.bucket,
            divides: self.divides,
        }
    }
}

impl Store for Bucket {
    fn ordered(&self) -> bool {
        self.store().ordered()
    }
    fn slash_only(&self) -> bool {
        self.store().slash_only()
    }
    fn divides(&self) -> bool {
        self.divides
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        self.store()
            .page(prefix, delimiter, token, start_after)
            .await
    }
}

/// The keys under a prefix, taken one at a time in byte order while a task
/// lists ahead.
pub(in crate::s3) struct Listing {
    receiver: mpsc::Receiver<Batch>,
    /// The listing task, until it has been seen to end.
    task: Option<tokio::task::JoinHandle<Result<()>>>,
    batch: std::vec::IntoIter<Object>,
    head: Option<Object>,
    /// Whether the batch in hand is the listing's last.
    last: bool,
    ended: bool,
}

impl Listing {
    /// Start listing every key under `prefix` of `bucket`, or with `after`,
    /// every one after that key: only the listing's first request names it,
    /// and the pages that follow continue as in any other listing. `divides`
    /// is [`super::lists_in_byte_order`] for the endpoint `client` uses.
    pub(in crate::s3) fn start(
        client: aws_sdk_s3::Client,
        bucket: String,
        divides: bool,
        prefix: String,
        after: Option<String>,
        concurrency: usize,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(BATCHES);
        let task = tokio::spawn(async move {
            let store = Bucket {
                client,
                bucket,
                divides,
            };
            list(&store, &prefix, after, concurrency.clamp(1, 256), sender).await
        });
        Self::from_task(receiver, task)
    }

    /// Like [`Self::start`], for the keys whose top-level names `owns`
    /// takes ([`list_owned`]).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::s3) fn start_owned(
        client: aws_sdk_s3::Client,
        bucket: String,
        divides: bool,
        prefix: String,
        after: Option<String>,
        concurrency: usize,
        owns: Owns,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(BATCHES);
        let task = tokio::spawn(async move {
            let store = Bucket {
                client,
                bucket,
                divides,
            };
            list_owned(
                &store,
                &prefix,
                after,
                concurrency.clamp(1, 256),
                &*owns,
                sender,
            )
            .await
        });
        Self::from_task(receiver, task)
    }

    fn from_task(
        receiver: mpsc::Receiver<Batch>,
        task: tokio::task::JoinHandle<Result<()>>,
    ) -> Self {
        Self {
            receiver,
            task: Some(task),
            batch: Vec::new().into_iter(),
            head: None,
            last: false,
            ended: false,
        }
    }

    async fn fill(&mut self) -> Result<()> {
        while self.head.is_none() && !self.ended {
            if let Some(object) = self.batch.next() {
                self.head = Some(object);
                break;
            }
            match self.receiver.recv().await {
                Some(batch) => {
                    self.last = batch.last;
                    self.batch = batch.objects.into_iter();
                }
                None => {
                    // A task that failed or panicked closed the channel
                    // too: the listing has ended only if its task says so.
                    let task = self.task.take().context("S3 listing failed earlier")?;
                    match task.await {
                        Ok(listed) => listed?,
                        Err(error) => {
                            return Err(anyhow!(error).context("S3 listing stopped unexpectedly"))
                        }
                    }
                    self.ended = true;
                }
            }
        }
        Ok(())
    }

    /// The next key, left in place.
    pub(in crate::s3) async fn peek(&mut self) -> Result<Option<&Object>> {
        self.fill().await?;
        Ok(self.head.as_ref())
    }

    /// The next key.
    pub(in crate::s3) async fn next(&mut self) -> Result<Option<Object>> {
        self.fill().await?;
        Ok(self.head.take())
    }

    /// The keys still to come, when the listing is known to end with those
    /// in hand.
    pub(in crate::s3) fn remaining(&self) -> Option<usize> {
        if self.ended {
            Some(0)
        } else if self.last {
            Some(self.batch.len() + usize::from(self.head.is_some()))
        } else {
            None
        }
    }
}

impl Drop for Listing {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests;
