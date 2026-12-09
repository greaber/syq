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

    /// Take `page` as the answer to the listing's first request, which the
    /// caller sent.
    fn first(&mut self, page: Page) -> Result<()> {
        let root = &mut self.ranges[0];
        root.started = true;
        root.in_flight = true;
        let id = root.id;
        self.in_flight += 1;
        self.keys(id, page)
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
        let decided = page.ensure_decided();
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
            // The prefix holds nothing after this range's last key, if the
            // page says so: one that neither continues nor ends the listing
            // would leave the keys after it to be taken for absent. Ranges
            // listed ahead find that for themselves; those not started
            // have nothing to list, and the range before each takes its
            // place.
            decided?;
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
    list_from(store, prefix, after, None, concurrency, out).await
}

/// [`list`], with `first` as the answer to the listing's first request, for
/// a caller that has sent that request itself. The listing goes on from the
/// page's continuation token like any other, so a key the store returned
/// out of order behind that token is seen too.
async fn list_from(
    store: &impl Store,
    prefix: &str,
    after: Option<String>,
    first: Option<Page>,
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
    if let Some(page) = first {
        walk.first(page)?;
    }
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

    /// Go on with a listing of every key under `prefix` whose first page
    /// the caller has read, with no delimiter and from the prefix's first
    /// key: `first` is that page, and the listing hands its keys over
    /// before those of the pages it reads itself.
    pub(in crate::s3) fn start_with(
        client: aws_sdk_s3::Client,
        bucket: String,
        divides: bool,
        prefix: String,
        first: Page,
        concurrency: usize,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(BATCHES);
        let task = tokio::spawn(async move {
            let store = Bucket {
                client,
                bucket,
                divides,
            };
            let concurrency = concurrency.clamp(1, 256);
            list_from(&store, &prefix, None, Some(first), concurrency, sender).await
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
