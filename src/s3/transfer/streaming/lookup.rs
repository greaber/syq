//! What a copy that plans as it lists, and does not prune, learns about
//! its destination keys without asking about each.
//!
//! The rules are those of the plan listed first (`discover_destination`,
//! [`discovery`]): a copy of one object lists nothing; `--only-existing` and
//! `--if-exists=keep` at most learn from one request that the destination
//! holds nothing, and go on if it is refused; where the policy may not rely
//! on a listed absence, one request still shows an empty destination;
//! otherwise the destination is listed for the jobs' keys, by a listing
//! that follows them where the store documents byte order ([`Follower`])
//! and by a short complete listing elsewhere. Here the jobs arrive one at a
//! time, so the first of them wait until there are enough to tell which of
//! these applies.
use super::*;
use crate::s3::listing::engine::Store;

/// How the copy learns about its destination.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Ask about each key.
    Unlisted,
    /// One request shows whether the destination holds anything at all. A
    /// copy that `needs` it fails when it is refused.
    Probe { needs: bool },
    /// The destination is listed whole, if that takes a few requests.
    Whole,
    /// The listing follows the jobs.
    Follow,
}

/// An object's size, and what else a listing shows of it.
type Found = (u64, Option<Shown>);
fn found(entry: listing::engine::Entry) -> (String, Found) {
    let shown = Shown::new(&entry);
    (entry.key, (entry.size, shown))
}

enum State {
    /// The first jobs have yet to show how large the plan is.
    Waiting,
    /// Every key gets its HEAD.
    Unknown,
    /// The destination held nothing when the copy started.
    Empty,
    /// Everything the destination holds.
    Complete(HashMap<String, Found>),
    Following(Box<Follower>),
}

pub(super) struct Lookup {
    engine: Arc<Engine>,
    /// The destination, under which every job's key lies.
    prefix: String,
    /// The destination bucket, as each listing request names it.
    bucket: Arc<str>,
    mode: Mode,
    state: State,
    /// For a copy whose jobs come in any order, whether any has begun
    /// ([`Self::unordered_jobs`]).
    started: Option<Arc<Started>>,
}

impl Lookup {
    pub(super) fn new(engine: Arc<Engine>) -> Result<Self> {
        let args = &engine.args;
        let options = &engine.options;
        let mode = if args.existing || args.ignore_existing {
            // These policies work with object-only permissions.
            if engine.trusts_empty() {
                Mode::Probe { needs: false }
            } else {
                Mode::Unlisted
            }
        } else if !discovery::lists_destination(args, &options.bucket) {
            Mode::Probe { needs: true }
        } else if listing::lists_in_byte_order(options.endpoint.as_deref(), &options.bucket) {
            Mode::Follow
        } else {
            Mode::Whole
        };
        Ok(Self {
            prefix: engine.destination_prefixes()?.swap_remove(0),
            bucket: options.bucket.as_str().into(),
            engine,
            mode,
            state: State::Waiting,
            started: None,
        })
    }

    /// The jobs come in no one order, as a mapping lists them. The listing
    /// that follows them starts again at a key that sorts before those it
    /// has passed, while such pages pay their way.
    ///
    /// Such a copy has no plan listed first to start afresh from, so a
    /// destination that lists keys out of byte order before any job has
    /// begun (`started`) only ends the listing: every key, those already
    /// planned too, is then asked about on its own.
    pub(super) fn unordered_jobs(&mut self, started: Arc<Started>) {
        self.started = Some(started);
    }

    pub(super) fn begun(&self) -> bool {
        !matches!(self.state, State::Waiting)
    }

    /// Whether the destination returned keys out of byte order.
    pub(super) fn unordered(&self) -> bool {
        matches!(&self.state, State::Following(follower) if follower.unordered)
    }

    /// Jobs to wait for before beginning, unless the plan ends first: as
    /// many as the lookup's request is worth making for.
    pub(super) fn least(&self) -> usize {
        match self.mode {
            Mode::Unlisted => 0,
            Mode::Probe { needs: true } | Mode::Follow => 2,
            Mode::Probe { needs: false } => discovery::EMPTY_PROBE_KEYS,
            Mode::Whole => discovery::BACKGROUND_KEYS,
        }
    }

    fn store(&self) -> listing::S3 {
        let options = &self.engine.options;
        listing::S3 {
            client: self.engine.client.clone(),
            bucket: self.bucket.clone(),
            divides: listing::lists_in_byte_order(options.endpoint.as_deref(), &options.bucket),
        }
    }

    /// Begin, for a plan of at least `planned` jobs.
    pub(super) async fn begin(&mut self, planned: usize) -> Result<()> {
        let engine = self.engine.clone();
        self.state = match self.mode {
            Mode::Unlisted => State::Unknown,
            // A copy of one object asks about it directly.
            _ if planned < 2 => State::Unknown,
            Mode::Probe { needs: false } if planned < discovery::EMPTY_PROBE_KEYS => State::Unknown,
            Mode::Probe { needs } => {
                let probed =
                    client::list_one(&engine.client, &engine.options.bucket, &self.prefix).await;
                match probed {
                    Ok(page) if discovery::shows_empty(&page) && engine.trusts_empty() => {
                        State::Empty
                    }
                    Ok(_) => State::Unknown,
                    Err(error) if needs => return Err(error),
                    Err(error) => {
                        engine.optional_listing(Err(error))?;
                        State::Unknown
                    }
                }
            }
            Mode::Whole => self.whole(planned).await?,
            Mode::Follow => {
                let mut follower = Follower::new(self.prefix.clone());
                if self.started.is_some() {
                    follower = follower.in_any_order();
                }
                State::Following(Box::new(follower))
            }
        };
        Ok(())
    }

    /// The whole destination, where the store's order is not documented:
    /// only a complete listing shows a key absent there. A destination that
    /// cannot be listed fails the copy here, from one short request, which
    /// also lists a destination of at most one object completely. A larger
    /// one is listed only for a plan worth it, and only if a few requests
    /// reach its end.
    async fn whole(&self, planned: usize) -> Result<State> {
        let store = self.store();
        let prefix = self.prefix.as_str();
        let beneath = |page: &listing::engine::Page| {
            anyhow::ensure!(
                page.entries
                    .iter()
                    .all(|entry| entry.key.starts_with(prefix)),
                "S3 listing returned a key outside the requested prefix"
            );
            Ok(())
        };
        let first = store.first_key(prefix).await?;
        beneath(&first)?;
        // A service that returns more than asked for settles nothing.
        if first.complete && first.entries.len() <= 1 {
            return Ok(State::Complete(
                first.entries.into_iter().map(found).collect(),
            ));
        }
        if planned < discovery::BACKGROUND_KEYS {
            return Ok(State::Unknown);
        }
        let mut shown = HashMap::new();
        let mut token: Option<String> = None;
        for _ in 0..discovery::PAGES_BEFORE_COPY {
            let page = store
                .page(prefix, false, token.as_deref(), None)
                .await
                .and_then(|page| {
                    beneath(&page)?;
                    anyhow::ensure!(
                        page.next.is_none() || page.next != token,
                        "S3 listing repeated its continuation token"
                    );
                    Ok(page)
                });
            let page = match page {
                Ok(page) => page,
                Err(error) => {
                    self.stopped(&error);
                    return Ok(State::Unknown);
                }
            };
            shown.extend(page.entries.into_iter().map(found));
            if page.complete {
                return Ok(State::Complete(shown));
            }
            if page.next.is_none() {
                return Ok(State::Unknown);
            }
            token = page.next;
        }
        Ok(State::Unknown)
    }

    fn stopped(&self, error: &anyhow::Error) {
        self.engine.progress.warning(&format!(
            "S3 destination listing stopped; each destination key it did not reach is checked with its own request: {error:#}"
        ));
    }

    /// The jobs that follow come from another source: their keys may sort
    /// before those already asked about.
    pub(super) fn restart(&mut self) {
        if let State::Following(follower) = &mut self.state {
            follower.restart();
        }
    }

    /// What is known of the job's destination key, if the lookup has begun.
    pub(super) async fn known(
        &mut self,
        job: &Download,
        source: Option<Shown>,
        remaining: Option<usize>,
    ) -> Result<Option<Listed>> {
        if !self.begun() {
            return Ok(None);
        }
        self.listed(job, source, remaining).await.map(Some)
    }

    /// What the copy relies on about the job's destination key, whose source
    /// the source's listing shows as `source`. `remaining` is the number of
    /// source keys still to come, where the listing shows that.
    pub(super) async fn listed(
        &mut self,
        job: &Download,
        source: Option<Shown>,
        remaining: Option<usize>,
    ) -> Result<Listed> {
        let listed = self.found(job, remaining).await?;
        let key = server_copy::copy_destination_key(job);
        let shown = match &self.state {
            State::Complete(found) => found.get(key.as_ref()).and_then(|found| found.1),
            State::Following(follower) => follower.shown(&key),
            _ => None,
        };
        Ok(self.engine.compare_listed(listed, shown, source))
    }

    async fn found(&mut self, job: &Download, remaining: Option<usize>) -> Result<Listed> {
        let key = server_copy::copy_destination_key(job);
        let key = key.as_ref();
        let args = &self.engine.args;
        let beneath = key.starts_with(self.prefix.as_str());
        // An absence a listing shows is relied on only where the policy
        // may: `discovery::rely`.
        let trusted = discovery::trusts_listed_absence_of(args, key);
        Ok(match &mut self.state {
            State::Waiting | State::Unknown => Listed::Unknown,
            State::Empty => {
                if beneath
                    && discovery::trusts_empty_prefix(args)
                    && discovery::trusts_absence_of(args, key)
                {
                    Listed::Absent
                } else {
                    Listed::Unknown
                }
            }
            State::Complete(found) => match found.get(key) {
                Some((size, _)) => Listed::Present(*size),
                None if beneath && trusted => Listed::Absent,
                None => Listed::Unknown,
            },
            State::Following(follower) => {
                if !beneath {
                    return Ok(Listed::Unknown);
                }
                let store = listing::S3 {
                    client: self.engine.client.clone(),
                    bucket: self.bucket.clone(),
                    divides: true,
                };
                match follower.lookup(&store, key, remaining).await {
                    Ok(Listed::Absent) if !trusted => Listed::Unknown,
                    Ok(listed) => listed,
                    Err(Stopped::Fatal(error))
                        if follower.unordered
                            && self
                                .started
                                .as_ref()
                                .is_some_and(|started| started.distrust()) =>
                    {
                        self.engine.progress.warning(&format!(
                            "{}; checking each destination key with its own request instead",
                            error.root_cause()
                        ));
                        Listed::Unknown
                    }
                    Err(Stopped::Fatal(error)) => return Err(error),
                    Err(Stopped::Later(error)) => {
                        self.engine.progress.warning(&format!(
                            "S3 destination listing stopped; each destination key it did not reach is checked with its own request: {error:#}"
                        ));
                        Listed::Unknown
                    }
                }
            }
        })
    }
}

/// Why the listing that follows the jobs stopped.
#[derive(Debug)]
pub(super) enum Stopped {
    /// One of the pages a copy awaits before it starts: a destination that
    /// cannot be listed fails the copy.
    Fatal(anyhow::Error),
    /// A later page: the keys it did not reach are asked about.
    Later(anyhow::Error),
}

/// A listing of the destination that follows the jobs' keys, as
/// `discovery::Walk` follows a plan: each request starts at the next key to
/// decide or continues the page before, and the listing stops once its pages
/// decide too few keys to be worth their cost.
pub(super) struct Follower {
    prefix: String,
    /// The page in hand: its keys, in order, and their sizes.
    entries: Vec<(String, Found)>,
    /// The page shows the keys after `floor`, up to `passed` or, when
    /// `complete`, to the end of the prefix. `None` before the first page
    /// of a stretch.
    floor: Option<String>,
    passed: String,
    complete: bool,
    token: Option<String>,
    /// Keys the page in hand has decided.
    saved: usize,
    /// Keys by which the pages so far fell short of paying their way.
    shortfall: usize,
    pages: usize,
    stopped: bool,
    unordered: bool,
    /// Whether keys are asked about in any order, not only in theirs.
    any_order: bool,
}

impl Follower {
    pub(super) fn new(prefix: String) -> Self {
        Self {
            prefix,
            entries: Vec::new(),
            floor: None,
            passed: String::new(),
            complete: false,
            token: None,
            saved: 0,
            shortfall: 0,
            pages: 0,
            stopped: false,
            unordered: false,
            any_order: false,
        }
    }

    /// Keys are asked about in any order, as a mapping lists them.
    pub(super) fn in_any_order(mut self) -> Self {
        self.any_order = true;
        self
    }

    /// What the page in hand shows of the object at `key`.
    fn shown(&self, key: &str) -> Option<Shown> {
        let found = self
            .entries
            .binary_search_by(|(listed, _)| listed.as_str().cmp(key));
        self.entries[found.ok()?].1 .1
    }

    pub(super) fn restart(&mut self) {
        self.entries.clear();
        self.floor = None;
        self.passed.clear();
        self.complete = false;
        self.token = None;
    }

    /// What the listing says about `key`. Keys are asked about in order
    /// since the last restart, but for a directory marker that waited for
    /// the keys beneath it. `remaining` is the number of keys still to come
    /// after it, if known.
    pub(super) async fn lookup(
        &mut self,
        store: &impl Store,
        key: &str,
        remaining: Option<usize>,
    ) -> Result<Listed, Stopped> {
        // A key too long for S3 fails on its own when it is copied. A
        // listing asked to start there might be refused.
        if self.stopped || key.len() > discovery::MAX_KEY {
            return Ok(Listed::Unknown);
        }
        loop {
            if let Some(floor) = &self.floor {
                if key <= floor.as_str() {
                    if !self.any_order {
                        // Behind the listing: a directory marker that
                        // waited for the keys beneath it.
                        return Ok(Listed::Unknown);
                    }
                    // A mapping's keys come in any order. The page in hand
                    // is left behind like one that did not reach the key,
                    // and the listing starts again at this key, unless
                    // such pages have decided too few keys to be worth
                    // their cost.
                    self.shortfall =
                        (self.shortfall + discovery::KEYS_PER_PAGE).saturating_sub(self.saved);
                    if self.shortfall > discovery::SLACK_PAGES * discovery::KEYS_PER_PAGE {
                        self.stopped = true;
                        return Ok(Listed::Unknown);
                    }
                    self.saved = 0;
                    self.restart();
                    continue;
                }
                if self.complete || key <= self.passed.as_str() {
                    self.saved += 1;
                    let found = self
                        .entries
                        .binary_search_by(|(listed, _)| listed.as_str().cmp(key));
                    return Ok(match found {
                        Ok(at) => Listed::Present(self.entries[at].1 .0),
                        Err(_) => Listed::Absent,
                    });
                }
                // The page in hand does not reach the key. Pages that
                // decide few keys cost more than the HEADs they save.
                self.shortfall =
                    (self.shortfall + discovery::KEYS_PER_PAGE).saturating_sub(self.saved);
                let undecided = remaining.map_or(usize::MAX, |more| more.saturating_add(1));
                if self.shortfall > undecided.min(discovery::SLACK_PAGES * discovery::KEYS_PER_PAGE)
                {
                    self.stopped = true;
                    return Ok(Listed::Unknown);
                }
            }
            // A continuation token is how providers page fastest, so keep
            // to it while pages pay their way. After one that did not,
            // start again at this key to skip the destination keys before
            // it.
            let start = discovery::predecessor(key);
            let skip = self.floor.is_none()
                || (self.saved < discovery::KEYS_PER_PAGE && start.as_str() > self.passed.as_str());
            let token = self.token.take().filter(|_| !skip);
            let after = match &token {
                Some(_) => self.passed.clone(),
                None => start,
            };
            let page = store
                .page(
                    &self.prefix,
                    false,
                    token.as_deref(),
                    token.is_none().then_some(after.as_str()),
                )
                .await
                .and_then(|page| {
                    anyhow::ensure!(
                        page.entries
                            .iter()
                            .all(|entry| entry.key.starts_with(self.prefix.as_str())),
                        "S3 listing returned a key outside the requested prefix"
                    );
                    // The keys after a last page are absent only if the
                    // page says that it is the last.
                    page.ensure_decided()?;
                    Ok(page)
                });
            let page = match page {
                Ok(page) => page,
                Err(error) => {
                    self.stopped = true;
                    return Err(if self.pages < discovery::PAGES_BEFORE_COPY {
                        Stopped::Fatal(error)
                    } else {
                        Stopped::Later(error)
                    });
                }
            };
            self.pages += 1;
            if !discovery::in_key_order(&page, &after) {
                // A key's place in this provider's listing says nothing
                // about the keys around it; stop or restart the copy so
                // earlier decisions made from this order cannot stand.
                self.stopped = true;
                self.unordered = true;
                return Err(Stopped::Fatal(Misordered.into()));
            }
            self.saved = 0;
            self.complete = page.next.is_none();
            self.token = page.next;
            self.passed = page
                .entries
                .last()
                .map_or_else(|| after.clone(), |entry| entry.key.clone());
            self.floor = Some(after);
            self.entries = page.entries.into_iter().map(found).collect();
        }
    }
}
