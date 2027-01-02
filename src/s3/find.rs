//! `syq find` and `syq ls` on S3.
//!
//! Roots are found with listings alone, so that `s3:ListBucket` suffices
//! unless an expression or `--include` asks for metadata that only a HEAD
//! request returns. A listing to a depth reads directory by directory with
//! the delimiter `/` (`levels`); without one it lists every key under the
//! root, divided among requests as copies do, and reports the directories
//! that the keys imply. A `path glob` or `path =` condition joined to the
//! rest of `--where` with `and` narrows those requests; the whole expression
//! is still evaluated on every entry.
//!
//! Records stream while the listing runs. Objects that need metadata or tags
//! queue for a slot within the adaptive request limit that copies use
//! (`tuning`), and print in the order they were listed. Listing pauses while
//! the queue is full.
use super::{
    client, listing, local,
    lookups::{Lookups, AHEAD},
    tuning::Permit,
};
use crate::cli::Args;
use crate::expression::{Facts, ListingFields, Need, PathToken, Policy};
use crate::native_find::{Matches, Options, Record};
use crate::proto::Kind;
use anyhow::{bail, Context, Result};
use futures_util::{StreamExt, TryStreamExt};
use listing::engine::{self, levels, Entry, Page, Store};
use listing::pattern::Pattern;
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    io::Write,
    sync::atomic::AtomicUsize,
    task::{Poll, Waker},
};
use tokio::sync::mpsc::UnboundedSender;

/// The most objects looked up under `--limit` beyond the matches still wanted.
const LIMIT_AHEAD: usize = 32;
/// Delimiter requests a filtered listing may spend looking past a first page
/// in which every object is in an ignored directory, as copies do.
const LOOKAHEAD_PROBES: usize = 4;

/// A search root: an object listed by itself, or a directory prefix, empty
/// or ending with `/`. `display` is how output shows it.
pub(super) enum Root {
    Object { entry: Entry, display: Vec<u8> },
    Directory { prefix: String, display: Vec<u8> },
}

pub(crate) fn run(args: &Args, options: &Options, out: &mut impl Write) -> Result<()> {
    let mut storage = args.storage.options.clone().context("S3 listing options")?;
    options.check_fields(true)?;
    if options.depth == Some(0) {
        bail!("--depth must be at least 1");
    }
    let base = local::key_path(crate::native_find::root_display(
        options
            .root
            .as_deref()
            .or(options.cwd.as_deref())
            .unwrap_or(b"."),
    ))?;
    let fixed = args
        .transfer
        .tuning_options
        .and_then(|tuning| tuning.s3_requests)
        .map(|requests| requests.min(256));
    let mut policy = Policy::compile_listing(options.where_expression.as_deref())?;
    policy.now = options.expression_now;
    let directories = policy.may_select_s3_directory();
    let pushdown = policy.s3_path_pushdown();
    let ignore = crate::scan::build_ignore(&options.ignore)?;
    // The listing gives every field but stored metadata, and a kind other
    // than "file" for an object, which only an explicit --include asks for.
    let heads = options
        .include
        .as_ref()
        .is_some_and(|fields| fields.iter().any(|field| field.needs_s3_head()));
    let requirements = policy.requirements();
    let lookups = heads || requirements.needs_s3_head || requirements.needs_s3_tags;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let (client, note, requests) = Lookups::connect(&mut storage, fixed).await?;
            if let Some(note) = note {
                crate::output::diagnostic!("syq find: {note}");
            }
            let store = listing::S3 {
                client,
                bucket: storage.bucket.as_str().into(),
                divides: listing::lists_in_byte_order(storage.endpoint.as_deref(), &storage.bucket),
            };
            // Find every root before writing anything, so that a missing
            // one fails before any output.
            let mut roots = Vec::new();
            if options.paths.is_empty() {
                roots.push(Root::Directory {
                    prefix: directory_prefix(&base),
                    display: Vec::new(),
                });
            }
            for path in &options.paths {
                roots.push(resolve(&store, &base, path).await?);
            }
            // Resolving the base (implicit or ".") needs no request. Check
            // its listing permission once when the walk will skip it.
            if options.limit == Some(0)
                && roots.iter().any(
                    |root| matches!(root, Root::Directory { display, .. } if display.is_empty()),
                )
            {
                store.first_keys(&directory_prefix(&base)).await?;
            }
            let finder = Finder {
                store: &store,
                // What is printed cannot be taken back, so the order has to be certain. And
                // a limit asks for the first that are listed.
                endpoint: storage.endpoint.clone(),
                unlimited: options.limit.is_none(),
                matches: RefCell::new(Matches::new(options, true)),
                found: Cell::new(false),
                policy,
                directories,
                pushdown,
                ignore,
                depth: options.depth,
                concurrency: fixed.unwrap_or(client::LISTING_REQUESTS),
                fixed: fixed.is_some(),
                requests,
                heads,
                lookups,
                out: RefCell::new(out),
            };
            for root in roots {
                if finder.matches.borrow().full() {
                    break;
                }
                if let Err(error) = finder.list(root).await {
                    if error.is::<LimitReached>() {
                        break;
                    }
                    return Err(error);
                }
            }
            finder
                .matches
                .borrow_mut()
                .finish(&mut **finder.out.borrow_mut())?;
            finder.out.borrow_mut().flush()?;
            if !finder.found.get()
                && options.depth == Some(1)
                && options.paths.is_empty()
                && options.cwd.is_some()
                && options.limit != Some(0)
                && options.ignore.is_empty()
                && options.where_expression.is_none()
                && !matches!(options.format, crate::native_find::Format::Json | crate::native_find::Format::Null)
            {
                if let Some(split) = super::report::separate_key(&storage, &base) {
                    crate::output::diagnostic!(
                        "syq: No entries under this prefix. To check for an object with this name, use syq ls --on {split}"
                    );
                }
            }
            Ok(())
        })
        .inspect_err(|error| super::report::explain_error(args, error))
}

fn directory_prefix(key: &str) -> String {
    if key.is_empty() {
        String::new()
    } else {
        format!("{key}/")
    }
}

/// The root `path` names beneath `base`, found with listings only: a path
/// ending with `/` names a directory; another names the object of that key
/// if there is one, else the directory.
///
/// A store that lists only prefixes ending with `/` finds the object in a
/// listing of the directory that holds it, which can take many requests, so
/// there the directory is looked for first and is chosen if it holds keys.
pub(super) async fn resolve(store: &listing::S3, base: &str, path: &[u8]) -> Result<Root> {
    let display = crate::native_find::root_display(path).to_vec();
    if display.is_empty() {
        return Ok(Root::Directory {
            prefix: directory_prefix(base),
            display,
        });
    }
    let key = local::join(base, &local::key_path(&display)?);
    let shown = crate::output::display_name(path);
    let prefix = format!("{key}/");
    let object = !path.ends_with(b"/");
    let mut refused = None;
    if object && !store.slash_only() {
        match levels::exact(store, &key).await {
            Ok((Some(entry), _)) => return Ok(Root::Object { entry, display }),
            Ok((None, true)) => return Ok(Root::Directory { prefix, display }),
            Ok((None, false)) => {}
            // A policy that lets you list only the prefix `key/` refuses
            // a listing of `key`.
            Err(error) if denied(&error) => refused = Some(error),
            Err(error) => return Err(error),
        }
    }
    if holds_keys(store, &prefix).await? {
        return Ok(Root::Directory { prefix, display });
    }
    if object && store.slash_only() {
        if let Some(entry) = engine::exact_in_directory(store, &key).await? {
            return Ok(Root::Object { entry, display });
        }
    }
    if let Some(error) = refused {
        return Err(error.context(format!(
            "cannot list {shown}: no objects under {prefix:?}, and listing {key:?} to look for the object was refused"
        )));
    }
    bail!("cannot list {shown}: no S3 object {key:?}, and no objects under {prefix:?}");
}

/// Whether any key starts with `prefix`, which ends with `/`.
pub(super) async fn holds_keys(store: &listing::S3, prefix: &str) -> Result<bool> {
    let mut page = store.first_keys(prefix).await?;
    while page.entries.is_empty() {
        let Some(token) = page.next.take() else {
            return Ok(false);
        };
        page = engine::read(store, prefix, false, Some(&token)).await?;
    }
    Ok(true)
}

/// Whether a request failed because a policy refused it.
pub(super) fn denied(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<client::RequestFailure>()
        .is_some_and(client::RequestFailure::denied)
}

struct Finder<'a, W> {
    store: &'a listing::S3,
    endpoint: Option<String>,
    unlimited: bool,
    matches: RefCell<Matches>,
    found: Cell<bool>,
    policy: Policy,
    directories: bool,
    pushdown: Vec<Vec<PathToken>>,
    ignore: Option<ignore::gitignore::Gitignore>,
    depth: Option<u32>,
    /// Listing requests at a time.
    concurrency: usize,
    /// Whether the user fixed the number of requests, which then covers
    /// listings and lookups together.
    fixed: bool,
    requests: Lookups,
    /// Whether every object needs a HEAD request for its output fields.
    heads: bool,
    /// Whether any object may need a HEAD or tagging request.
    lookups: bool,
    out: RefCell<&'a mut W>,
}

/// What narrowing a root's listing to the pushed-down path patterns gives.
enum Narrowed {
    /// List keys matching this pattern.
    Pattern(Pattern),
    /// Nothing beneath the root can match.
    Nothing,
    /// The patterns do not narrow the listing.
    Everything,
}

impl<W: Write> Finder<'_, W> {
    async fn list(&self, root: Root) -> Result<()> {
        let (prefix, display) = match root {
            Root::Object { entry, display } => {
                if crate::scan::selected_file_is_ignored(self.ignore.as_ref(), &display) {
                    return Ok(());
                }
                let state = State::new(self, String::new(), display.clone());
                let path = display.clone();
                return state
                    .run(async {
                        state.object(entry, path);
                        state.check()
                    })
                    .await;
            }
            Root::Directory { prefix, display } => (prefix, display),
        };
        let narrowed = self.narrow(&prefix, &display)?;
        if matches!(narrowed, Narrowed::Nothing) {
            return Ok(());
        }
        let pattern = match narrowed {
            Narrowed::Pattern(pattern) => Some(pattern),
            _ => None,
        };
        if let Some(depth) = self.depth {
            let state = State::new(self, prefix.clone(), display);
            let ignore = self.ignore.as_ref();
            let descend = |child: &str| {
                let relative = &child[prefix.len()..child.len() - 1];
                !ignore.is_some_and(|ignore| {
                    crate::scan::path_is_ignored(ignore, relative.as_bytes(), true)
                }) && pattern
                    .as_ref()
                    .is_none_or(|pattern| pattern.may_match_under(child))
            };
            let paced = state.paced(&prefix, true);
            return state
                .run(levels::walk(
                    &paced,
                    &prefix,
                    depth,
                    self.concurrency,
                    &descend,
                    |found| {
                        match found {
                            levels::Found::Object(entry) => state.key(entry, false),
                            levels::Found::Directory(prefix) => {
                                if self.directories {
                                    state.directory(&prefix[state.prefix.len()..prefix.len() - 1]);
                                }
                            }
                        }
                        state.check()
                    },
                ))
                .await;
        }
        if self.unlimited && !self.fixed {
            self.requests.expect_pages();
        }
        let mut pattern = pattern;
        let mut concurrency = self.concurrency;
        let mut ordered = true;
        loop {
            let state = State::new(self, prefix.clone(), display.clone());
            let paced = state.paced(&prefix, ordered);
            let result = match &pattern {
                Some(pattern) => {
                    state
                        .run(engine::enumerate(&paced, pattern, concurrency, |entry| {
                            state.key(entry, true);
                            state.check()
                        }))
                        .await
                }
                None => {
                    let ignore = self.ignore.as_ref();
                    let subtree = |key: &str, directory: bool| {
                        ignored_boundary(ignore?, &prefix, key, directory)
                    };
                    let prune = self.ignore.as_ref().map(|_| engine::Prune {
                        subtree: &subtree,
                        probes: AtomicUsize::new(if concurrency == 1 {
                            0
                        } else {
                            LOOKAHEAD_PROBES
                        }),
                    });
                    state
                        .run(async {
                            let pruned = engine::enumerate_prefix(
                                &paced,
                                &prefix,
                                concurrency,
                                prune.as_ref(),
                                |entry| {
                                    state.key(entry, true);
                                    state.check()
                                },
                            )
                            .await?;
                            if self.directories {
                                // A pruned directory was not listed, but its
                                // parents exist.
                                for directory in pruned {
                                    state.parents(&directory[prefix.len()..]);
                                }
                            }
                            state.check()
                        })
                        .await
                }
            };
            let Err(error) = result else {
                return Ok(());
            };
            // Divided and narrowed listings fail where a policy allows
            // listing only the prefix itself, and divided ones where keys
            // arrive out of order; a listing of the prefix one page after
            // another without lookahead probes does not. Start over if nothing
            // was printed yet.
            let denied = denied(&error)
                && (state.discovery_denied.get()
                    || error.downcast_ref::<engine::PartFailed>().is_some());
            if (pattern.is_none() && concurrency == 1)
                || !(denied || engine::is_out_of_order(&error))
            {
                return Err(error);
            }
            super::surprises::listed_out_of_order(&error, !state.printed.get());
            if state.printed.get() {
                if concurrency > 1 {
                    let why = match denied {
                        true => ", as a policy that lets you list only the prefix itself requires",
                        false => "",
                    };
                    return Err(error.context(format!(
                        "to list the prefix one page after another{why}, rerun with --performance-tuning s3-requests=1"
                    )));
                }
                return Err(error);
            }
            // Without ranges, it can still list by directory.
            if ordered && !denied && pattern.is_none() && self.ignore.is_none() {
                ordered = false;
                continue;
            }
            pattern = None;
            concurrency = 1;
        }
    }

    /// Narrow the listing of the directory `prefix`, shown as `display`, to
    /// the most selective pushed-down pattern.
    fn narrow(&self, prefix: &str, display: &[u8]) -> Result<Narrowed> {
        let mut best: Option<(Pattern, (usize, usize))> = None;
        for tokens in &self.pushdown {
            // Emitted paths are `display/relative`; keys are
            // `prefix/relative`.
            let mut rest = tokens.as_slice();
            if !display.is_empty() {
                let Ok(display) = std::str::from_utf8(display) else {
                    continue;
                };
                let mut fits = true;
                for c in display.chars().chain(['/']) {
                    match rest.split_first() {
                        Some((PathToken::Literal(literal), tail)) if *literal == c => rest = tail,
                        Some((PathToken::Literal(_), _)) | None => return Ok(Narrowed::Nothing),
                        Some(_) => {
                            fits = false;
                            break;
                        }
                    }
                }
                if !fits {
                    continue;
                }
            }
            if rest.is_empty() {
                return Ok(Narrowed::Nothing);
            }
            // When the expression may select directories, broaden the pattern
            // because a directory is reported from keys beneath it and a
            // marker key ends with '/'.
            let mut tokens = rest.to_vec();
            if self.directories {
                tokens.push(PathToken::Recursive);
            }
            let pattern = Pattern::from_tokens(prefix, &tokens)?;
            let narrowing = pattern
                .components
                .iter()
                .position(|part| part.recursive())
                .map(|at| (at, pattern.components[at].literal_prefix().len()))
                .unwrap_or((pattern.components.len(), 0));
            if best.as_ref().is_none_or(|(_, score)| narrowing > *score) {
                best = Some((pattern, narrowing));
            }
        }
        let floor = (prefix.matches('/').count(), 0);
        Ok(match best {
            Some((pattern, score)) if score > floor => Narrowed::Pattern(pattern),
            _ => Narrowed::Everything,
        })
    }

    fn ignored(&self, relative: &str, directory: bool) -> bool {
        self.ignore.as_ref().is_some_and(|ignore| {
            crate::scan::path_is_ignored(ignore, relative.as_bytes(), directory)
        })
    }
}

/// The byte length of the topmost ignored directory holding `key`, or of
/// `key` when it names an ignored directory.
fn ignored_boundary(
    ignore: &ignore::gitignore::Gitignore,
    prefix: &str,
    key: &str,
    directory: bool,
) -> Option<usize> {
    let relative = key.strip_prefix(prefix)?;
    let relative = if directory {
        relative.trim_end_matches('/')
    } else {
        relative
    };
    for (at, _) in relative.match_indices('/') {
        if ignore.matched(&relative[..at], true).is_ignore() {
            return Some(prefix.len() + at);
        }
    }
    (directory && !relative.is_empty() && ignore.matched(relative, true).is_ignore())
        .then_some(prefix.len() + relative.len())
}

/// A listed object waiting for metadata or tags.
struct Queued {
    entry: Entry,
    path: Vec<u8>,
    /// The first lookup reached by the filter, or HEAD for output alone.
    need: Need,
}

/// One root's listing: what it printed and queued, and the directories it
/// reported.
struct State<'a, 'f, W> {
    finder: &'a Finder<'f, W>,
    prefix: String,
    display: Vec<u8>,
    queue: RefCell<VecDeque<Queued>>,
    /// Objects taken off the queue whose lookups have not been printed.
    in_flight: Cell<usize>,
    /// Objects that did not match once they were looked up.
    missed: Cell<usize>,
    waker: RefCell<Option<Waker>>,
    room: tokio::sync::Notify,
    done: Cell<bool>,
    printed: Cell<bool>,
    discovery_denied: Cell<bool>,
    failed: RefCell<Option<anyhow::Error>>,
    directories: RefCell<HashSet<String>>,
}

impl<'a, 'f, W: Write> State<'a, 'f, W> {
    fn new(finder: &'a Finder<'f, W>, prefix: String, display: Vec<u8>) -> Self {
        Self {
            finder,
            prefix,
            display,
            queue: RefCell::default(),
            in_flight: Cell::new(0),
            missed: Cell::new(0),
            waker: RefCell::default(),
            room: tokio::sync::Notify::new(),
            done: Cell::new(false),
            printed: Cell::new(false),
            discovery_denied: Cell::new(false),
            failed: RefCell::default(),
            directories: RefCell::default(),
        }
    }

    fn paced<'s>(&'s self, root: &'s str, ordered: bool) -> Paced<'s, 'a, 'f, W> {
        Paced {
            state: self,
            root,
            ordered,
        }
    }

    /// Run the listing alongside any attribute lookups its objects need.
    async fn run(&self, producer: impl std::future::Future<Output = Result<()>>) -> Result<()> {
        let producer = async {
            let result = producer.await;
            self.done.set(true);
            if let Some(waker) = self.waker.borrow_mut().take() {
                waker.wake();
            }
            result?;
            self.check()
        };
        if !self.finder.lookups {
            return producer.await;
        }
        tokio::try_join!(producer, self.lookups())?;
        Ok(())
    }

    fn path(&self, relative: &str) -> Vec<u8> {
        crate::fsops::join(&self.display, relative.as_bytes())
    }

    /// Report a listed key. With `parents`, also report the directories
    /// above it beneath the root that were not reported yet.
    fn key(&self, entry: Entry, parents: bool) {
        let Some(relative) = entry.key.strip_prefix(&self.prefix) else {
            return;
        };
        if relative.is_empty() {
            // The root's own marker.
            return;
        }
        if parents && self.finder.directories {
            self.parents(relative);
        }
        if client::is_directory_marker(&entry.key, entry.size) {
            if !parents && self.finder.directories {
                self.directory(relative.trim_end_matches('/'));
            }
            return;
        }
        if self.finder.ignored(relative, false) {
            return;
        }
        let path = self.path(relative);
        self.object(entry, path);
    }

    /// Report the directories that hold `relative`, from the top down, and
    /// the directory itself if it ends with `/`.
    fn parents(&self, relative: &str) {
        let mut new = Vec::new();
        {
            let mut known = self.directories.borrow_mut();
            for (at, _) in relative
                .match_indices('/')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                let directory = &relative[..at];
                if !known.insert(directory.to_owned()) {
                    break;
                }
                new.push(at);
            }
        }
        for at in new.into_iter().rev() {
            self.directory(&relative[..at]);
        }
    }

    fn directory(&self, relative: &str) {
        if relative.is_empty() || self.finder.ignored(relative, true) {
            return;
        }
        let path = self.path(relative);
        let result = (|| {
            if self
                .finder
                .policy
                .selects_listing_known(Facts::S3Directory, &path)?
                != Some(true)
            {
                return Ok(());
            }
            self.print(&Record::new(&path, Kind::Dir), None, None)
        })();
        self.keep(result);
    }

    fn object(&self, entry: Entry, path: Vec<u8>) {
        let result = (|| {
            let need = match select_object(&self.finder.policy, &entry, &path, None, None, None) {
                Ok(false) => return Ok(()),
                Ok(true) if !self.finder.heads => return self.print_object(&path, &entry, None),
                Ok(true) => Need::Head,
                Err(error) => error.downcast::<Need>()?,
            };
            // Without the lookup worker, nothing would take it off the queue.
            anyhow::ensure!(
                self.finder.lookups,
                "internal error: {:?} needs an unplanned S3 request",
                entry.key
            );
            self.queue
                .borrow_mut()
                .push_back(Queued { entry, path, need });
            if let Some(waker) = self.waker.borrow_mut().take() {
                waker.wake();
            }
            Ok(())
        })();
        self.keep(result);
    }

    /// The error a report kept, which ends the listing.
    fn check(&self) -> Result<()> {
        match self.failed.borrow_mut().take() {
            Some(error) => Err(error),
            None if self.finder.matches.borrow().full() => Err(LimitReached.into()),
            None => Ok(()),
        }
    }

    /// Keep the first error of a report, which ends the listing.
    fn keep(&self, result: Result<()>) {
        if let Err(error) = result {
            self.failed.borrow_mut().get_or_insert(error);
        }
    }

    fn print(&self, record: &Record, size: Option<u64>, time: Option<(i64, u32)>) -> Result<()> {
        // A named object is at depth one, like a direct child of a search root.
        let depth = || {
            let relative = &record.path[self.display.len()..];
            let relative = relative.strip_prefix(b"/").unwrap_or(relative);
            relative.iter().filter(|&&b| b == b'/').count() + 1
        };
        let mut matches = self.finder.matches.borrow_mut();
        matches.push(
            &mut **self.finder.out.borrow_mut(),
            record,
            depth,
            size,
            time,
        )?;
        self.printed.set(true);
        self.finder.found.set(true);
        if matches.full() {
            return Err(LimitReached.into());
        }
        Ok(())
    }

    fn print_object(
        &self,
        path: &[u8],
        entry: &Entry,
        object: Option<&client::Object>,
    ) -> Result<()> {
        let metadata = object.and_then(|object| object.metadata.as_ref());
        let kind = object.map_or(Kind::File, client::Object::entry_kind);
        self.print(
            &Record {
                path,
                kind,
                size: (kind == Kind::File).then_some(entry.size),
                mtime: metadata.map(|metadata| metadata.mtime),
                s3_last_modified: entry.last_modified.map(|(seconds, _)| seconds),
                etag: entry.etag.as_deref(),
                mode: metadata.map(|metadata| metadata.mode & 0o7777),
                uid: metadata.map(|metadata| metadata.uid),
                gid: metadata.map(|metadata| metadata.gid),
                ctime: None,
                link_target: None,
            },
            // The listed size, so that a HEAD request for output fields
            // does not change the order.
            Some(entry.size),
            entry.last_modified,
        )
    }

    /// The matches still wanted under a streaming limit.
    fn wanted(&self) -> Option<usize> {
        self.finder.matches.borrow().streaming_limit()
    }

    /// Wait until the lookup queue has room. Under a streaming limit, wait
    /// while the objects queued or being looked up could reach it, so that
    /// a slow lookup does not let the listing read ahead.
    async fn room(&self) {
        loop {
            let notified = self.room.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let room = self.wanted().unwrap_or(AHEAD).clamp(1, AHEAD);
            if self.queue.borrow().len() + self.in_flight.get() < room {
                return;
            }
            notified.await;
        }
    }

    /// Fetch fields reached by queued objects and print the matches.
    async fn lookups(&self) -> Result<()> {
        let queued = futures_util::stream::poll_fn(|context| {
            // Under a streaming limit, look up as many objects as are still
            // wanted, in case they all match, and a few more once some did
            // not. The loop below polls again after each object it takes,
            // which is the only thing that makes room here.
            let ahead = self.wanted().map_or(AHEAD, |wanted| {
                let more = self.missed.get().min(LIMIT_AHEAD);
                wanted.saturating_add(more).clamp(1, AHEAD)
            });
            if self.in_flight.get() >= ahead {
                return Poll::Pending;
            }
            if let Some(queued) = self.queue.borrow_mut().pop_front() {
                self.in_flight.set(self.in_flight.get() + 1);
                self.room.notify_waiters();
                return Poll::Ready(Some(queued));
            }
            if self.done.get() {
                return Poll::Ready(None);
            }
            *self.waker.borrow_mut() = Some(context.waker().clone());
            Poll::Pending
        });
        // One object at a time waits for its first slot, ahead of `buffered`.
        // Results wait there for those before them. It never fills, since
        // `ahead` counts the waiting object too: if it did, a slot handed to
        // that object would go unused.
        let mut results = std::pin::pin!(queued
            .then(|queued| async move { (queued, self.finder.requests.slot().await) })
            .map(|(queued, slot)| self.load(queued, slot))
            .buffered(AHEAD));
        while let Some(result) = results.try_next().await? {
            match result {
                Some((entry, path, object)) => {
                    self.print_object(&path, &entry, object.as_ref())?;
                }
                None => self.missed.set(self.missed.get() + 1),
            }
            self.in_flight.set(self.in_flight.get() - 1);
            self.room.notify_waiters();
        }
        Ok(())
    }

    /// Look up what `queued` needs. `slot` is for the first request.
    async fn load(
        &self,
        queued: Queued,
        slot: Permit,
    ) -> Result<Option<(Entry, Vec<u8>, Option<client::Object>)>> {
        let Queued {
            entry,
            path,
            mut need,
        } = queued;
        let Finder {
            store, requests, ..
        } = self.finder;
        let mut first = Some(slot);
        let (mut early_head, mut early_tags) = (None, None);
        // User metadata is read from the HEAD response as sent. syq's stored
        // Unix metadata is decoded only when a field or the output needs it,
        // so that metadata syq cannot decode does not stop `s3_meta`.
        let mut head = None;
        let mut object = None;
        let mut tags = None;
        let no_metadata = HashMap::new();
        loop {
            // Where both lookups are needed in any case, the second starts
            // now. What it gives counts only once the expression gets to it,
            // so everything ends as if it had followed the first.
            match need {
                Need::HeadAndTags => {
                    early_tags.get_or_insert_with(|| self.tags(&entry.key, None));
                    need = Need::Head;
                }
                Need::TagsAndHead => {
                    if head.is_none() {
                        early_head.get_or_insert_with(|| requests.head(store, &entry.key, None));
                    }
                    need = Need::Tags;
                }
                _ => {}
            }
            // An object removed after it was listed ends its lookups.
            match need {
                Need::Head if head.is_none() => {
                    let lookup = early_head
                        .take()
                        .unwrap_or_else(|| requests.head(store, &entry.key, first.take()));
                    let Some(output) = lookup.await? else {
                        return Ok(None);
                    };
                    head = Some(output);
                }
                Need::Head => {
                    anyhow::ensure!(
                        object.is_none(),
                        "internal error: {:?} needs S3 metadata again",
                        entry.key
                    );
                    object = head
                        .as_ref()
                        .map(|head| client::from_head(&entry.key, head))
                        .transpose()?;
                }
                Need::Tags => {
                    let lookup = early_tags
                        .take()
                        .unwrap_or_else(|| self.tags(&entry.key, first.take()));
                    let Some(found) = lookup.await? else {
                        return Ok(None);
                    };
                    tags = Some(found);
                }
                Need::HeadAndTags | Need::TagsAndHead => unreachable!("one of them comes first"),
                Need::Xattr(_) | Need::HasXattr(_) => unreachable!("filesystem attribute on S3"),
            }
            let file = object.as_ref().map(|o| {
                let mut file = o.expression_file();
                file.s3_last_modified = entry.last_modified;
                file.size = Some(entry.size);
                file
            });
            let metadata = head
                .as_ref()
                .map(|head| head.metadata().unwrap_or(&no_metadata));
            match select_object(
                &self.finder.policy,
                &entry,
                &path,
                file.as_ref(),
                metadata,
                tags.as_ref(),
            ) {
                Ok(false) => return Ok(None),
                Ok(true) if self.finder.heads && object.is_none() => need = Need::Head,
                Ok(true) => return Ok(Some((entry, path, object))),
                Err(error) => need = error.downcast::<Need>()?,
            }
        }
    }

    /// Start a request for the object's tags, as [`Lookups::head`] does for its
    /// metadata.
    fn tags(
        &self,
        key: &str,
        slot: Option<Permit>,
    ) -> impl Future<Output = Result<Option<HashMap<String, String>>>> {
        use aws_sdk_s3::error::ProvideErrorMetadata;
        let Finder {
            store, requests, ..
        } = self.finder;
        let key = key.to_owned();
        let request = (store.client.get_object_tagging())
            .bucket(&*store.bucket)
            .key(&key);
        requests.start(slot, async move {
            match request.send().await {
                Ok(output) => Ok(Some(
                    output
                        .tag_set
                        .into_iter()
                        .map(|tag| (tag.key, tag.value))
                        .collect(),
                )),
                // Other errors, including a missing bucket, fail the listing.
                Err(error) if error.code() == Some("NoSuchKey") => Ok(None),
                Err(error) => {
                    let detail = client::failure("S3 GetObjectTagging", &error);
                    Err(anyhow::Error::new(error.into_service_error())
                        .context(detail)
                        .context(format!("read S3 tags for {key:?}")))
                }
            }
        })
    }
}

fn select_object(
    policy: &Policy,
    entry: &Entry,
    path: &[u8],
    file: Option<&crate::expression::File>,
    metadata: Option<&HashMap<String, String>>,
    tags: Option<&HashMap<String, String>>,
) -> Result<bool> {
    let facts = file.map_or(
        Facts::S3Listing {
            size: entry.size,
            directory_marker: false,
            last_modified: entry.last_modified,
        },
        Facts::Complete,
    );
    policy.listing_match(
        facts,
        path,
        ListingFields::S3 {
            etag: entry.etag.as_deref(),
            storage_class: entry.storage_class.as_ref().map(|s| s.as_str()),
            metadata,
            tags,
        },
    )
}

/// Ends the producer and drops outstanding requests after the last requested match.
#[derive(Debug)]
struct LimitReached;
impl std::fmt::Display for LimitReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("find limit reached")
    }
}
impl std::error::Error for LimitReached {}

/// The store a root's listing reads through: it waits while the HEAD queue
/// is full, sends what was printed before each request, and notes refused
/// requests that an exact-prefix policy may deny.
struct Paced<'s, 'a, 'f, W> {
    state: &'s State<'a, 'f, W>,
    root: &'s str,
    ordered: bool,
}

impl<W: Write> Store for Paced<'_, '_, '_, W> {
    fn ordered(&self) -> bool {
        self.state.finder.store.ordered()
    }

    fn slash_only(&self) -> bool {
        self.state.finder.store.slash_only()
    }

    fn divides(&self) -> bool {
        self.state.finder.store.divides()
    }

    fn order(&self) -> Option<engine::Order> {
        let (finder, settled) = (self.state.finder, engine::Order::is_settled);
        let order = listing::order(finder.endpoint.as_deref(), &finder.store.bucket);
        order.filter(|order| finder.unlimited && settled(*order) && self.ordered)
    }

    fn tells_last(&self) -> bool {
        listing::tells_last(self.state.finder.endpoint.as_deref())
    }

    fn most_ranges(&self) -> Option<usize> {
        (!self.state.finder.fixed).then(client::range_requests)
    }

    fn round_trip(&self) -> Option<std::time::Duration> {
        self.state.finder.requests.round_trip()
    }

    fn unused(&self) -> usize {
        self.state.finder.requests.unused()
    }

    fn may_tell_order(&self) -> bool {
        let finder = self.state.finder;
        finder.unlimited
            && self.ordered
            && listing::may_tell_order(finder.endpoint.as_deref(), &finder.store.bucket)
    }

    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        let page = self
            .state
            .finder
            .store
            .page(prefix, delimiter, token, start_after);
        self.pace(prefix, delimiter, page).await
    }

    async fn keys(
        &self,
        prefix: &str,
        token: Option<&str>,
        start_after: Option<&str>,
        most: usize,
        begun: UnboundedSender<engine::Begun>,
    ) -> Result<engine::Keys> {
        let store = self.state.finder.store;
        // What is printed cannot be taken back. So a listing of one page is checked whole.
        let keys = store.pieces(prefix, token, start_after, most, (begun, true));
        self.pace(prefix, false, keys).await
    }
}

impl<W: Write> Paced<'_, '_, '_, W> {
    async fn pace<T>(
        &self,
        prefix: &str,
        delimiter: bool,
        page: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        self.state.room().await;
        self.state.finder.out.borrow_mut().flush()?;
        self.state.check()?;
        let _slot = match self.state.finder.fixed {
            true => Some(self.state.finder.requests.slot().await),
            false => None,
        };
        page.await.inspect_err(|error| {
            let denied = error
                .downcast_ref::<client::RequestFailure>()
                .is_some_and(client::RequestFailure::denied);
            if denied && (delimiter || prefix != self.root) {
                self.state.discovery_denied.set(true);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn listing_fields_request_only_the_next_reached_lookup() {
        let entry = Entry {
            key: "logs/a".into(),
            size: 3,
            last_modified: None,
            etag: Some("abc".into()),
            storage_class: Some(aws_sdk_s3::types::ObjectStorageClass::Standard),
            revision: None,
        };
        let policy = Policy::compile_listing(Some("etag = 'abc' and storage_class = 'STANDARD' and has_s3_tag('x') and s3_meta('y') = 'v'")).unwrap();
        let check = |meta, tags| select_object(&policy, &entry, b"logs/a", None, meta, tags);
        assert!(matches!(
            check(None, None).unwrap_err().downcast_ref::<Need>(),
            Some(Need::Tags)
        ));
        let tags = HashMap::from([("x".into(), String::new())]);
        assert!(matches!(
            check(None, Some(&tags)).unwrap_err().downcast_ref::<Need>(),
            Some(Need::Head)
        ));
        let meta = HashMap::from([("y".into(), "v".into())]);
        assert!(check(Some(&meta), Some(&tags)).unwrap());
        assert!(!check(None, Some(&HashMap::new())).unwrap());
    }

    #[test]
    fn only_operands_that_are_always_read_ask_for_both_lookups() {
        let entry = Entry {
            key: "a".into(),
            size: 3,
            last_modified: None,
            etag: None,
            storage_class: None,
            revision: None,
        };
        let need = |text: &str| {
            let policy = Policy::compile_listing(Some(text)).unwrap();
            let error = select_object(&policy, &entry, b"a", None, None, None).unwrap_err();
            format!("{:?}", error.downcast::<Need>().unwrap())
        };
        for (text, asked) in [
            ("s3_meta('a') = s3_tag('a')", "HeadAndTags"),
            ("(s3_meta('a') = 'x') != has_s3_tag('a')", "HeadAndTags"),
            (
                "size > 1B and not (s3_tag('a') != s3_meta('a'))",
                "TagsAndHead",
            ),
            ("s3_tag('a') between s3_meta('a') and 'x'", "TagsAndHead"),
            ("s3_meta('a') = 'x' and has_s3_tag('a')", "Head"),
            ("has_s3_tag('a') or s3_meta('a') = 'x'", "Tags"),
            ("coalesce(s3_tag('a'), s3_meta('a')) = 'x'", "Tags"),
            ("if(has_s3_tag('a'), s3_meta('a') = 'x', true)", "Tags"),
            ("s3_meta('a') between 'x' and s3_tag('a')", "Head"),
            ("s3_meta('a') = s3_meta('b')", "Head"),
        ] {
            assert_eq!(need(text), asked, "{text}");
        }
    }
}
#[cfg(test)]
mod lookup_tests;
