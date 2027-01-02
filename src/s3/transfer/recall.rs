//! Finding unchanged files from the listing and what earlier copies learned
//! ([`Seen`]), before the rest of a copy looks at them.
//!
//! An upload reads just the pages where the objects it expects would be, and
//! takes the files whose objects it finds there out of its plan. Only what a
//! page shows counts, so the order in which a service lists does not matter:
//! in another order than bytes, some pages show nothing useful. A key that
//! no page shows, or a page that cannot be read, leaves its files in the
//! plan, for the copy to check as it otherwise would.
//!
//! A download lists its source anyway, and looks at the records as it goes.
use super::super::{
    admission::{parallel, Concurrency},
    client,
    listing::{
        self,
        engine::{split::Expected, Page, Store},
    },
    local::{self, Source},
    report::{MatchBasis, Outcome},
    seen::{Seen, Shown, COMPARED, FEW, LARGE, UNKNOWN},
    tuning, Route,
};
use super::{
    discovery,
    discovery::{predecessor, Listed},
    server_copy::copy_destination_key,
    Download, Engine, Object, ObjectKind,
};
use crate::cli::{CopyCompare, IfExists, Location};
use crate::rooted::{RelativePath, Root, RootMetadata};
use anyhow::{ensure, Context, Result};
use futures_util::{stream, StreamExt, TryStreamExt};
use std::{
    borrow::Cow,
    cell::LazyCell,
    collections::HashMap,
    fs::File,
    future::Future,
    io::Read as _,
    os::{fd::AsRawFd as _, unix::fs::MetadataExt as _},
    pin::pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};

/// The most and the fewest keys to ask for on a page. A connection starts out
/// slowly, so over a long distance several small pages arrive sooner than a
/// full one. More of them than run at once would not.
const PAGE: usize = 1000;
const SMALL_PAGE: usize = 250;
/// A page asks for this many more keys for each expected one, so that others
/// among them do not cost another page.
const ROOM: usize = 20;
/// The part of a page's keys that must be expected ones for the page after it
/// to be worth waiting for: one in so many. The copy starts only when these pages have been read.
const DENSE: usize = 8;
/// The files of a plan to look at for how many are sent at once.
const FIRST: usize = 4096;
/// Connections are only opened ahead if the open-file limit leaves room for so many files at
/// once, for an upload besides those that the user asked for.
const ROOM_TO_SPARE: usize = 512;
/// So many connections are opened while a download lists its source. A small directory needs
/// no more to start all of its objects at once, and a large one gains little from more.
const EARLY: usize = 16;
/// Files to compare before listing where the others would be.
const TRIED: usize = 8;
/// Keys to look for before deciding whether to go on: about what full pages
/// sent at once show.
const STAGE: usize = client::LISTING_REQUESTS * (PAGE - PAGE / ROOM);
/// Objects that a listing beside another one can show beyond four times as many
/// as that has shown.
const FAR_MORE: usize = 10_000;
/// How many planned objects to look for among those that such a listing shows.
const LOOKS: usize = 2000;
/// How often to look whether such a listing is still of use.
const LOOK: Duration = Duration::from_millis(10);
/// Bytes in the target of a symlink, with a NUL, at the most on any system.
const LONGEST_TARGET: usize = 4096;
/// Files opened at once to check that they are still the ones planned.
const CHECKS: usize = 64;

impl Engine {
    /// Whether this copy can tell from what an earlier one learned, and the
    /// listing, that an object needs nothing. Only where that takes the
    /// metadata stored with it and no more: not its contents, nor a policy
    /// that judges what is there.
    fn remembers(&self) -> bool {
        self.goes_by_metadata() && !self.args.existing
    }
    /// The same, but also for `--only-existing`, which treats an object that is
    /// there as other copies do.
    fn goes_by_metadata(&self) -> bool {
        self.authorization.is_none()
            && !self.args.copy_policy.moving
            && !self.args.checksum
            && !self.args.hashing.transfer_integrity
            && !self.args.update
            && !self.args.ignore_existing
            && self.args.selection.expressions.update.is_none()
            && matches!(
                self.args.copy_policy.if_exists,
                None | Some(IfExists::Update)
            )
            && self.options.source_version.is_none()
    }
    /// Whether an object whose contents match can still need other metadata.
    fn matches_metadata(&self, explicit: Option<crate::mapping::Metadata>) -> bool {
        self.args.matching_meta_flags() | explicit.map_or(0, |m| m.apply_flags()) != 0
    }
    /// Whether that metadata can have changed though a listing shows the remembered
    /// `object` as it was. If the service's address does not tell which it is, the
    /// listing's response has.
    fn metadata_unsure(&self, explicit: Option<crate::mapping::Metadata>, object: &Object) -> bool {
        self.matches_metadata(explicit)
            && object.revision.is_none()
            && self.tuning.hides_new_metadata()
    }
    fn open_seen(&self, names: &str, plan: Option<usize>) -> Arc<Seen> {
        let endpoint = self.options.endpoint.as_deref();
        // Records of uploads and downloads differ in what they can show.
        let names = match self.options.route {
            Route::Download => format!("from {names}"),
            _ => format!("to {names}"),
        };
        Arc::new(Seen::open(endpoint, &self.options.bucket, &names, plan))
    }
    /// Remember what a request reported. `clock` is the service's time
    /// before the request was sent.
    pub(super) fn learn(&self, object: &Object, clock: i64) {
        // A dry run leaves no record.
        if let Some(seen) = self.seen.get().filter(|_| !self.args.dry_run) {
            seen.learn(object, clock);
        }
    }

    /// Look for the objects that an upload expects to find as they were. Returns
    /// whether that listed the destination.
    pub(super) async fn recall_uploads(&self, plan: &[Source]) -> Result<bool> {
        let few = plan.len() < FEW;
        let recalls =
            self.remembers() && (!few || plan.iter().any(|source| source.object_size() > LARGE));
        if recalls {
            let prefix = &self.destination_prefixes()?[0];
            let open = || self.open_seen(prefix, Some(plan.len()));
            self.seen.get_or_init(open);
        }
        // All of a new target has been expected.
        if !self.target_is_new() {
            self.expect_uploads(plan);
        }
        // For so few, it only tells which large files need not be read again.
        let Some(seen) = self.seen.get().filter(|_| recalls && !few) else {
            return Ok(false);
        };
        self.compare(seen);
        // Pruning lists the whole destination, which shows them too.
        if seen.is_empty() || self.args.delete || self.target_is_new() {
            return Ok(false);
        }
        // Of a changed file, that its object is still there tells as much.
        let find = |key: &str, metadata| seen.object(key, metadata);
        let mut keys: Vec<&str> = plan
            .iter()
            .filter(|source| {
                self.upload_matches(source, find)
                    || self.compared_upload(source, find).is_some()
                    || self.same_upload(source, false)
            })
            .map(|source| source.key.as_str())
            .collect();
        if keys.len() < FEW {
            return Ok(false);
        }
        keys.sort_unstable();
        let Some(error) = self.read_pages(&keys, seen).await? else {
            return Ok(true);
        };
        self.progress.warning(&format!(
            "S3 destination listing stopped; each destination key it did not reach is checked with its own request: {error}"
        ));
        Ok(false)
    }
    /// Read the pages of the destination that would show `keys`, which are
    /// sorted. Returns why not, if they could not be read.
    async fn read_pages(&self, keys: &[&str], seen: &Seen) -> Result<Option<String>> {
        let prefix = &self.destination_prefixes()?[0];
        let requests = self
            .destination_listing_concurrency()
            .min(self.tuning.request_limit())
            .clamp(1, client::LISTING_REQUESTS);
        let mut store = self.destination_pages(page_size(keys.len(), requests));
        if store.slash_only() {
            // Read one page after another.
            store.most = PAGE;
        }
        let limits = (store.most, requests, &*self.cancelled);
        let read = read(&store, prefix, keys, seen, limits).await;
        let failure = read.as_ref().err().map(|error| format!("{error:#}"));
        self.optional_listing(read)?;
        Ok(failure)
    }
    /// Whether `source`, as it is, was found to have the contents of its object,
    /// and that is all that has to match. With `listed`, a listing has to show
    /// that the object is still there.
    fn same_upload(&self, source: &Source, listed: bool) -> bool {
        source.kind() == ObjectKind::File
            && source.selected.expected_hash.is_none()
            && self.compares_contents(source.selected.metadata)
            && self
                .seen
                .get()
                .is_some_and(|seen| seen.same_contents(&source.key, &source.meta, listed))
    }
    /// Whether an earlier copy found that `file`, as it is, has the contents of
    /// `object`, as a request reported it.
    pub(super) fn known_same(&self, object: &Object, file: &RootMetadata) -> bool {
        self.seen.get().is_some_and(|seen| {
            seen.has_contents_of(&object.key, object)
                && seen.same_contents(&object.key, file, false)
        })
    }
    /// What remembers files, except in a dry run.
    fn notes(&self) -> Option<&Arc<Seen>> {
        self.seen.get().filter(|_| !self.args.dry_run)
    }
    /// What tells whether a file can be remembered ([`Seen::can_remember`]).
    pub(super) fn can_remember(
        &self,
    ) -> impl Fn(&File, &RootMetadata) -> bool + Clone + Send + use<> {
        let notes = self.notes().cloned();
        move |file, known| {
            let seen = notes.as_ref();
            seen.is_some_and(|seen| seen.can_remember(file, known))
        }
    }
    /// Remember that a file has the contents of an object, though not its time.
    pub(super) fn found_same(&self, key: &str, reported: Option<&Object>, file: &RootMetadata) {
        if let Some(seen) = self.notes() {
            seen.found_same(key, reported, file, self.tuning.service_clock());
        }
    }
    fn found_listed(&self, key: &str, listed: Shown, file: &RootMetadata) {
        if let Some(seen) = self.notes() {
            seen.found_listed(key, listed, file, self.tuning.service_clock());
        }
    }
    /// Have connections opened for the files of `plan` that will be sent at once. Those
    /// that need nothing according to the records will not.
    pub(super) fn expect_uploads(&self, plan: &[Source]) {
        if self.in_bulk.load(Relaxed) {
            return;
        }
        // The connections must not take descriptors that the files need.
        let limit = self.object_limit();
        let room = tuning::small_object_capacity(0).unwrap_or(0);
        if self.args.dry_run || room < limit.unwrap_or(0) + ROOM_TO_SPARE {
            return;
        }
        // The start of a long plan has enough of the files.
        let first = &plan[..plan.len().min(FIRST)];
        let sizes = || first.iter().map(|source| source.meta.len);
        let average = sizes().sum::<u64>() / first.len().max(1) as u64;
        let most = self.uploads_at_once(average, sizes().max().unwrap_or(0));
        let seen = self.seen.get().filter(|seen| !seen.is_empty());
        let sent = |source: &&Source| {
            !seen.is_some_and(|seen| {
                self.upload_matches(source, |key, m| seen.object(key, m))
                    || self.same_upload(source, false)
            })
        };
        let mut tiny = 0;
        let sent = first
            .iter()
            .filter(sent)
            .take(most.min(limit.unwrap_or(most)))
            .inspect(|source| {
                tiny += usize::from((1..=tuning::FIRST_TRIP).contains(&source.object_size()))
            })
            .count();
        // A directory marker or an empty file needn't prevent the other
        // uploads from sharing connections. Keep them all for HTTP/1.1
        // when a policy can call for a check of every destination.
        self.tuning
            .expect(sent, self.remembers() && tiny >= sent - sent / 4);
    }
    /// Have a few connections opened for the objects that a listing is about to show, none of
    /// which are here yet.
    pub(super) fn expect_downloads(&self) {
        // The connections must not take descriptors that the files need.
        let room = || tuning::small_object_capacity(0).unwrap_or(0);
        if self.in_bulk.load(Relaxed) {
            return;
        }
        if self.bandwidth.is_none() && room() >= ROOM_TO_SPARE {
            let most = self.object_limit().unwrap_or(EARLY);
            self.tuning.may_expect(EARLY.min(most));
        }
    }
    /// Whether the object that `find` gives for `source` needs nothing from it.
    fn upload_matches(
        &self,
        source: &Source,
        find: impl FnOnce(&str, bool) -> Option<Object>,
    ) -> bool {
        source.selected.expected_hash.is_none()
            && find(&source.key, self.matches_metadata(source.selected.metadata)).is_some_and(
                |object| {
                    !self.metadata_unsure(source.selected.metadata, &object)
                        && self.upload_contents_match(source, source.object_size(), &object)
                        && self.upload_requested_metadata_matches(source, &object)
                },
            )
    }
    /// Take the files whose objects a listing has shown to need nothing out
    /// of `plan`, which this puts in key order.
    pub(super) fn take_unchanged(&self, plan: &mut Vec<Source>) -> Vec<Source> {
        let seen = self.seen.get().filter(|seen| !seen.is_empty());
        let Some(seen) = seen.filter(|_| !self.target_is_new()) else {
            return Vec::new();
        };
        let same = |source: &Source| {
            self.upload_matches(source, |key, m| seen.current(key, m))
                || self.same_upload(source, true)
        };
        // A plan can hold millions of files: move the smaller part of it.
        let mut found = 0;
        for index in 0..plan.len() {
            if same(&plan[index]) {
                plan.swap(found, index);
                found += 1;
            }
        }
        let unchanged = if found >= plan.len() / 2 {
            let rest = plan.split_off(found);
            std::mem::replace(plan, rest)
        } else {
            plan.drain(..found).collect()
        };
        plan.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        unchanged
    }
    /// The most objects at once, where the user set one.
    pub(super) fn object_limit(&self) -> Option<usize> {
        let transfer = &self.args.transfer;
        let fixed = transfer.tuning_options.and_then(|t| t.s3_object_workers);
        let limits = transfer.resource_limits.as_ref();
        let most = limits.and_then(|limits| limits.s3_object_workers);
        fixed.into_iter().chain(most).min()
    }
    /// The object that a listing has just shown at `source`'s key, if what is
    /// remembered of it tells whether the file replaces it.
    pub(super) fn remembered_upload(&self, source: &Source) -> Option<Object> {
        let seen = self.seen.get()?;
        self.compared_upload(source, |key, metadata| seen.current(key, metadata))
    }
    /// The object that `find` gives for `source`, if it differs in size or its
    /// hash can be compared. One that only needs other metadata is asked for,
    /// since changing that takes all it has.
    fn compared_upload(
        &self,
        source: &Source,
        find: impl Fn(&str, bool) -> Option<Object>,
    ) -> Option<Object> {
        if source.kind() == ObjectKind::Dir || source.selected.expected_hash.is_some() {
            return None;
        }
        let object = find(&source.key, false)?;
        let size = source.object_size();
        if object.size != size {
            return Some(object);
        }
        // Right after an upload of its bytes, it may have become another kind
        // of object.
        let sure = object.kind() == source.kind() || find(&source.key, true).is_some();
        if !sure || self.matches_metadata(source.selected.metadata) {
            return None;
        }
        let hashed = object.metadata.as_ref().is_some_and(|m| m.hash.is_some());
        (hashed && !self.upload_contents_match(source, size, &object)).then_some(object)
    }
    /// Whether `source` has the contents of the object that a listing shows at
    /// its key, though nothing is remembered of that object. A copy that only
    /// needs the contents to match leaves such an object as it is.
    pub(super) fn listed_upload(&self, source: &Source) -> Option<Outcome> {
        let listed = self.seen.get()?.unknown(&source.key)?;
        let compares = source.object_size() == listed.size()
            && source.selected.expected_hash.is_none()
            && !self.matches_metadata(source.selected.metadata);
        if !compares {
            return None;
        }
        let mut remember = false;
        let basis = match source.kind() {
            ObjectKind::File => {
                let file = source.open().ok()?;
                remember = self.can_remember()(&file, &source.meta);
                let same = is_copy(self.seen.get()?, &file, &listed)?;
                source.check(&file).ok()?;
                same.then_some(MatchBasis::StoredHash)?
            }
            // An empty object with a directory's name is its marker, whatever
            // is stored with it.
            ObjectKind::Dir if listed.size() == 0 => {
                source.bytes().ok()?;
                MatchBasis::quick(ObjectKind::Dir, self.args.copy_policy.compare)
            }
            _ => return None,
        };
        if remember {
            self.found_listed(&source.key, listed, &source.meta);
        }
        self.progress
            .bytes_unchanged
            .fetch_add(listed.size(), Relaxed);
        Some(Outcome::Matched(basis))
    }
    /// The same for a download to the file at `path`.
    pub(super) async fn listed_download(
        &self,
        job: &Download,
        root: &Arc<Root>,
        path: &RelativePath,
        existing: Option<crate::rooted::RootMetadata>,
    ) -> Result<Option<Outcome>> {
        // What a request has shown of an object counts for more.
        if job.kind != ObjectKind::File || job.source_object.is_some() {
            return Ok(None);
        }
        let existing = existing.filter(|m| m.is_file() && job.mapping.is_none());
        let Some((seen, existing)) = self.seen.get().zip(existing) else {
            return Ok(None);
        };
        let same = seen.same_contents(&job.key, &existing, true);
        if same && self.compares_contents(None) && existing.len == job.size {
            let nothing = local::MetadataChange::None;
            return Ok(Some(self.kept(job.size, nothing, MatchBasis::StoredHash)));
        }
        let Some(listed) = seen.unknown(&job.key) else {
            return Ok(None);
        };
        let sizes = (existing.len, job.size);
        if sizes != (listed.size(), listed.size()) || self.matches_metadata(None) {
            return Ok(None);
        }
        let turn = self.turn_to_look(root).await?;
        // Others may have shown meanwhile that comparing does not help.
        if turn.is_some() && seen.unknown(&job.key).is_none() {
            return Ok(None);
        }
        let (shown, can_remember) = (seen.clone(), self.can_remember());
        let compare = move |file: File| {
            let remember = can_remember(&file, &existing);
            let same = is_copy(&shown, &file, &listed)?;
            // It could be another file than the one seen before.
            let remember = same
                && remember
                && super::FileState::of(&file.metadata().ok()?)
                    == super::FileState::from(&existing);
            Some((same, remember))
        };
        let compared = self.look(turn, root, path, move |root, path| {
            let file = root.open_regular_read(path).ok();
            let compared = LazyCell::new(move || file.and_then(compare));
            // Reading and closing the file can take as long as opening it.
            if crate::s3::threads() < super::FEW_THREADS {
                LazyCell::force(&compared);
            }
            compared
        });
        // The next one sees what this one shows.
        let (compared, _turn) = compared.await?;
        let same = compared.is_some_and(|(same, remember)| {
            if remember {
                self.found_listed(&job.key, listed, &existing);
            }
            same
        });
        let nothing = local::MetadataChange::None;
        let kept = || self.kept(listed.size(), nothing, MatchBasis::StoredHash);
        Ok(same.then(kept))
    }
    /// List where the objects of `plan`, which is in key order, would be, if
    /// the first few that the destination showed are copies of what is planned:
    /// then most of the others are probably there and the same. The listing
    /// that shows which are absent goes on if many are left. Returns whether the
    /// first few are.
    pub(super) async fn compare_plan(&self, plan: &[impl Compared]) -> Result<bool> {
        let (Some(discovery), Some(seen)) = (self.discovery.get(), self.seen.get()) else {
            return Ok(false);
        };
        let Some(sample) = discovery.sample() else {
            return Ok(false);
        };
        let copied = self.looks_copied(plan, sample);
        let left = match copied {
            true => self.compare_pages(plan, seen).await?,
            false => plan.len(),
        };
        discovery.follow(left >= discovery::BACKGROUND_KEYS);
        Ok(copied)
    }
    /// Whether the first few objects of the destination are copies of what is
    /// planned: of so many that a page showed, these positions.
    fn looks_copied(&self, plan: &[impl Compared], (shown, planned): (usize, &[usize])) -> bool {
        // Some services have ETags of this form that are no MD5, and some files
        // are not in memory. A few of them show that.
        let telling = planned.iter().map(|at| &plan[*at]);
        let telling: Vec<_> = telling.filter(|planned| planned.telling()).collect();
        let tried = telling.iter().step_by(telling.len().div_ceil(TRIED).max(1));
        let tried: Vec<_> = tried.map(|planned| planned.copied(self)).collect();
        let copied = tried.iter().filter(|copied| **copied).count();
        planned.len() * 2 >= shown && copied > 0 && copied * 2 >= tried.len()
    }
    /// Returns how much of `plan` is left that no page has shown an object for
    /// that can be compared.
    async fn compare_pages(&self, plan: &[impl Compared], seen: &Seen) -> Result<usize> {
        let mut comparable = plan.iter().filter(|planned| planned.comparable());
        let mut left = plan.len();
        // These pages show again what is still there.
        seen.forget_unknown();
        // The first keys say little about the rest of a large plan.
        loop {
            let stage: Vec<_> = comparable.by_ref().take(STAGE).collect();
            let keys: Vec<_> = stage.iter().map(|planned| planned.key()).collect();
            let keys: Vec<_> = keys.iter().map(|key| key.as_ref()).collect();
            if keys.is_empty() || self.read_pages(&keys, seen).await?.is_some() {
                break;
            }
            let found = stage.iter().filter(|planned| planned.shown(self)).count();
            left -= found;
            if found * 2 < stage.len() {
                break;
            }
        }
        Ok(left)
    }
    /// Keep what listings show of both sides, for a copy that
    /// [recognizes](Self::recognizes_copies) copies or
    /// [goes by what exists](Self::goes_by_existence). Where they found the
    /// objects is remembered, and nothing about these.
    pub(super) fn compare_buckets(&self) -> Result<()> {
        let Some(source) = self.options.route.source_bucket() else {
            return Ok(());
        };
        if !self.recognizes_copies() && !self.goes_by_existence() {
            return Ok(());
        }
        let prefix = &self.destination_prefixes()?[0];
        let native = &self.args.native;
        let base = native.source_root.as_ref().or(native.source_cwd.as_ref());
        let locations = native.locations[..native.locations.len() - 1].iter();
        let named: Vec<_> = base
            .into_iter()
            .chain(locations.map(|location| &location.path))
            .map(|path| String::from_utf8_lossy(path))
            .collect();
        let open = |endpoint: Option<&str>, bucket: &str, names: String| {
            let seen = Arc::new(Seen::open(endpoint, bucket, &names, None));
            seen.compare_all();
            seen
        };
        let names = format!("copied from {}", named.join("\n"));
        let sources = open(self.source_endpoint(), source, names);
        let names = format!("copied to {prefix}\n{}", named.join("\n"));
        let copies = open(
            self.options.endpoint.as_deref(),
            &self.options.bucket,
            names,
        );
        let _ = (self.sources.set(sources), self.seen.set(copies));
        Ok(())
    }
    /// Whether to list the destination of a copy beside its source. One that
    /// prunes has another listing for that. If it goes by what exists, it only
    /// makes that one after the copy, and this one can still spare requests. For
    /// several sources, it would list more than what is pruned. Nothing is in a target
    /// that must be new.
    pub(super) fn lists_both(&self) -> bool {
        let prunes = self.args.delete
            && !(self.goes_by_existence() && self.args.native.locations.len() == 2);
        let of_use = !prunes && !self.target_is_new();
        self.sources.get().is_some() && of_use && self.tuning.request_limit() > 3
    }
    /// What is noted about the objects that a copy reads, if anything.
    pub(super) fn source_records(&self) -> Option<&Arc<Seen>> {
        self.sources.get().or_else(|| self.seen.get())
    }
    /// Where all that a copy between buckets plans will be.
    pub(super) fn copies_prefix(&self) -> Result<String> {
        let (target, sources) = self
            .args
            .native
            .locations
            .split_last()
            .context("no source")?;
        let mut path = local::key_path(&target.path)?;
        if let [source] = sources {
            path = local::upload_destination(&self.args, &path, source)?;
        }
        Ok(match path.is_empty() {
            true => path,
            false => format!("{path}/"),
        })
    }
    /// The prefix of everything that the source of a copy names, if it is one.
    fn source_prefix(&self) -> Result<Option<String>> {
        let native = &self.args.native;
        let [source, _] = &native.locations[..] else {
            return Ok(None);
        };
        let base = native.source_root.as_ref().or(native.source_cwd.as_ref());
        let base = local::key_path(base.map_or(b".", |base| &base[..]))?;
        let name = local::join(&base, &local::key_path(&source.path)?);
        Ok(Some(match name.is_empty() {
            true => name,
            false => format!("{name}/"),
        }))
    }
    /// Ask for the first keys of the destination before there is a plan, which then need not
    /// wait for that. Whatever goes wrong is found out once it counts.
    pub(super) async fn look_at_destination(&self) {
        let lists = discovery::lists_destination(&self.args, &self.options.bucket);
        if self.args.delete || self.args.ignore_existing || self.target_is_new() || !lists {
            return;
        }
        let Ok(prefixes) = self.destination_prefixes() else {
            return;
        };
        let store = self.destination_pages(discovery::SAMPLE);
        let slot = self.tuning.requests.acquire().await;
        let page = listing::engine::read(&store, &prefixes[0], false, None);
        if let Ok(page) = slot.run(page).await {
            if page.complete && page.entries.is_empty() && self.trusts_empty() {
                // Later listings could show what this copy itself has sent by then.
                let _ = self.empty_destination.set(prefixes[0].clone());
            }
            *self.sampled.lock().unwrap() = Some((prefixes[0].clone(), page));
        }
    }
    /// Whether [`Self::look_at_destination`] has found nothing there.
    pub(super) fn is_destination_empty(&self) -> bool {
        let sampled = self.sampled.lock().unwrap();
        let page = sampled.as_ref().map(|(_, page)| page);
        page.is_some_and(|page| page.complete && page.entries.is_empty())
    }
    /// Open the notes on what earlier copies have stored, for an upload that begins before anybody
    /// knows how many files it has.
    pub(super) fn open_notes(&self) {
        if let (true, Ok(prefixes)) = (self.remembers(), self.destination_prefixes()) {
            self.seen.get_or_init(|| self.open_seen(&prefixes[0], None));
        }
    }
    /// List the destination, for a copy that lists its source meanwhile and
    /// tells `planned` when it has. If neither was listed before, the source
    /// has to turn out large enough first, or for a copy that goes by what
    /// exists, to have most of the first objects that are there.
    async fn list_copies(&self, planned: &AtomicBool) -> Result<()> {
        let prefix = self.copies_prefix()?;
        // Several sources are not where their copies are, and the destination
        // need not hear of a directory with nothing but a marker, if this copy
        // leaves markers out.
        let one = self.args.native.locations.len() == 2
            && self.options.directory_markers != super::super::DirectoryMarkers::None;
        let listed = |keys: HashMap<String, u64>| {
            // --if-exists=keep only learns what is there. It asks about the
            // others, and whether that is nothing at all once there is a plan.
            let prefixes = match self.args.ignore_existing {
                true if keys.is_empty() => return,
                true => Vec::new(),
                false => vec![prefix.clone()],
            };
            let _ = self.upload_keys.set(super::DestinationListing {
                prefixes,
                keys,
                ..Default::default()
            });
        };
        let (Some(sources), Some(seen)) = (self.sources.get(), self.seen.get()) else {
            return Ok(());
        };
        if !(sources.knows_places() && seen.knows_places()) {
            // The source may name an object.
            self.listing.notified().await;
            // A few keys show whether there is anything.
            let store = self.destination_pages(discovery::SAMPLE);
            let page = listing::engine::read(&store, &prefix, false, None);
            // This sample runs alongside source requests even in automatic
            // mode. With an explicit limit Pages already takes a slot.
            let page = match store.limit {
                Some(_) => page.await?,
                None => self.tuning.requests.acquire().await.run(page).await?,
            };
            if page.complete && page.entries.len() <= discovery::SAMPLE {
                page.entries.iter().for_each(|entry| {
                    seen.listed(entry);
                });
                let entries = page.entries.into_iter();
                listed(entries.map(|entry| (entry.key, entry.size)).collect());
                return Ok(());
            }
            page.entries.iter().for_each(|entry| {
                seen.listed(entry);
            });
            let keys: Vec<_> = page.entries.iter().map(|entry| entry.key.clone()).collect();
            *self.sampled.lock().unwrap() = Some((prefix.clone(), page));
            let expected = || one && seen.expect_copies(&prefix, sources, &keys);
            let from = self.source_prefix()?.filter(|_| self.goes_by_existence());
            let enough = || match &from {
                Some(from) => {
                    let planned = |key: &&String| {
                        let rest = key.strip_prefix(prefix.as_str());
                        rest.is_some_and(|rest| sources.shows(&format!("{from}{rest}")))
                    };
                    keys.iter().filter(planned).count() * 2 >= keys.len()
                }
                None => sources.shown() >= discovery::BACKGROUND_KEYS,
            };
            while !expected() && !enough() {
                if planned.load(Relaxed) {
                    return Ok(());
                }
                tokio::time::sleep(LOOK).await;
            }
        }
        let requests = self
            .destination_listing_concurrency()
            .min(self.tuning.request_limit().saturating_sub(1))
            .max(1);
        let options = client::ListOptions {
            seen: Some(seen),
            again: !seen.knows_places(),
            beside: true,
            decided: true,
            ..self.destination_listing()
        };
        let endpoint = self.options.endpoint.as_deref();
        let bucket = &self.options.bucket;
        let found =
            client::list_limited(&self.client, endpoint, bucket, &prefix, requests, options)
                .await?;
        listed(found.into_objects().into_iter().collect());
        Ok(())
    }
    /// Run `plan`, and list the destination beside it, for as long as that is
    /// not far larger than the source. Once there is a plan, at least half of
    /// what the listing shows have to be copies of what is planned. Otherwise
    /// the listing that follows the plan decides what is worth it. Returns
    /// whether the destination is far larger, too.
    pub(super) async fn plan_beside_copies(
        &self,
        plan: impl Future<Output = Result<super::DownloadPlan>>,
    ) -> Result<(super::DownloadPlan, bool)> {
        let both = self.sources.get().filter(|_| self.lists_both());
        let Some((sources, seen)) = both.zip(self.seen.get()) else {
            return Ok((plan.await?, false));
        };
        let is_planned = AtomicBool::new(false);
        let mut plan = pin!(plan);
        let mut copies = Box::pin(self.list_copies(&is_planned));
        let mut planned = None;
        let (mut enough, mut larger) = (0, false);
        let listed = loop {
            tokio::select! {
                found = &mut plan, if planned.is_none() => {
                    let found = found?;
                    is_planned.store(true, Relaxed);
                    enough = found.jobs.len().div_ceil(16);
                    planned = Some(found);
                    // Objects named one by one are asked about.
                    if !self.listed_source.load(Relaxed) {
                        break Ok(());
                    }
                }
                listed = &mut copies => break listed,
                () = tokio::time::sleep(LOOK) => self.check_cancelled()?,
            }
            let shown = seen.shown();
            if shown > 4 * sources.shown() + FAR_MORE {
                seen.forget_unknown();
                // The next copy looks at a few keys first.
                seen.found(&self.copies_prefix()?, None);
                larger = true;
                break Ok(());
            }
            if let Some(planned) = planned.as_ref().filter(|_| shown >= enough.max(1)) {
                // Some of them tell about the others.
                let step = planned.jobs.len().div_ceil(LOOKS).max(1);
                let some = planned.jobs.iter().step_by(step);
                let copied = some.filter(|job| job.shown(self)).count() * step;
                if copied * 2 < shown.min(UNKNOWN) {
                    break Ok(());
                }
                enough = shown * 2;
            }
        };
        // Its requests count against the limit that the source's need.
        drop(copies);
        let plan = match planned {
            Some(plan) => plan,
            None => plan.await?,
        };
        self.optional_listing(listed)?;
        Ok((plan, larger))
    }
    /// Where the next copy will find what this one plans, once that is there.
    /// `None` if no listing beside the source would be of use: there is much
    /// else, as far as is known, unless the first objects are `copied`.
    pub(super) fn copied_places(
        &self,
        plan: &[Download],
        copied: bool,
    ) -> Result<Option<Expected>> {
        let new = |found: &super::DestinationListing| found.keys.len() <= discovery::SAMPLE;
        let new = self.upload_keys.get().is_some_and(new)
            || self.empty_destination.get().is_some()
            || self.target_is_new();
        // --only-existing adds nothing to them.
        let new = new && !self.args.existing;
        if self.sources.get().is_none() || !(new || copied) || plan.len() < FEW {
            return Ok(None);
        }
        let mut keys: Vec<_> = plan.iter().map(copy_destination_key).collect();
        keys.sort_unstable();
        let (endpoint, bucket) = (self.options.endpoint.as_deref(), &self.options.bucket);
        let store = listing::S3 {
            divides: listing::lists_in_byte_order(endpoint, bucket),
            ..self.destination_pages(PAGE).store
        };
        let prefix = self.copies_prefix()?;
        let order = listing::order(endpoint, bucket);
        let places = Expected::new(&store, order, &prefix, keys.len(), |at| &keys[at]);
        Ok(places.or_else(|| Some(Expected::somewhere(&prefix, keys.len()))))
    }
    /// Whether a copy between buckets leaves an object as it is if the listings
    /// show that it has the size and ETag of its source, and was written after
    /// it. That takes one service, whose ETags are alike, and a copy that needs
    /// only the contents to match. An object that is older than its source could
    /// have been there before the source became another kind of object.
    pub(super) fn recognizes_copies(&self) -> bool {
        self.options.route.between_buckets()
            && !self.options.route.is_relay()
            && self.goes_by_metadata()
            && !self.matches_metadata(None)
            && !self.args.storage.metadata.active()
            && !self.args.selection.expressions.active()
            && self.args.mapping.input.is_none()
    }
    /// Whether a copy between buckets skips objects by what exists alone, which
    /// listings show: those that are there with `--if-exists=keep`, and those
    /// that are not with `--only-existing`. An expression is evaluated first,
    /// and what a mapping names need not exist at the source.
    pub(super) fn goes_by_existence(&self) -> bool {
        (self.args.ignore_existing || self.args.existing)
            && self.options.route.between_buckets()
            && self.authorization.is_none()
            && !self.args.copy_policy.moving
            && self.options.source_version.is_none()
            && !self.args.selection.expressions.active()
            && self.args.mapping.input.is_none()
    }
    /// Whether such a copy skips the object that goes to `key`, of which it knows
    /// what is `listed`.
    pub(super) fn skips_listed(&self, listed: Listed, key: &str) -> bool {
        let skips = match listed {
            Listed::Present(_) | Listed::Copied(_) => self.args.ignore_existing,
            Listed::Absent => self.args.existing,
            // A listing that did not come to its end shows what is there too.
            Listed::Unknown => self.args.ignore_existing && self.listed_there(key),
        };
        skips && self.goes_by_existence()
    }
    /// Whether a listing has shown any object at `key`.
    fn listed_there(&self, key: &str) -> bool {
        self.seen.get().is_some_and(|seen| seen.shows(key))
    }
    /// [`Listed::Copied`] instead of a present object, if that is so.
    pub(super) fn compare_listed(
        &self,
        listed: Listed,
        copy: Option<Shown>,
        source: Option<Shown>,
    ) -> Listed {
        match (listed, copy, source) {
            (Listed::Present(size), Some(copy), Some(source))
                if copy.copies(&source) && self.recognizes_copies() =>
            {
                Listed::Copied(size)
            }
            _ => listed,
        }
    }
    /// Whether the listings have shown that of the object at `key`.
    pub(super) fn listed_copy(&self, job: &Download, key: &str) -> bool {
        let shown = || {
            // The ETags of two services are not alike.
            if !self.recognizes_copies() {
                return None;
            }
            let source = self.sources.get()?.unknown(&job.key)?;
            let copy = self.seen.get()?.unknown(key)?;
            Some(copy.copies(&source))
        };
        shown() == Some(true)
    }
    /// Whether the marker of an existing directory has nothing for it.
    pub(super) fn keeps_directory(&self, job: &Download) -> bool {
        self.remembers() && job.mapping.is_none() && !self.matches_metadata(None)
    }
    fn destination_pages(&self, most: usize) -> Pages<'_> {
        let store = listing::S3 {
            client: self.client.clone(),
            bucket: self.options.bucket.as_str().into(),
            divides: false,
        };
        let limit = (self.request_limits() != (None, None)).then_some(self);
        Pages { store, most, limit }
    }
    pub(super) async fn settle_unchanged(self: &Arc<Self>, sources: Vec<Source>) -> Result<()> {
        let objects = self.object_limit().map_or(CHECKS, |most| most.min(CHECKS));
        let workers = Concurrency {
            objects,
            ready: usize::MAX,
            requests: None,
        };
        parallel(sources, workers, |source| {
            let engine = self.clone();
            async move {
                engine.check_cancelled()?;
                let kind = source.kind();
                let result = engine.check_unchanged(&source).map(|()| {
                    let size = source.object_size();
                    engine.progress.bytes_unchanged.fetch_add(size, Relaxed);
                    let basis = match engine.same_upload(&source, true) {
                        true => MatchBasis::StoredHash,
                        false => MatchBasis::quick(kind, engine.args.copy_policy.compare),
                    };
                    Outcome::Matched(basis)
                });
                engine.settle(&source.label(), &source.key, kind, &result, None);
                Ok(())
            }
        })
        .await
    }

    /// Open the records for the download of `locations`.
    pub(super) fn recall_downloads(&self, base: &str, locations: &[Location]) {
        let named = !locations.is_empty() && self.options.route == Route::Download;
        if named && self.remembers() {
            self.seen.get_or_init(|| {
                let names: Vec<_> = locations
                    .iter()
                    .filter_map(|location| local::key_path(&location.path).ok())
                    .map(|path| local::join(base, &path))
                    .collect();
                self.open_seen(&names.join("\n"), None)
            });
        }
    }
    /// Whether an earlier download noted where to list `prefix`, and found more
    /// there than a page shows. A page of it read ahead would be of no use.
    pub(super) fn notes_pages(&self, prefix: &str) -> bool {
        let records = self.source_records();
        let expected = records.and_then(|seen| seen.expected(prefix));
        expected.is_some_and(|expected| expected.goes_on())
    }
    /// Whether an earlier copy found objects under what this download names, or
    /// left files here, so that it lists there before it knows that no object
    /// has that name.
    pub(super) fn expects_directory(&self, here: bool) -> bool {
        let remembers = |seen: &Arc<Seen>| here || !seen.is_empty();
        self.tuning.request_limit() > 1
            && (self.sources.get().is_some_and(|seen| seen.knows_places())
                || self.seen.get().is_some_and(remembers))
    }
    /// Keep what listings show of objects to compare with the files here, if
    /// that is all that has to match.
    pub(super) fn compare(&self, seen: &Seen) {
        if self.compares_contents(None) {
            seen.compare();
        }
    }
    /// Whether all that has to match are the contents, but these do.
    pub(super) fn compares_contents(&self, explicit: Option<crate::mapping::Metadata>) -> bool {
        !self.matches_metadata(explicit) && self.args.copy_policy.compare != CopyCompare::Size
    }
    /// The listed object of `job`, from what is remembered about it, if the
    /// existing file or directory at its path needs no contents from it.
    pub(super) fn unchanged_download(
        &self,
        job: &Download,
        existing: Option<crate::rooted::RootMetadata>,
    ) -> Option<Object> {
        let existing = existing.filter(|_| job.mapping.is_none())?;
        let seen = self.seen.get()?;
        let object = seen.current(&job.key, self.matches_metadata(None))?;
        if self.metadata_unsure(None, &object) {
            return None;
        }
        let same = match object.kind() {
            ObjectKind::Dir => existing.is_dir(),
            ObjectKind::Symlink => false,
            ObjectKind::File => {
                let stored = object.metadata_or_plain();
                let same_time =
                    (existing.mtime, existing.mtime_nsec) == (stored.mtime, stored.nsec);
                existing.is_file()
                    && (existing.len, job.size) == (object.size, object.size)
                    && (same_time || self.args.copy_policy.compare == CopyCompare::Size)
            }
        };
        same.then_some(object)
    }
}

/// Something planned that can have an object already.
pub(super) trait Compared {
    fn key(&self) -> Cow<'_, str>;
    /// Whether a listing of its object could be of use.
    fn comparable(&self) -> bool {
        true
    }
    /// Whether a listing has shown an object to compare it with.
    fn shown(&self, engine: &Engine) -> bool;
    /// Whether [`Self::copied`] says something about the others.
    fn telling(&self) -> bool {
        true
    }
    /// Whether the listed object is a copy of it.
    fn copied(&self, engine: &Engine) -> bool {
        self.shown(engine)
    }
}
impl Compared for Source {
    fn key(&self) -> Cow<'_, str> {
        self.key.as_str().into()
    }
    fn comparable(&self) -> bool {
        self.object_size() <= COMPARED
    }
    fn shown(&self, engine: &Engine) -> bool {
        let seen = engine.seen.get();
        seen.is_some_and(|seen| seen.unknown(&self.key).is_some())
    }
    fn telling(&self) -> bool {
        self.kind() == ObjectKind::File && self.comparable()
    }
    fn copied(&self, engine: &Engine) -> bool {
        let same = || {
            let listed = engine.seen.get()?.unknown(&self.key)?;
            Some(compare(&self.open().ok()?, &listed)?.0)
        };
        same() == Some(true)
    }
}
impl Compared for Download {
    fn key(&self) -> Cow<'_, str> {
        copy_destination_key(self)
    }
    fn shown(&self, engine: &Engine) -> bool {
        let key = Compared::key(self);
        (engine.goes_by_existence() && engine.listed_there(&key)) || engine.listed_copy(self, &key)
    }
}

/// Whether `file` is a copy of a listed object. `None` where only the object
/// itself can tell, or where telling would take reading from a disk: a request
/// can be sooner than that.
fn is_copy(seen: &Seen, file: &File, listed: &Shown) -> Option<bool> {
    let (same, target) = compare(file, listed)?;
    seen.compared(same);
    // A symlink is stored as its target, with the kind in its metadata.
    (!same || !target).then_some(same)
}

/// Whether `file`, if it is in memory, has the contents of a listed object,
/// going by its ETag, and whether these could be the target of a symlink.
fn compare(file: &File, listed: &Shown) -> Option<(bool, bool)> {
    let size = usize::try_from(listed.size()).ok()?;
    let found = file.metadata().ok()?;
    if found.len() != listed.size() {
        return Some((false, false));
    }
    // The kernel says that all is in memory if a file is someone else's.
    let user = unsafe { libc::geteuid() };
    if (user != 0 && user != found.uid()) || !in_memory(file, size) {
        return None;
    }
    let mut bytes = Vec::with_capacity(size + 1);
    let mut rest = file.take(listed.size() + 1);
    rest.read_to_end(&mut bytes).ok()?;
    // No target ends in a line break, though one could.
    let target =
        (1..LONGEST_TARGET).contains(&size) && !bytes.contains(&0) && !bytes.ends_with(b"\n");
    Some((listed.has(&bytes), target))
}

/// Whether the first `size` bytes of `file` are in the page cache.
fn in_memory(file: &File, size: usize) -> bool {
    if size == 0 {
        return true;
    }
    // ZFS, where the tests may run, does not say.
    #[cfg(any(test, debug_assertions))]
    if let Some(set) = std::env::var_os("SYQ_TEST_S3_FILES_IN_MEMORY") {
        return set == "1";
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let mut resident = vec![0u8; size.div_ceil(page)];
    // The mapping is never accessed, so a concurrent truncation cannot fault.
    unsafe {
        let start = libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_NONE,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        );
        if start == libc::MAP_FAILED {
            return false;
        }
        let status = libc::mincore(start, size, resident.as_mut_ptr().cast());
        libc::munmap(start, size);
        status == 0 && resident.iter().all(|page| page & 1 != 0)
    }
}

/// Whether there are files in the directory at `path`.
pub(super) fn holds_files(destination: Option<&Arc<super::Destination>>, path: &str) -> bool {
    let empty = |root: &Root| {
        let directory = root.open_directory(&RelativePath::new(path.as_bytes())?)?;
        root.open_directory_is_empty(&directory)
    };
    destination.is_some_and(|destination| empty(&destination.root).is_ok_and(|empty| !empty))
}

/// Pages of at most so many keys.
struct Pages<'a> {
    store: listing::S3,
    most: usize,
    // A discarded source or destination listing can still have a request
    // in flight when the next pages are read.
    limit: Option<&'a Engine>,
}
impl Store for Pages<'_> {
    fn slash_only(&self) -> bool {
        self.store.slash_only()
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        let page = self
            .store
            .request(prefix, delimiter, token, start_after, self.most as i32);
        let Some(engine) = self.limit else {
            return page.await;
        };
        let slot = engine.tuning.requests.acquire().await;
        engine.pending_listings.run(slot, Box::pin(page)).await
    }
}

/// How many keys to ask for on each page so that `requests` pages with room for
/// others hold `keys` expected ones, where that makes a sensible page.
fn page_size(keys: usize, requests: usize) -> usize {
    let expected = keys.div_ceil(requests);
    (expected * ROOM).div_ceil(ROOM - 1).clamp(SMALL_PAGE, PAGE)
}

/// Read the pages under `prefix` that would show `keys`, which are sorted,
/// and note in `seen` what they do show. Sends `requests` at a time
/// for `most` keys each, until told to `stop`.
async fn read(
    store: &impl Store,
    prefix: &str,
    keys: &[&str],
    seen: &Seen,
    (most, requests, stop): (usize, usize, &AtomicBool),
) -> Result<()> {
    // These list in no useful order, and refuse to start after a key.
    if store.slash_only() {
        return walk(store, prefix, None, keys, seen, (most, stop)).await;
    }
    let room = most / ROOM;
    let pages = keys.len().saturating_sub(room).div_ceil(most - room);
    stream::iter(keys.chunks(keys.len().div_ceil(pages.max(1))))
        .map(|keys| {
            walk(
                store,
                prefix,
                Some(predecessor(keys[0])),
                keys,
                seen,
                (most, stop),
            )
        })
        .buffer_unordered(requests)
        .try_collect()
        .await
}

/// List `prefix` from `after` for as long as the pages show enough of `keys`.
async fn walk(
    store: &impl Store,
    prefix: &str,
    after: Option<String>,
    keys: &[&str],
    seen: &Seen,
    (most, stop): (usize, &AtomicBool),
) -> Result<()> {
    let mut missing = keys.len();
    let mut token: Option<String> = None;
    let dense = most / DENSE;
    for _ in 0..keys.len().div_ceil(dense) {
        ensure!(!stop.load(Relaxed), "S3 copy cancelled");
        let start = after.as_deref().filter(|_| token.is_none());
        let page = store.page(prefix, false, token.as_deref(), start).await;
        let page = Page::shown(page)?;
        let mut found = 0;
        for entry in &page.entries {
            let same = seen.listed(entry);
            let expected = keys.binary_search(&entry.key.as_str()).is_ok();
            found += usize::from(expected && (same || seen.unknown(&entry.key).is_some()));
        }
        missing = missing.saturating_sub(found);
        // Where a listing starts after a key, it goes on in some order.
        let passed = after.is_some()
            && (found < dense
                || page.entries.last().map(|entry| entry.key.as_str()) >= keys.last().copied());
        if missing == 0 || passed || page.next.is_none() || page.next == token {
            break;
        }
        token = page.next;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
