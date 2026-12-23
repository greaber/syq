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
        engine::{Page, Store},
    },
    local::{self, Source},
    report::{MatchBasis, Outcome},
    seen::{Seen, Shown, COMPARED, FEW, LARGE},
    Route,
};
use super::{discovery, discovery::predecessor, Download, Engine, Object, ObjectKind};
use crate::cli::{CopyCompare, IfExists, Location};
use crate::rooted::{RelativePath, Root, RootMetadata};
use anyhow::{ensure, Result};
use futures_util::{stream, StreamExt, TryStreamExt};
use std::{
    fs::File,
    io::Read as _,
    os::{fd::AsRawFd as _, unix::fs::MetadataExt as _},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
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
/// Files to compare before listing where the others would be.
const TRIED: usize = 8;
/// Keys to look for before deciding whether to go on: about what full pages
/// sent at once show.
const STAGE: usize = client::LISTING_REQUESTS * (PAGE - PAGE / ROOM);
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
        self.authorization.is_none()
            && !self.args.copy_policy.moving
            && !self.args.checksum
            && !self.args.hashing.transfer_integrity
            && !self.args.update
            && !self.args.existing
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
        if !self.remembers() || (few && plan.iter().all(|source| source.object_size() <= LARGE)) {
            return Ok(false);
        }
        let prefix = &self.destination_prefixes()?[0];
        let seen = self
            .seen
            .get_or_init(|| self.open_seen(prefix, Some(plan.len())));
        // For so few, it only tells which large files need not be read again.
        if few {
            return Ok(false);
        }
        self.compare(seen);
        // Pruning lists the whole destination, which shows them too.
        if seen.is_empty() || self.args.delete {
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
            && source.expected_hash.is_none()
            && self.compares_contents(source.metadata)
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
    /// Remember that a file has the contents of an object, though not its time.
    pub(super) fn found_same(&self, key: &str, reported: Option<&Object>, file: &RootMetadata) {
        if let Some(seen) = self.seen.get().filter(|_| !self.args.dry_run) {
            seen.found_same(key, reported, file, self.tuning.service_clock());
        }
    }
    fn found_listed(&self, key: &str, listed: Shown, file: &RootMetadata) {
        if let Some(seen) = self.seen.get().filter(|_| !self.args.dry_run) {
            seen.found_listed(key, listed, file, self.tuning.service_clock());
        }
    }
    /// Whether the object that `find` gives for `source` needs nothing from it.
    fn upload_matches(
        &self,
        source: &Source,
        find: impl FnOnce(&str, bool) -> Option<Object>,
    ) -> bool {
        source.expected_hash.is_none()
            && find(&source.key, self.matches_metadata(source.metadata)).is_some_and(|object| {
                self.upload_contents_match(source, source.object_size(), &object)
                    && self.upload_requested_metadata_matches(source, &object)
            })
    }
    /// Take the files whose objects a listing has shown to need nothing out
    /// of `plan`, which this puts in key order.
    pub(super) fn take_unchanged(&self, plan: &mut Vec<Source>) -> Vec<Source> {
        let Some(seen) = self.seen.get().filter(|seen| !seen.is_empty()) else {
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
        if source.kind() == ObjectKind::Dir || source.expected_hash.is_some() {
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
        if !sure || self.matches_metadata(source.metadata) {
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
            && source.expected_hash.is_none()
            && !self.matches_metadata(source.metadata);
        if !compares {
            return None;
        }
        let basis = match source.kind() {
            ObjectKind::File => {
                let file = source.open().ok()?;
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
        if source.kind() == ObjectKind::File {
            self.found_listed(&source.key, listed, &source.meta);
        }
        self.progress
            .bytes_unchanged
            .fetch_add(listed.size(), Relaxed);
        Some(Outcome::Matched(basis))
    }
    /// The same for a download to the file at `path`.
    pub(super) fn listed_download(
        &self,
        job: &Download,
        root: &Root,
        path: &RelativePath,
        existing: Option<crate::rooted::RootMetadata>,
    ) -> Option<Outcome> {
        // What a request has shown of an object counts for more.
        if job.kind != ObjectKind::File || job.source_object.is_some() {
            return None;
        }
        let seen = self.seen.get()?;
        let existing = existing.filter(|m| m.is_file() && job.mapping.is_none())?;
        let nothing = local::MetadataChange::None;
        let same = seen.same_contents(&job.key, &existing, true);
        if same && self.compares_contents(None) && existing.len == job.size {
            return Some(self.kept(job.size, nothing, MatchBasis::StoredHash));
        }
        let listed = seen.unknown(&job.key)?;
        let sizes = (existing.len, job.size);
        if sizes != (listed.size(), listed.size()) || self.matches_metadata(None) {
            return None;
        }
        let file = root.open_regular_read(path).ok()?;
        if !is_copy(seen, &file, &listed)? {
            return None;
        }
        // It could be another file than the one seen before.
        if super::FileState::of(&file.metadata().ok()?) == super::FileState::from(&existing) {
            self.found_listed(&job.key, listed, &existing);
        }
        Some(self.kept(listed.size(), nothing, MatchBasis::StoredHash))
    }
    /// List where the objects of `plan`, which is in key order, would be, if
    /// the first few that the destination showed are its files with the same
    /// contents: then most of the others are probably there and the same. The
    /// listing that shows which are absent goes on if many are left.
    pub(super) async fn compare_plan(&self, plan: &[Source]) -> Result<()> {
        let (Some(discovery), Some(seen)) = (self.discovery.get(), self.seen.get()) else {
            return Ok(());
        };
        let Some(sample) = discovery.sample() else {
            return Ok(());
        };
        let left = match looks_copied(seen, plan, sample) {
            true => self.compare_pages(plan, seen).await?,
            false => plan.len(),
        };
        discovery.follow(left >= discovery::BACKGROUND_KEYS);
        Ok(())
    }
    /// Returns how many files of `plan` are left that no page has shown an
    /// object for that can be compared.
    async fn compare_pages(&self, plan: &[Source], seen: &Seen) -> Result<usize> {
        let mut small = plan
            .iter()
            .filter(|source| source.object_size() <= COMPARED)
            .map(|source| source.key.as_str());
        let mut left = plan.len();
        // These pages show again what is still there.
        seen.forget_unknown();
        // The first keys say little about the rest of a large plan.
        loop {
            let keys: Vec<&str> = small.by_ref().take(STAGE).collect();
            if keys.is_empty() || self.read_pages(&keys, seen).await?.is_some() {
                break;
            }
            let found = keys
                .iter()
                .filter(|key| seen.unknown(key).is_some())
                .count();
            left -= found;
            if found * 2 < keys.len() {
                break;
            }
        }
        Ok(left)
    }
    /// Whether a listing has shown an object to compare `source` with.
    pub(super) fn comparable(&self, source: &Source) -> bool {
        let seen = self.seen.get();
        seen.is_some_and(|seen| seen.unknown(&source.key).is_some())
    }
    /// Whether the marker of an existing directory has nothing for it.
    pub(super) fn keeps_directory(&self, job: &Download) -> bool {
        self.remembers() && job.mapping.is_none() && !self.matches_metadata(None)
    }
    fn destination_pages(&self, most: usize) -> Pages {
        let store = listing::S3 {
            client: self.client.clone(),
            bucket: self.options.bucket.as_str().into(),
            divides: false,
        };
        Pages { store, most }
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
                // Both check that the source is still the one planned, and
                // that it can be read, as for any other unchanged file.
                let checked = match kind {
                    ObjectKind::File => source.open().map(drop),
                    _ => source.bytes().map(drop),
                };
                let result = checked.map(|()| {
                    let size = source.object_size();
                    engine.progress.bytes_unchanged.fetch_add(size, Relaxed);
                    let basis = match engine.same_upload(&source, true) {
                        true => MatchBasis::StoredHash,
                        false => MatchBasis::quick(kind, engine.args.copy_policy.compare),
                    };
                    Outcome::Matched(basis)
                });
                engine.settle(&source.label, &source.key, kind, &result, None);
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
        let expected = self.seen.get().and_then(|seen| seen.expected(prefix));
        expected.is_some_and(|expected| expected.goes_on())
    }
    /// Whether an earlier copy found objects under what this download names, or
    /// left files here, so that it lists there before it knows that no object
    /// has that name.
    pub(super) fn expects_directory(&self, locations: &[Location], here: bool) -> bool {
        locations.len() == 1
            && self.tuning.request_limit() > 1
            && self.seen.get().is_some_and(|seen| here || !seen.is_empty())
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

/// Whether the first few objects of the destination are copies of files in
/// `plan`: of so many that a page showed, these positions.
fn looks_copied(seen: &Seen, plan: &[Source], (shown, planned): (usize, &[usize])) -> bool {
    let same = |source: &Source| {
        let listed = seen.unknown(&source.key)?;
        Some(compare(&source.open().ok()?, &listed)?.0)
    };
    // Some services have ETags of this form that are no MD5, and some files
    // are not in memory. A few of them show that.
    let files = planned.iter().map(|at| &plan[*at]);
    let files: Vec<_> = files
        .filter(|source| source.kind() == ObjectKind::File && source.object_size() <= COMPARED)
        .collect();
    let tried = files.iter().step_by(files.len().div_ceil(TRIED).max(1));
    let tried: Vec<_> = tried.map(|source| same(source) == Some(true)).collect();
    let copied = tried.iter().filter(|same| **same).count();
    planned.len() * 2 >= shown && copied > 0 && copied * 2 >= tried.len()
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
    #[cfg(debug_assertions)]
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
struct Pages {
    store: listing::S3,
    most: usize,
}
impl Store for Pages {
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
        self.store
            .request(prefix, delimiter, token, start_after, self.most as i32)
            .await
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
