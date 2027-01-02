//! Downloads that begin while their source is still being listed.
//!
//! A listing takes a request for every thousand keys, and unless there are
//! directories to divide it among, one request after another. With many small
//! objects, that can take as long as copying them. So the plan of a download
//! hands over the objects of each page as it arrives, and the copy begins with
//! the first page.
//!
//! What the listing finds later can no longer stop those from being copied. A
//! key that cannot be a path, or one that names a file where another needs a
//! directory, ends the copy then, as does a listing that fails. So a download
//! only begins so where there is nothing yet that it could replace.
//!
//! A directory whose marker is known is private until that has been read. So
//! markers are noted as they are listed, before anything that follows them is
//! copied ([`Directories::expect`]).
//!
//! Only a download of one prefix begins so. Of several sources, one that is
//! missing ends the copy before it has begun. Pruning needs the whole plan, and
//! so does signing the requests for another machine. A preview has nothing to
//! begin. A move removes what it has found, so it finds everything first.
use super::{fast::Mix, *};
use crate::s3::{client::is_directory_marker, listing::engine::Entry};
use std::future::Future;
use tokio::sync::{mpsc, oneshot, Semaphore};

/// An object to copy, and the service's time for it if the copy asks for that.
pub(super) type Planned = (Download, Option<(i64, u32)>);

/// Fit the limits to what the copy holds each time so many more are planned.
const OFTEN: u64 = 1000;

/// Sends the objects of a plan to be copied before all of it is made.
pub(super) struct EarlyStart {
    jobs: mpsc::Sender<Planned>,
    destination: Arc<Destination>,
    directories: Arc<Directories>,
    /// Told once the source is known to be a prefix. The copy can begin then.
    confirmed: Option<oneshot::Sender<()>>,
    /// The paths that these objects take, and how many others are left out.
    pub claims: BTreeMap<String, bool>,
    pub excluded: u64,
    mix: Mix,
    /// Those moved in parts when the limits were fitted last.
    divided: (usize, u64),
    room: crate::s3::tuning::DownloadRoom,
}

/// Where [`EarlyStart`] sends them.
pub(super) struct Arriving {
    pub jobs: mpsc::Receiver<Planned>,
    confirmed: oneshot::Receiver<()>,
}

/// A prefix that is copied, and where to.
pub(super) struct Contents<'a> {
    prefix: &'a str,
    path: &'a str,
    /// Whether to leave out an object at the prefix itself, which is its
    /// directory's marker: always, or if that has no path of its own.
    without_itself: (bool, bool),
}

impl<'a> Contents<'a> {
    pub fn new(
        engine: &Engine,
        selection: SourceSelection,
        prefix: &'a str,
        path: &'a str,
    ) -> Self {
        let contents = selection == SourceSelection::Contents;
        Self {
            prefix,
            path,
            without_itself: (contents, engine.options.route.between_buckets()),
        }
    }

    /// The path of an object beneath the prefix, and whether it is a directory's
    /// marker. `None` for one that is left out.
    pub fn place(&self, key: &str, size: u64) -> Result<Option<(String, bool)>> {
        let suffix = key
            .strip_prefix(self.prefix)
            .context("S3 listing returned a key outside the requested prefix")?;
        let directory = is_directory_marker(key, size);
        let (always, marker) = self.without_itself;
        if suffix.is_empty() && (always || (marker && directory && self.path.is_empty())) {
            return Ok(None);
        }
        let suffix = if directory {
            suffix.trim_end_matches('/')
        } else {
            suffix
        };
        let suffix =
            local::key_path(suffix.as_bytes()).with_context(|| format!("S3 source key {key:?}"))?;
        Ok(Some((local::join(self.path, &suffix), directory)))
    }
}

impl EarlyStart {
    pub fn new(destination: &Arc<Destination>, directories: &Arc<Directories>) -> (Self, Arriving) {
        // The plan never waits for the copy.
        let (jobs, planned) = mpsc::channel(Semaphore::MAX_PERMITS);
        let (confirm, confirmed) = oneshot::channel();
        let early = Self {
            jobs,
            destination: destination.clone(),
            directories: directories.clone(),
            confirmed: Some(confirm),
            claims: BTreeMap::new(),
            excluded: 0,
            mix: Mix::default(),
            divided: Default::default(),
            room: crate::s3::tuning::DownloadRoom::current(),
        };
        let arriving = Arriving {
            jobs: planned,
            confirmed,
        };
        (early, arriving)
    }
    /// Whether there is nothing at `path`, where the source goes.
    pub fn replaces_nothing(&self, path: &str) -> bool {
        let there = |path: &str| {
            let path = RelativePath::new(path.as_bytes())?;
            pruning::metadata_optional(&self.destination.root, &path)
        };
        there(path).is_ok_and(|there| there.is_none())
    }
    /// What to call once the source is known to be a prefix.
    pub fn confirmation(&mut self) -> impl FnOnce() + use<> {
        let confirmed = self.confirmed.take();
        move || {
            if let Some(confirmed) = confirmed {
                // The copy may have ended.
                let _ = confirmed.send(());
            }
        }
    }
    /// Plan the object that a listing of `contents` has just shown, as
    /// [`Engine::download_plan`] does, and have it copied. The names of the
    /// `source` and the `target` are the user's. If it is a marker that comes too
    /// `late` for that, only have its directory be private from here on.
    pub fn plan(
        &mut self,
        engine: &Engine,
        contents: &Contents<'_>,
        (source, target): (&str, &str),
        (entry, late): (&Entry, bool),
    ) -> Result<()> {
        engine.check_cancelled()?;
        let Some((path, directory)) = contents.place(&entry.key, entry.size)? else {
            return Ok(());
        };
        selection::check_placement(&path, directory)?;
        if !late {
            local::claim(&mut self.claims, &path, directory)?;
        }
        let expressions = &engine.args.selection.expressions;
        let service_time = entry
            .last_modified
            .filter(|_| expressions.uses_source_s3_time());
        let judged = selection::judge(
            expressions,
            &selection::Source {
                key: &entry.key,
                size: entry.size,
                directory,
                service_time,
                read: None,
            },
            selection::Named::Selector { key: source },
            &path,
            target,
        )?;
        if judged.excluded() {
            self.excluded += u64::from(!late);
            return Ok(());
        }
        let job = Download {
            expression_path: judged.expression_path,
            expression_destination_path: judged.expression_destination_path,
            kind: match directory {
                true => ObjectKind::Dir,
                false => ObjectKind::File,
            },
            key: entry.key.clone(),
            path,
            size: entry.size,
            listed: engine
                .in_bulk
                .load(Relaxed)
                .then_some(entry.etag.as_deref())
                .flatten()
                .map(|etag| Box::new(ListedContents { etag: etag.into() })),
            mapping: None,
            copy_source: None,
            source_object: None,
        };
        if late {
            let root = &self.destination.root;
            return self.directories.expect(root, &job, &engine.args);
        }
        self.send(engine, (job, service_time))
    }
    /// Have `planned` copied, within limits that suit all that is planned so far.
    pub fn send(&mut self, engine: &Engine, planned: Planned) -> Result<()> {
        let root = &self.destination.root;
        self.directories.expect(root, &planned.0, &engine.args)?;
        let size = planned.0.size;
        let largest = size > self.mix.largest;
        let room = self.mix.mixed_room();
        engine.count(&mut self.mix, size);
        if largest
            || (room > fast::PARTS_IN_PROGRESS && room != self.mix.mixed_room())
            || self.mix.count.is_multiple_of(OFTEN)
        {
            self.fit(engine);
        }
        engine.progress.files_total.fetch_add(1, Relaxed);
        engine.progress.bytes_total.fetch_add(size, Relaxed);
        self.jobs.try_send(planned).map_err(|_| Ended.into())
    }
    fn fit(&mut self, engine: &Engine) {
        let before = std::mem::replace(&mut self.divided, self.mix.divided);
        engine.go_on_with(&self.mix, self.room, before != self.divided);
    }
}

/// The copy has ended, so nothing more can be planned for it.
#[derive(Debug)]
struct Ended;
impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the S3 copy has ended")
    }
}
impl std::error::Error for Ended {}

/// How a copy ended that was planned at the same time. Whichever of the two
/// failed first says why.
pub(super) fn ended(planning: Result<()>, copying: Result<()>) -> Result<()> {
    match (planning, copying) {
        (Err(planning), Err(copying)) if planning.is::<Ended>() => Err(copying),
        (planning, copying) => planning.and(copying),
    }
}

impl Arriving {
    /// The first object planned, once the source is known to be a prefix. Waits
    /// forever if that is not so, or if there is none.
    async fn first(&mut self) -> Planned {
        if (&mut self.confirmed).await.is_ok() {
            if let Some(first) = self.jobs.recv().await {
                return first;
            }
        }
        std::future::pending().await
    }
}

impl Engine {
    /// Whether this download may begin while its plan is made, if nothing is there
    /// yet ([`EarlyStart::replaces_nothing`]).
    pub(super) fn may_begin_early(&self) -> bool {
        self.options.route == Route::Download
            // One source.
            && self.args.native.locations.len() == 2
            && self.args.mapping.input.is_none()
            && self.authorization.is_none()
            && !self.args.delete
            && !self.args.copy_policy.moving
            && !self.args.dry_run
    }

    /// Wait until the copy can begin: for the whole plan, or for its first
    /// objects to arrive. Returns which, and what is planned by then.
    pub(super) async fn begin(
        &self,
        planning: &mut (impl Future<Output = Result<DownloadPlan>> + Unpin),
        arriving: &mut Option<Arriving>,
    ) -> Result<(bool, DownloadPlan)> {
        let Some(arriving) = arriving else {
            return Ok((true, planning.await?));
        };
        let (whole, mut plan, first) = tokio::select! {
            biased;
            plan = &mut *planning => (true, plan?, None),
            first = arriving.first() => (false, DownloadPlan::default(), Some(first)),
        };
        // A plan that turned out to be for an object has nothing to do with what
        // was listed beneath that. Its start is gone.
        if whole && plan.start.is_none() {
            return Ok((whole, plan));
        }
        let times = self.args.selection.expressions.uses_source_s3_time();
        let more = std::iter::from_fn(|| arriving.jobs.try_recv().ok());
        for (job, service_time) in first.into_iter().chain(more) {
            plan.jobs.push(job);
            if times {
                plan.service_times.push(service_time);
            }
        }
        Ok((whole, plan))
    }

    /// Finish the plan of a copy that has begun, and have the rest of it copied.
    pub(super) async fn plan_rest(
        &self,
        planning: impl Future<Output = Result<DownloadPlan>>,
    ) -> Result<()> {
        let plan = planning.await?;
        let mut start = plan.start.context("no copy has begun")?;
        let mut service_times = plan.service_times.into_iter();
        for job in plan.jobs {
            start.send(self, (job, service_times.next().flatten()))?;
        }
        start.directories.all_known();
        // However many the last page showed.
        start.fit(self);
        // Whoever sees this also sees the last sizes.
        self.progress.scan_done.store(true, Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
