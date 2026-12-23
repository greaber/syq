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
//! directory, ends the copy then, as does a listing that fails.
//!
//! Only a download of one prefix begins so. Of several sources, one that is
//! missing ends the copy before it has begun. Pruning needs the whole plan, and
//! so does signing the requests for another machine. A preview has nothing to
//! begin.
use super::{fast::Mix, *};
use crate::s3::{client::is_directory_marker, listing::engine::Entry};
use std::{future::Future, pin::Pin};
use tokio::sync::{mpsc, oneshot, Semaphore};

/// An object to copy, and the service's time for it if the copy asks for that.
pub(super) type Planned = (Download, Option<(i64, u32)>);

/// Fit the limits to what the copy holds each time so many more are planned.
const OFTEN: u64 = 1000;

/// Sends the objects of a plan to be copied before all of it is made.
pub(super) struct EarlyStart {
    jobs: mpsc::Sender<Planned>,
    /// Told once the source is known to be a prefix.
    confirmed: Option<oneshot::Sender<()>>,
    /// The paths that these objects take, and how many others are left out.
    pub claims: BTreeMap<String, bool>,
    pub excluded: u64,
    mix: Mix,
    /// How many small objects the open files left room for.
    room: usize,
}

/// Where [`EarlyStart`] sends them.
pub(super) struct Arriving {
    pub jobs: mpsc::Receiver<Planned>,
    confirmation: Option<oneshot::Receiver<()>>,
    confirmed: bool,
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
    fn new() -> (Self, Arriving) {
        // The plan never waits for the copy.
        let (jobs, planned) = mpsc::channel(Semaphore::MAX_PERMITS);
        let (confirmed, confirmation) = oneshot::channel();
        let early = Self {
            jobs,
            confirmed: Some(confirmed),
            claims: BTreeMap::new(),
            excluded: 0,
            mix: Mix::default(),
            room: crate::s3::tuning::small_object_capacity(0).unwrap_or(256),
        };
        let arriving = Arriving {
            jobs: planned,
            confirmation: Some(confirmation),
            confirmed: false,
        };
        (early, arriving)
    }
    /// What to call once the source is known to be a prefix. The copy waits for
    /// that.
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
    /// `source` and the `target` are the user's.
    pub fn plan(
        &mut self,
        engine: &Engine,
        contents: &Contents<'_>,
        (source, target): (&str, &str),
        entry: &Entry,
    ) -> Result<()> {
        engine.check_cancelled()?;
        let Some((path, directory)) = contents.place(&entry.key, entry.size)? else {
            return Ok(());
        };
        selection::check_placement(&path, directory)?;
        local::claim(&mut self.claims, &path, directory)?;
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
            self.excluded += 1;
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
            mapping: None,
            copy_source: None,
            source_object: None,
        };
        self.send(engine, (job, service_time))
    }
    /// Have `planned` copied, within limits that suit all that is planned so far.
    pub fn send(&mut self, engine: &Engine, planned: Planned) -> Result<()> {
        let size = planned.0.size;
        let largest = size > self.mix.largest;
        engine.count(&mut self.mix, size);
        if largest || self.mix.count.is_multiple_of(OFTEN) {
            engine.go_on_with(&self.mix, self.room);
        }
        engine.progress.files_total.fetch_add(1, Relaxed);
        engine.progress.bytes_total.fetch_add(size, Relaxed);
        // It is closed only once the copy has ended, which says why.
        let sent = self.jobs.try_send(planned);
        sent.map_err(|_| anyhow::anyhow!("S3 copy cancelled"))
    }
}

impl Arriving {
    /// The first object planned, once the source is known to be a prefix. Waits
    /// forever if that is not so, or if there is none.
    async fn first(&mut self) -> Planned {
        if let Some(confirmation) = &mut self.confirmation {
            self.confirmed = confirmation.await.is_ok();
            self.confirmation = None;
        }
        if self.confirmed {
            if let Some(first) = self.jobs.recv().await {
                return first;
            }
        }
        std::future::pending().await
    }
    /// The other objects planned so far, if the source is known to be a prefix.
    fn more(&mut self) -> impl Iterator<Item = Planned> + '_ {
        if let Some(mut confirmation) = self.confirmation.take() {
            self.confirmed = confirmation.try_recv().is_ok();
        }
        std::iter::from_fn(|| self.jobs.try_recv().ok().filter(|_| self.confirmed))
    }
}

impl Engine {
    /// The two ends of a plan that is copied while it is made, if this download
    /// may begin so.
    pub(super) fn start_early(&self) -> Option<(EarlyStart, Arriving)> {
        let begins = self.options.route == Route::Download
            // One source.
            && self.args.native.locations.len() == 2
            && self.args.mapping.input.is_none()
            && self.authorization.is_none()
            && !self.args.delete
            && !self.args.dry_run;
        begins.then(EarlyStart::new)
    }

    /// Wait until the copy can begin: for the whole plan, or for its first
    /// objects to arrive. Returns which, and what is planned by then.
    pub(super) async fn begin(
        &self,
        mut planning: Pin<&mut impl Future<Output = Result<DownloadPlan>>>,
        arriving: &mut Option<Arriving>,
    ) -> Result<(bool, DownloadPlan)> {
        let Some(arriving) = arriving else {
            return Ok((true, planning.await?));
        };
        let (whole, mut plan, first) = tokio::select! {
            biased;
            plan = &mut planning => (true, plan?, None),
            first = arriving.first() => (false, DownloadPlan::default(), Some(first)),
        };
        let times = self.args.selection.expressions.uses_source_s3_time();
        for (job, service_time) in first.into_iter().chain(arriving.more()) {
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
        planning: Pin<&mut impl Future<Output = Result<DownloadPlan>>>,
    ) -> Result<()> {
        let plan = planning.await?;
        let mut start = plan.start.context("no copy has begun")?;
        let mut service_times = plan.service_times.into_iter();
        for job in plan.jobs {
            start.send(self, (job, service_times.next().flatten()))?;
        }
        self.progress.scan_done.store(true, Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
