//! Admit a batch's objects as fast as the request limit can use them.
//!
//! Objects do not have a controller of their own: the request limit in
//! `tuning` is the one measured quantity, and the number of objects in
//! progress follows it. An object takes a permit for each request it sends,
//! whether the request checks the object or transfers it, so objects that
//! turn out to need nothing hold no permit and finish at once.
use anyhow::Result;
use futures_util::{
    future::{self, Either},
    stream, Stream, StreamExt,
};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::sync::{mpsc, watch};

mod spreading;
use spreading::Spreading;

/// Objects in progress for each request the limit allows. The objects
/// beyond the limit get ready meanwhile (read, hash or check local files)
/// and then wait for a permit, so requests never wait for preparation, and
/// that waiting shows the request limit there is demand for more.
pub(super) const OBJECTS_PER_REQUEST: usize = 2;

pub(super) struct Concurrency {
    /// The most objects in progress: what the batch's memory and
    /// descriptors allow, or a count the user fixed. `requests` can say
    /// otherwise later (`Budget::fit`).
    pub objects: usize,
    /// The most objects in progress that may be getting ready beside those
    /// the request limit already allows, such as files to upload that the
    /// upload buffers can hold while they wait: one prepared without room
    /// is read twice.
    pub ready: usize,
    /// The request limit the objects in progress follow. `None` keeps
    /// `objects` in progress.
    pub requests: Option<Arc<super::tuning::Budget>>,
}

impl Concurrency {
    /// The number of objects to keep in progress now.
    pub fn limit(&self) -> usize {
        match &self.requests {
            Some(requests) => {
                let limit = requests.room();
                let objects = limit
                    .saturating_mul(OBJECTS_PER_REQUEST)
                    .min(self.ready)
                    .max(limit);
                let most = requests.objects().unwrap_or(self.objects);
                requests
                    .beside_arrived(objects)
                    .min(most + requests.waiting())
            }
            None => self.objects,
        }
        .max(1)
    }
}

/// The jobs of a batch that have yet to begin.
pub(super) enum Waiting<T> {
    InOrder(VecDeque<T>),
    /// Each has the path of the file it is for in the destination, or none if
    /// it goes before all that have one.
    Spread(Box<Spreading<T>>, Spread<T>),
}

/// How jobs are spread.
pub(super) struct Spread<T> {
    path: fn(&T) -> Option<&str>,
    /// How many may be in progress now, if more would only wait for the
    /// destination.
    most: Box<dyn Fn() -> Option<usize> + Send>,
}

impl<T> Spread<T> {
    pub(super) fn new(
        path: fn(&T) -> Option<&str>,
        most: impl Fn() -> Option<usize> + Send + 'static,
    ) -> Self {
        let most = Box::new(most);
        Self { path, most }
    }
}

impl<T> From<Vec<T>> for Waiting<T> {
    fn from(jobs: Vec<T>) -> Self {
        Self::InOrder(jobs.into())
    }
}

impl<T> Waiting<T> {
    /// `jobs`, spread over the directories of a destination where every change
    /// of a directory waits a round trip for the one before.
    pub(super) fn spread(jobs: Vec<T>, how: Spread<T>) -> Self {
        let jobs = Spreading::new(jobs, how.path);
        Self::Spread(Box::new(jobs), how)
    }
    /// How many jobs may be in progress now. A count the user fixed holds.
    fn limit(&self, concurrency: &Concurrency) -> usize {
        let limit = concurrency.limit();
        match self {
            Self::Spread(_, how) if concurrency.requests.is_some() => {
                (how.most)().map_or(limit, |most| limit.min(most))
            }
            _ => limit,
        }
    }
    fn push(&mut self, job: T) {
        match self {
            Self::InOrder(jobs) => jobs.push_back(job),
            Self::Spread(jobs, how) => jobs.push(job, how.path),
        }
    }
    /// The next job, with a directory if this is to be told when it is `done`.
    fn next(&mut self) -> Option<(Option<spreading::Path>, T)> {
        match self {
            Self::InOrder(jobs) => jobs.pop_front().map(|job| (None, job)),
            Self::Spread(jobs, _) => jobs.next(),
        }
    }
    fn done(&mut self, directory: Option<spreading::Path>) {
        if let (Self::Spread(jobs, _), Some(directory)) = (self, directory) {
            jobs.done(&directory);
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            Self::InOrder(jobs) => jobs.is_empty(),
            Self::Spread(jobs, _) => jobs.is_empty(),
        }
    }
    /// Take jobs that have arrived: all, if they are to be spread, or else one
    /// if there is no other. False once no more can come.
    fn take(&mut self, jobs: &mut mpsc::Receiver<T>) -> bool {
        while self.is_empty() || matches!(self, Self::Spread(..)) {
            match jobs.try_recv() {
                Ok(job) => self.push(job),
                Err(error) => return error == mpsc::error::TryRecvError::Empty,
            }
        }
        true
    }
}

// Each object gets a runtime task so hashing and filesystem work can use more
// than one executor thread. JoinSet bounds live tasks and aborts them together
// when the copy is cancelled; detached uploads must never outlive the command.
pub(super) async fn parallel<T, F, Fut>(
    jobs: Vec<T>,
    concurrency: Concurrency,
    work: F,
) -> Result<()>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    parallel_waiting(jobs.into(), concurrency, work).await
}

/// As [`parallel`], for jobs in the order that `jobs` gives them.
pub(super) async fn parallel_waiting<T, F, Fut>(
    jobs: Waiting<T>,
    concurrency: Concurrency,
    work: F,
) -> Result<()>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    // Nothing else arrives.
    let (_, none) = mpsc::channel(1);
    parallel_stream(none, jobs, concurrency, work).await
}

/// As [`parallel`], for jobs that arrive while earlier ones run: first
/// those of `first`, then those `jobs` delivers. A job is taken only when
/// there is room to run it, so whatever sends them stays no further ahead
/// than the channel holds. Only jobs that are to be spread are all taken as
/// they arrive. After the first error no more are taken, and
/// returning drops `jobs`, which tells the sender to stop.
pub(super) async fn parallel_stream<T, F, Fut>(
    mut jobs: mpsc::Receiver<T>,
    first: impl Into<Waiting<T>>,
    concurrency: Concurrency,
    mut work: F,
) -> Result<()>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let mut limits = concurrency
        .requests
        .as_ref()
        .map(|requests| requests.subscribe());
    let mut tasks = tokio::task::JoinSet::new();
    let mut first = first.into();
    let mut open = true;
    let mut error = None;
    loop {
        // A newly listed object may itself lower the limit for those
        // that follow it, even with a full queue ready to run. A lower limit
        // lets the objects in progress finish; it only delays the next ones.
        while error.is_none() && tasks.len() < first.limit(&concurrency) {
            open = open && first.take(&mut jobs);
            let Some((directory, job)) = first.next() else {
                break;
            };
            // A job's future can be tens of kilobytes. Box it once here
            // rather than move it into the task and again into its allocation.
            let work = Box::pin(work(job));
            tasks.spawn(async move { (directory, work.await) });
        }
        // With room left, the next job is awaited along with those running.
        let waiting =
            error.is_none() && open && first.is_empty() && tasks.len() < first.limit(&concurrency);
        if tasks.is_empty() && !waiting {
            break;
        }
        tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                let result = match result.unwrap() {
                    Ok((directory, result)) => {
                        first.done(directory);
                        result
                    }
                    Err(e) => Err(e.into()),
                };
                if let Err(e) = result {
                    error.get_or_insert(e);
                }
            }
            job = jobs.recv(), if waiting => match job {
                Some(job) => first.push(job),
                None => open = false,
            },
            () = changed(&mut limits), if error.is_none() && (open || !first.is_empty()) => {}
        }
    }
    error.map_or(Ok(()), Err)
}

/// A task that ends when nothing waits for it any longer.
struct Task<T>(tokio::task::JoinHandle<Result<T>>);
impl<T> Future for Task<T> {
    type Output = Result<T>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = ready!(Pin::new(&mut self.0).poll(cx));
        Poll::Ready(result.map_err(anyhow::Error::from).and_then(|r| r))
    }
}
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The results of `lookups` in their order. Those after the next result run
/// ahead of it, as many as the limit on `requests` can use and at most
/// `most`, so no more results than that wait for their turn. What is known
/// without a lookup is given as its result.
///
/// Each lookup runs in a task of its own. One that has a request in flight
/// then finishes it, and gives up its slot, also while the caller is busy with
/// an earlier result and polls nothing here.
pub(super) fn in_order<T, F>(
    lookups: impl Stream<Item = Either<Result<T>, F>>,
    requests: Arc<super::tuning::Budget>,
    most: usize,
) -> impl Stream<Item = Result<T>>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let mut lookups = Box::pin(lookups.fuse());
    let mut running = VecDeque::new();
    stream::poll_fn(move |cx| {
        let ahead = requests.room().saturating_mul(OBJECTS_PER_REQUEST);
        let mut open = true;
        while open && running.len() < ahead.min(most).max(1) {
            match lookups.as_mut().poll_next(cx) {
                Poll::Ready(Some(Either::Left(known))) => {
                    running.push_back(Either::Left(future::ready(known)));
                }
                Poll::Ready(Some(Either::Right(lookup))) => {
                    running.push_back(Either::Right(Task(tokio::spawn(Box::pin(lookup)))));
                }
                Poll::Ready(None) => open = false,
                Poll::Pending => break,
            }
        }
        match running.front_mut() {
            Some(next) => {
                let result = ready!(Pin::new(next).poll(cx));
                running.pop_front();
                Poll::Ready(Some(result))
            }
            None if open => Poll::Pending,
            None => Poll::Ready(None),
        }
    })
}

/// A slow lookup at the front can leave nearly all the places occupied
/// by finished files. Give them another round of places to wait in.
/// Keep at most `most` lookups that could still use a connection or
/// hold a directory's first page. Stop admitting names at the first
/// observed error, which ends the caller's scan when its turn comes.
pub(super) fn source_lookups<T, F>(
    mut lookups: impl Iterator<Item = F>,
    requests: Arc<super::tuning::Budget>,
    most: usize,
    is_file: fn(&T) -> bool,
) -> impl Stream<Item = Result<T>>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let mut open = true;
    let mut running = stream::FuturesUnordered::new();
    let mut results = VecDeque::new();
    let mut first = 0;
    let mut held = 0;
    stream::poll_fn(move |cx| {
        loop {
            let ahead = requests.room().saturating_mul(OBJECTS_PER_REQUEST);
            let places = ahead.min(most).max(1);
            // Reserve in source order. A later directory must never take
            // the place that an earlier lookup still needs.
            while open && running.len() + held < places && results.len() < places.saturating_mul(2)
            {
                let Some(lookup) = lookups.next() else {
                    open = false;
                    break;
                };
                let index = first + results.len();
                let task = Task(tokio::spawn(Box::pin(lookup)));
                running.push(async move { (index, task.await) });
                results.push_back(None);
            }
            if let Some((result, keeps_place)) = results.front_mut().and_then(Option::take) {
                results.pop_front();
                first += 1;
                held -= usize::from(keeps_place);
                return Poll::Ready(Some(result));
            }
            // Wake for any completed lookup, even while the first is slow.
            let Some((index, result)) = ready!(running.poll_next_unpin(cx)) else {
                return Poll::Ready(None);
            };
            if result.is_err() {
                open = false;
            }
            let keeps_place = !result.as_ref().is_ok_and(is_file);
            held += usize::from(keeps_place);
            results[index - first] = Some((result, keeps_place));
        }
    })
}

/// Completes when the request limit changes.
async fn changed(limits: &mut Option<watch::Receiver<usize>>) {
    let followed = match limits {
        Some(limits) => limits.changed().await.is_ok(),
        None => false,
    };
    if !followed {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests;
