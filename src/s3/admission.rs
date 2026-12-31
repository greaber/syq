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
use tokio::sync::watch;

/// Objects in progress for each request the limit allows. The objects
/// beyond the limit get ready meanwhile (read, hash or check local files)
/// and then wait for a permit, so requests never wait for preparation, and
/// that waiting shows the request limit there is demand for more.
const OBJECTS_PER_REQUEST: usize = 2;

/// A download has up to so many objects in progress while it could send more
/// requests. An object that has arrived keeps its place until it is written,
/// which can take far longer than its request, as on a network filesystem. Few
/// requests are in flight then, so that nothing raises their limit, wherever it
/// was. If it alone decided, the destination could run out of files to write.
pub(super) const DOWNLOADS: usize = 256;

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
    /// The most objects in progress while more requests could be sent, if their
    /// limit would allow fewer objects.
    pub idle: usize,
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
                let idle = if requests.is_idle() { self.idle } else { 0 };
                limit
                    .saturating_mul(OBJECTS_PER_REQUEST)
                    .max(idle)
                    .min(self.ready)
                    .max(limit)
                    .min(requests.objects().unwrap_or(self.objects))
            }
            None => self.objects,
        }
        .max(1)
    }
}

// Each object gets a runtime task so hashing and filesystem work can use more
// than one executor thread. JoinSet bounds live tasks and aborts them together
// when the copy is cancelled; detached uploads must never outlive the command.
pub(super) async fn parallel<T, F, Fut>(
    jobs: Vec<T>,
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
    let mut jobs = jobs.into_iter();
    let mut error = None;
    loop {
        // A lower limit lets the objects in progress finish; it only
        // delays the next ones.
        let limit = concurrency.limit();
        while error.is_none() && tasks.len() < limit {
            let Some(job) = jobs.next() else { break };
            // A job's future can be tens of kilobytes. Box it once here
            // rather than move it into the task and again into its allocation.
            tasks.spawn(Box::pin(work(job)));
        }
        if tasks.is_empty() {
            break;
        }
        tokio::select! {
            result = tasks.join_next() => {
                if let Err(e) = result.unwrap().map_err(anyhow::Error::from).and_then(|r| r) {
                    error.get_or_insert(e);
                }
            }
            () = changed(&mut limits), if error.is_none() && jobs.len() > 0 => {}
        }
    }
    error.map_or(Ok(()), Err)
}

/// As [`parallel`], for jobs that arrive while earlier ones run: first
/// those of `first`, then those `jobs` delivers. A job is taken only when
/// there is room to run it, so whatever sends them stays no further ahead
/// than the channel holds. After the first error no more are taken, and
/// returning drops `jobs`, which tells the sender to stop.
pub(super) async fn parallel_stream<T, F, Fut>(
    mut jobs: tokio::sync::mpsc::Receiver<T>,
    first: Vec<T>,
    concurrency: Concurrency,
    mut work: F,
) -> Result<()>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    use tokio::sync::mpsc::error::TryRecvError;
    let mut limits = concurrency
        .requests
        .as_ref()
        .map(|requests| requests.subscribe());
    let mut tasks = tokio::task::JoinSet::new();
    let mut first = first.into_iter();
    let mut open = true;
    let mut error = None;
    loop {
        // A newly listed object may itself lower the limit for those
        // that follow it, even with a full queue ready to run.
        while error.is_none() && tasks.len() < concurrency.limit() {
            let job = match first.next() {
                Some(job) => job,
                None if open => match jobs.try_recv() {
                    Ok(job) => job,
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        open = false;
                        break;
                    }
                },
                None => break,
            };
            tasks.spawn(Box::pin(work(job)));
        }
        // With room left, the next job is awaited along with those running.
        let waiting =
            error.is_none() && open && first.len() == 0 && tasks.len() < concurrency.limit();
        if tasks.is_empty() && !waiting {
            break;
        }
        tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(e) = result.unwrap().map_err(anyhow::Error::from).and_then(|r| r) {
                    error.get_or_insert(e);
                }
            }
            job = jobs.recv(), if waiting => match job {
                Some(job) => {
                    tasks.spawn(Box::pin(work(job)));
                }
                None => open = false,
            },
            () = changed(&mut limits), if error.is_none() && (open || first.len() > 0) => {}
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
