//! Bounded execution shared by recursive removal and selected-entry pruning.
//! Producers own discovery and dependencies; workers own admission and retirement.
use super::{Concurrency, Control, SAMPLE};
use anyhow::Result;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub(crate) trait Work: Send + Sized + 'static {
    type Outcome: Send;
    const THREAD_NAME: Option<&'static str> = None;
    fn run(self, pool: &Arc<Pool<Self>>);
    /// How many entries an outcome is about.
    fn count(_: &Self::Outcome) -> usize {
        1
    }
    fn completed(outcome: &Self::Outcome) -> u64;
}

/// The coordinator hands on outcomes about this many entries at a time.
const BATCH: usize = 200;

pub(crate) struct Pool<T: Work> {
    pub(crate) sender: Mutex<Option<mpsc::SyncSender<T>>>,
    pub(crate) pending: Mutex<usize>,
    pub(crate) events: mpsc::Sender<Result<Option<T::Outcome>, ()>>,
    pub(crate) dry_run: bool,
    pub(crate) cancelled: AtomicBool,
    pub(crate) limit: AtomicUsize,
    /// Threads started so far. They are started as tasks wait for one.
    pub(crate) threads: AtomicUsize,
    pub(crate) active: AtomicUsize,
    pub(crate) parked: Mutex<()>,
    pub(crate) waiting: AtomicUsize,
    pub(crate) wake: Condvar,
}

impl<T: Work> Pool<T> {
    /// Queue a task, or return it if there is no room for it.
    pub(crate) fn submit(&self, task: T) -> Result<(), T> {
        let pending = {
            let mut pending = self.pending.lock().unwrap();
            *pending += 1;
            *pending
        };
        self.queue(task, pending)
    }

    /// Queue a task that this worker could do itself, or return it if the
    /// others have enough to do.
    pub(crate) fn offer(&self, task: T) -> Result<(), T> {
        let pending = {
            let mut pending = self.pending.lock().unwrap();
            if !self.too_few(*pending) {
                return Err(task);
            }
            *pending += 1;
            *pending
        };
        self.queue(task, pending)
    }

    /// Queue a task that was counted as pending.
    fn queue(&self, task: T, pending: usize) -> Result<(), T> {
        let queued = self
            .sender
            .lock()
            .unwrap()
            .as_ref()
            .expect("native removal submitted work after shutdown")
            .try_send(task);
        match queued {
            Ok(()) => {
                let threads = self.threads.load(Ordering::Relaxed);
                if threads < pending.min(self.limit.load(Ordering::Relaxed)) {
                    // The coordinator starts threads: wake it.
                    let _ = self.events.send(Ok(None));
                }
                Ok(())
            }
            Err(mpsc::TrySendError::Full(task) | mpsc::TrySendError::Disconnected(task)) => {
                self.task_done();
                Err(task)
            }
        }
    }

    pub(crate) fn task_done(&self) {
        let finished = {
            let mut pending = self.pending.lock().unwrap();
            *pending -= 1;
            *pending == 0
        };
        if finished {
            // The coordinator can consume the last outcome before this task
            // finishes. Wake it again so completion cannot wait for EVENT_POLL.
            let _ = self.events.send(Ok(None));
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        *self.pending.lock().unwrap() == 0
    }

    pub(crate) fn close(&self) {
        self.sender.lock().unwrap().take();
        let _parked = self.parked.lock().unwrap();
        self.wake.notify_all();
    }

    pub(crate) fn set_limit(&self, limit: usize) {
        let _parked = self.parked.lock().unwrap();
        self.limit.store(limit, Ordering::Relaxed);
        self.wake.notify_all();
    }

    pub(crate) fn enter(&self) -> ActiveWorker<'_, T> {
        if !self.try_enter() {
            let parked = self.parked.lock().unwrap();
            let _parked = self.wait_for_capacity(parked);
        }
        ActiveWorker(self)
    }

    pub(crate) fn try_enter(&self) -> bool {
        let mut active = self.active.load(Ordering::SeqCst);
        loop {
            if active >= self.limit.load(Ordering::Relaxed) && !self.is_cancelled() {
                return false;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(current) => active = current,
            }
        }
    }

    pub(crate) fn wait_for_capacity<'a>(
        &self,
        mut parked: std::sync::MutexGuard<'a, ()>,
    ) -> std::sync::MutexGuard<'a, ()> {
        // Register before checking capacity. Together with the sequentially
        // consistent release/check in ActiveWorker::drop, this prevents a
        // missed wakeup without locking on uncontended admission or release.
        self.waiting.fetch_add(1, Ordering::SeqCst);
        while !self.try_enter() {
            parked = self.wake.wait(parked).unwrap();
        }
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        parked
    }

    /// A scan may go on with work that the queue has no room for. Let
    /// excess workers pause in that scan, retaining its existing state. Any
    /// worker can resume when another releases capacity; worker IDs cannot
    /// decide admission because a parked scan still needs to finish.
    /// Call only while active and without a directory mutation permit.
    pub(crate) fn retire_excess(&self) {
        if !self.has_excess() {
            return;
        }
        let parked = self.parked.lock().unwrap();
        if self.has_excess() && !self.is_cancelled() {
            self.active.fetch_sub(1, Ordering::SeqCst);
            let _parked = self.wait_for_capacity(parked);
        }
    }

    pub(crate) fn has_excess(&self) -> bool {
        self.active.load(Ordering::Relaxed) > self.limit.load(Ordering::Relaxed)
    }

    /// Whether it takes more pending tasks to keep every worker busy and to tell
    /// whether more of them would be faster.
    fn too_few(&self, pending: usize) -> bool {
        let limit = self.limit.load(Ordering::Relaxed);
        pending < limit + limit.min(16)
    }

    /// Whether the workers have too little to do.
    pub(crate) fn runs_dry(&self) -> bool {
        self.too_few(*self.pending.lock().unwrap())
    }

    pub(crate) fn backlogged(&self) -> bool {
        !self.runs_dry()
            && self.active.load(Ordering::Relaxed) <= self.limit.load(Ordering::Relaxed)
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let _parked = self.parked.lock().unwrap();
        self.wake.notify_all();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) fn outcome(&self, outcome: T::Outcome) {
        if !self.is_cancelled() {
            let _ = self.events.send(Ok(Some(outcome)));
        }
    }
}

/// Capacity belongs to a worker only while it can make progress. In
/// particular, waiting for an empty task queue must release it so a paused
/// scan can resume and produce the remaining work.
pub(crate) struct ActiveWorker<'a, T: Work>(&'a Pool<T>);

impl<T: Work> Drop for ActiveWorker<'_, T> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
        if self.0.waiting.load(Ordering::SeqCst) != 0 {
            let _parked = self.0.parked.lock().unwrap();
            self.0.wake.notify_one();
        }
    }
}

pub(crate) fn worker_loop<T: Work>(pool: Arc<Pool<T>>, receiver: Arc<Mutex<mpsc::Receiver<T>>>) {
    loop {
        let mut task = match receiver.lock().unwrap().recv() {
            Ok(task) => task,
            Err(_) => return,
        };
        let _active = pool.enter();
        loop {
            pool.retire_excess();
            task.run(&pool);
            pool.task_done();
            // Keep admission across available work, but never while waiting
            // on the queue: paused scans may be its only remaining producers.
            let next = match receiver.try_lock() {
                Ok(receiver) => receiver.try_recv(),
                Err(std::sync::TryLockError::WouldBlock) => break,
                Err(error) => panic!("removal receiver lock poisoned: {error}"),
            };
            match next {
                Ok(next) => task = next,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
    }
}

pub(crate) fn emit<T: Work>(
    pool: &Pool<T>,
    batch: &mut Vec<T::Outcome>,
    sink: &mut dyn FnMut(Vec<T::Outcome>) -> Result<()>,
) -> Result<()> {
    if let Err(error) = sink(std::mem::take(batch)) {
        pool.cancel();
        return Err(error);
    }
    Ok(())
}

/// Kept alive between bounded Apply requests. The caller keeps selection state;
/// workers never infer that an explicit directory removal means recursive work.
pub(crate) struct Executor<T: Work> {
    pub(crate) pool: Arc<Pool<T>>,
    receiver: Arc<Mutex<mpsc::Receiver<T>>>,
    events: Mutex<mpsc::Receiver<Result<Option<T::Outcome>, ()>>>,
    threads: Vec<std::thread::JoinHandle<()>>,
    control: Control,
    failed: bool,
}

impl<T: Work> Executor<T> {
    pub(crate) fn new(concurrency: Concurrency, dry_run: bool) -> Self {
        // If few workers start, there is still room for the tasks of as many as
        // usual. With fewer pending, `backlogged` would keep more from coming.
        let usual = super::FILESYSTEM_START.min(concurrency.maximum);
        let queued = concurrency.initial.max(usual).saturating_mul(4).max(1);
        let (sender, receiver) = mpsc::sync_channel(queued);
        let (events, outcomes) = mpsc::channel();
        Self {
            pool: Arc::new(Pool {
                sender: Mutex::new(Some(sender)),
                pending: Mutex::new(0),
                events,
                dry_run,
                cancelled: AtomicBool::new(false),
                limit: AtomicUsize::new(concurrency.initial),
                threads: AtomicUsize::new(0),
                active: AtomicUsize::new(0),
                parked: Mutex::new(()),
                waiting: AtomicUsize::new(0),
                wake: Condvar::new(),
            }),
            receiver: Arc::new(Mutex::new(receiver)),
            events: Mutex::new(outcomes),
            threads: Vec::new(),
            control: Control::new(concurrency),
            failed: false,
        }
    }

    /// Start threads for the tasks there are, up to the limit.
    fn spawn_wanted(&mut self) {
        let limit = self.pool.limit.load(Ordering::Relaxed);
        if self.threads.len() >= limit {
            return;
        }
        let wanted = limit.min(*self.pool.pending.lock().unwrap());
        while self.threads.len() < wanted {
            let pool = self.pool.clone();
            let receiver = self.receiver.clone();
            let mut builder = std::thread::Builder::new();
            if let Some(name) = T::THREAD_NAME {
                builder = builder.name(format!("{name}-{}", self.threads.len()));
            }
            self.threads.push(
                builder
                    .spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            worker_loop(pool.clone(), receiver)
                        }));
                        if result.is_err() {
                            // A panicking task cannot decrement its outstanding count.
                            // Tell the coordinator instead of leaving it waiting forever.
                            let _ = pool.events.send(Err(()));
                        }
                    })
                    // The words by which a crash is known to be the system's refusal.
                    .expect("failed to spawn thread"),
            );
        }
        self.pool
            .threads
            .store(self.threads.len(), Ordering::Relaxed);
    }

    pub(crate) fn run(
        &mut self,
        tasks: impl IntoIterator<Item = T>,
        batch_backlogged: bool,
        sink: &mut dyn FnMut(Vec<T::Outcome>) -> Result<()>,
    ) -> Result<()> {
        anyhow::ensure!(!self.failed, "removal worker previously panicked");
        let mut tasks = tasks.into_iter().peekable();
        if tasks.peek().is_none() {
            return Ok(());
        }
        self.pool.set_limit(self.control.limit());
        let mut next = tasks.next();
        let mut batch = Vec::new();
        let mut entries = 0;
        let mut error = None;
        let mut last_emit = Instant::now();
        let mut sampled = Instant::now();
        let mut completed = 0;
        loop {
            // The coordinator does no task itself: it must keep draining
            // outcomes and detecting a disconnected client.
            while let Some(task) = next.take() {
                *self.pool.pending.lock().unwrap() += 1;
                let sent = self
                    .pool
                    .sender
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .try_send(task);
                match sent {
                    Ok(()) => next = tasks.next(),
                    Err(mpsc::TrySendError::Full(task)) => {
                        self.pool.task_done();
                        next = Some(task);
                        break;
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => unreachable!(),
                }
            }
            // Tasks are queued first: a new thread finds one waiting.
            self.spawn_wanted();
            if next.is_none() && self.pool.is_done() {
                break;
            }
            match self
                .events
                .get_mut()
                .unwrap()
                .recv_timeout(Duration::from_millis(100))
            {
                Ok(Ok(Some(event))) => {
                    completed += T::completed(&event);
                    if error.is_none() {
                        entries += T::count(&event);
                        batch.push(event);
                    }
                }
                Ok(Ok(None)) | Err(mpsc::RecvTimeoutError::Timeout) => (),
                Ok(Err(())) => {
                    self.failed = true;
                    self.pool.cancel();
                    anyhow::bail!("removal worker panicked");
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if !self.pool.dry_run && !self.pool.is_cancelled() && sampled.elapsed() >= SAMPLE {
                let limit = self.control.observe(
                    completed,
                    sampled.elapsed(),
                    batch_backlogged || next.is_some() || self.pool.backlogged(),
                );
                if limit != self.pool.limit.load(Ordering::Relaxed) {
                    self.pool.set_limit(limit);
                }
                sampled = Instant::now();
                completed = 0;
            }
            if error.is_none()
                && (entries >= BATCH
                    || (!batch.is_empty() && last_emit.elapsed() >= Duration::from_millis(100))
                    || last_emit.elapsed() >= Duration::from_secs(1))
            {
                if let Err(failure) = emit(&self.pool, &mut batch, sink) {
                    self.pool.cancel();
                    next = None;
                    error = Some(failure);
                }
                entries = 0;
                last_emit = Instant::now();
            }
        }
        for event in self.events.get_mut().unwrap().try_iter() {
            let event = match event {
                Ok(event) => event,
                Err(()) => {
                    self.failed = true;
                    self.pool.cancel();
                    anyhow::bail!("removal worker panicked");
                }
            };
            let Some(event) = event else {
                continue;
            };
            completed += T::completed(&event);
            if error.is_none() {
                entries += T::count(&event);
                batch.push(event);
            }
            if error.is_none() && entries >= BATCH {
                if let Err(failure) = emit(&self.pool, &mut batch, sink) {
                    self.pool.cancel();
                    error = Some(failure);
                }
                entries = 0;
            }
        }
        if error.is_none() && !batch.is_empty() {
            if let Err(failure) = emit(&self.pool, &mut batch, sink) {
                self.pool.cancel();
                error = Some(failure);
            }
        }
        // Do not count connection round trips or planner idle time as work.
        self.control
            .observe(completed, sampled.elapsed(), batch_backlogged);
        error.map_or(Ok(()), Err)
    }
}

impl<T: Work> Drop for Executor<T> {
    fn drop(&mut self) {
        self.pool.cancel();
        self.pool.close();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Panics;
    impl Work for Panics {
        type Outcome = ();
        fn run(self, _: &Arc<Pool<Self>>) {
            panic!("test removal panic");
        }
        fn completed(_: &()) -> u64 {
            0
        }
    }

    /// Waits for as many others as were asked for to run at the same time.
    struct Meets(Arc<std::sync::Barrier>);
    impl Work for Meets {
        type Outcome = ();
        fn run(self, _: &Arc<Pool<Self>>) {
            self.0.wait();
        }
        fn completed(_: &()) -> u64 {
            0
        }
    }

    #[test]
    fn threads_are_started_only_for_tasks_that_wait_for_one() {
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let mut executor = Executor::new(Concurrency::filesystem(8), false);
            let mut started = Vec::new();
            for tasks in [1, 3, 2, 8] {
                // Each round ends only if all its tasks run at once.
                let all = Arc::new(std::sync::Barrier::new(tasks));
                let round = (0..tasks).map(|_| Meets(all.clone()));
                executor.run(round, false, &mut |_| Ok(())).unwrap();
                started.push(executor.threads.len());
            }
            done.send(started).unwrap();
        });
        let started = result
            .recv_timeout(Duration::from_secs(10))
            .expect("tasks waited for a thread that was not started");
        assert_eq!(started, [1, 3, 3, 8]);
    }

    #[test]
    fn the_queue_can_show_a_backlog_for_any_number_of_workers() {
        for (initial, maximum) in [(3, 256), (32, 256), (3, 8), (1, 1)] {
            let concurrency = Concurrency {
                initial,
                maximum,
                automatic: true,
            };
            let executor = Executor::<Entries>::new(concurrency, false);
            let pool = &executor.pool;
            while pool.submit(Entries(1)).is_ok() {}
            let queued = *pool.pending.lock().unwrap();
            for limit in 1..=maximum {
                pool.set_limit(limit);
                // Each worker is at another task.
                assert!(!pool.too_few(queued + limit), "{limit} of {maximum}");
            }
        }
    }

    /// Reports this many entries as one outcome.
    struct Entries(usize);
    impl Work for Entries {
        type Outcome = Vec<()>;
        fn run(self, pool: &Arc<Pool<Self>>) {
            pool.outcome(vec![(); self.0]);
        }
        fn count(outcome: &Vec<()>) -> usize {
            outcome.len()
        }
        fn completed(outcome: &Vec<()>) -> u64 {
            outcome.len() as u64
        }
    }

    #[test]
    fn outcomes_are_handed_on_by_how_many_entries_they_are_about() {
        // Each hand-over is a message where the removal runs elsewhere.
        for each in [1, 6, 64, 1000] {
            let mut executor = Executor::new(Concurrency::filesystem(2), false);
            let mut handed = Vec::new();
            let began = Instant::now();
            let tasks = (0..12_000 / each).map(|_| Entries(each));
            let mut sink = |outcomes: Vec<Vec<()>>| {
                handed.push(outcomes.iter().map(Vec::len).sum::<usize>());
                Ok(())
            };
            executor.run(tasks, false, &mut sink).unwrap();
            assert_eq!(handed.iter().sum::<usize>(), 12_000 / each * each);
            assert!(handed.iter().all(|&entries| entries < BATCH + each));
            // What waits for 100 ms goes on its own.
            let early = began.elapsed().as_millis() / 100 + 1;
            let full = handed.iter().filter(|&&entries| entries >= BATCH).count();
            assert!((handed.len() - full) as u128 <= early, "{each}: {handed:?}");
        }
    }

    #[test]
    fn worker_panic_fails_the_batch_and_later_calls_instead_of_hanging() {
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let mut executor = Executor::new(Concurrency::filesystem(2), false);
            let first = executor.run([Panics], false, &mut |_| Ok(())).unwrap_err();
            let next = executor.run([Panics], false, &mut |_| Ok(())).unwrap_err();
            drop(executor);
            done.send((first.to_string(), next.to_string())).unwrap();
        });
        let (first, next) = result
            .recv_timeout(Duration::from_secs(5))
            .expect("executor hung after a worker panic");
        assert!(first.contains("worker panicked"));
        assert!(next.contains("previously panicked"));
    }
}
