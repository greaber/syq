//! A way for many small objects, which takes little processor time for each and keeps many
//! of them on their way.
//!
//! The SDK does a lot for a request, which is worth it for most. For a file of a few
//! kilobytes, it takes ten times as long as everything else. So requests for such files are
//! made here, like those of the SDK ([`template`]), and go over connections that each have
//! several of them on their way ([`lane`]). Where the service is far away, that makes one
//! connection as good as eight.
//!
//! Threads of their own read and write the files ([`exchange`]). How many connections there
//! are follows from how the service reacts ([`pace`]).
//!
//! This deals with what goes well, and with requests that have to be sent again. Whatever
//! else a service says about an object is not judged here. That object then goes the usual
//! way.
mod connection;
mod exchange;
mod flow;
mod http1;
mod intact;
mod lane;
mod line;
mod pace;
mod replay;
mod sign;
mod template;

#[cfg(test)]
pub(super) use exchange::Reply;
pub(super) use exchange::{Answer, Answers, Lost, Order, Prepared, Request, Requests, Work};
pub(super) use http1::{headers, time};
pub(super) use intact::{are_intact, Receipt, Receipts, Sums};
pub(super) use replay::{Ending, Verdict};
pub(super) use sign::Stamp;
pub(super) use template::{Kind, Own, Template, Writing};

use exchange::Exchange;
use lane::{Bounds, Shared};
use pace::Pace;
use std::{
    io,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};

/// How the lanes are to work.
pub(super) struct Setup {
    /// Jobs that are known by now.
    pub jobs: usize,
    /// Connections to begin with if the service is some way off, and the most that there is
    /// room for. Before any job is known, the former is a `guess`.
    pub first: usize,
    pub guess: bool,
    pub most: usize,
    /// The largest contents of an object.
    pub largest: usize,
    /// The most requests on their way on a connection, if it is less than usual. And so many of them are
    /// in any case, if there are enough, which is one unless a test wants others.
    pub deepest: usize,
    pub together: usize,
    /// Memory for what is on its way.
    pub memory: u64,
    /// How often requests are sent again.
    pub retries: u32,
}

/// Threads that deal with files, if those take their time. Most of them then wait.
const FILE_THREADS: usize = 64;
/// More threads for connections have never helped.
const LANES: usize = 32;
/// Few jobs need few threads.
const JOBS_PER_LANE: usize = 64;
/// How long the first threads wait for the others at most.
const TOGETHER: Duration = Duration::from_millis(3);
/// AWS and Backblaze end a connection with the answer to this many requests. Google, Cloudflare
/// and Tigris go on for a thousand at least.
const REQUESTS: usize = 100;
/// So many connections can be under way at a time at first. If there are twice as many, AWS lets
/// some of them wait for seconds.
const AT_ONCE: usize = 1024;
const AWS_AT_ONCE: usize = 512;

/// What the threads need to start each other.
struct Start<W: Work> {
    shared: Arc<Shared<W>>,
    stop: Arc<AtomicBool>,
    /// How many there should be of each kind, and how many of the former there are.
    lanes: usize,
    file_threads: usize,
    started: Arc<AtomicUsize>,
}
impl<W: Work> Clone for Start<W> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            stop: self.stop.clone(),
            started: self.started.clone(),
            ..*self
        }
    }
}
impl<W: Work> Start<W> {
    /// Start a thread for connections. It starts two others, and so on, so all are there soon.
    fn lane(&self, number: usize, runtime: Option<Runtime>) -> io::Result<()> {
        let start = self.clone();
        let thread = std::thread::Builder::new().name("syq-s3-lane".into());
        let thread = thread.spawn(move || {
            let _alarm = lane::Alarm(start.shared.clone());
            // Without one of them, this only takes longer.
            for next in [2 * number + 1, 2 * number + 2] {
                if next < start.lanes {
                    let _ = start.lane(next, None);
                }
            }
            // The first thread for files is there already.
            let first = if number == 0 { start.lanes } else { number };
            for _ in (first..start.file_threads).step_by(start.lanes) {
                let _ = start.shared.add_file_thread();
            }
            // Their first connections leave together, which shows how fast the line is.
            start.started.fetch_add(1, Relaxed);
            let since = Instant::now();
            while start.started.load(Relaxed) < start.lanes && since.elapsed() < TOGETHER {
                std::thread::sleep(TOGETHER / 50);
            }
            let Some(runtime) = runtime.or_else(|| Runtime::new().ok()) else {
                return;
            };
            let tasks = tokio::task::LocalSet::new();
            let run = lane::run(start.shared, number, &start.stop);
            tasks.block_on(runtime.0.as_ref().expect("it is there"), run);
        })?;
        self.shared.threads.lock().unwrap().push(thread);
        Ok(())
    }
}

/// One for a thread that the system may not have room for. Then this is dropped where the
/// thread was to be started, in another runtime, which an ordinary one must not be.
struct Runtime(Option<tokio::runtime::Runtime>);
impl Runtime {
    fn new() -> io::Result<Self> {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        Ok(Self(Some(runtime.enable_all().build()?)))
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// Tells [`Lanes`] what there is to do.
pub(super) struct Caller<W: Work>(Arc<Shared<W>>);
impl<W: Work> Clone for Caller<W> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<W: Work> Caller<W> {
    /// More is known of the jobs by now: this many connections to begin with are not too many.
    /// The service has taken so long to answer something else, if it has.
    pub fn begin_with(&self, first: usize, answers: Option<Duration>) {
        self.0.knows_jobs(answers);
        self.0.begin_with(first);
    }

    /// There are new jobs, or the last one has been added.
    pub fn arrived(&self) {
        self.0.exchange.arrived();
    }
}

/// Runs until all jobs of a [`Work`] are finished, or until this is dropped.
pub(super) struct Lanes<W: Work> {
    shared: Arc<Shared<W>>,
    stop: Arc<AtomicBool>,
    has_ended: bool,
}

impl<W: Work> Lanes<W> {
    /// Start to work on what there is to do. This does not wait for more than the first two threads.
    pub fn start(work: W, template: &Template, setup: Setup) -> io::Result<Self> {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let wanted = setup.jobs.div_ceil(JOBS_PER_LANE);
        let count = wanted.clamp(1, cores.min(LANES));
        let service = template.service.clone();
        let tls = match service.secure {
            true => {
                let name = rustls::pki_types::ServerName::try_from(service.host.clone());
                let mut config = crate::tls::many_connections_config();
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                Some((Arc::new(config), name.map_err(io::Error::other)?))
            }
            false => None,
        };
        let is_of = |domain: &str| service.host.ends_with(domain);
        let aws = is_of(".amazonaws.com") || is_of(".amazonaws.com.cn");
        let most_requests = (aws || is_of(".backblazeb2.com")).then_some(REQUESTS);
        let shared = Arc::new(Shared::new(
            Exchange::new(work, count, FILE_THREADS),
            service,
            tls,
            Pace::new(setup.first, setup.most),
            Bounds {
                largest: setup.largest,
                deepest: setup.deepest.min(lane::DEEPEST),
                together: setup.together,
                on_the_way: setup.memory as usize,
                unsent: (setup.memory / 4) as usize,
                most_requests,
                patience: setup.retries,
                processors: cores,
                at_once: if aws { AWS_AT_ONCE } else { AT_ONCE },
                guess: setup.guess,
            },
        ));
        shared.begin_with(setup.first);
        let few = lane::few_file_threads(cores).min(FILE_THREADS);
        let start = Start {
            shared,
            stop: Arc::default(),
            lanes: count,
            file_threads: wanted.clamp(1, few),
            started: Arc::default(),
        };
        // If these cannot be there, neither can any others.
        let runtime = Runtime::new()?;
        start.shared.add_file_thread()?;
        let lanes = Self {
            shared: start.shared.clone(),
            stop: start.stop.clone(),
            has_ended: false,
        };
        start.lane(0, Some(runtime))?;
        Ok(lanes)
    }

    /// Something that tells them of new jobs, wherever they are by then.
    pub fn caller(&self) -> Caller<W> {
        Caller(self.shared.clone())
    }

    /// Waits until all jobs are finished. It fails if something has gone wrong in syq itself.
    pub async fn finished(&mut self) -> anyhow::Result<()> {
        let exchange = &self.shared.clone().exchange;
        while !exchange.is_over() {
            exchange.ended().await;
        }
        super::diagnostics::lanes_ended(self.shared.totals());
        let panicked = self.shared.panicked.load(Relaxed);
        anyhow::ensure!(!panicked, "a thread that copies small files has panicked");
        Ok(())
    }

    /// End everything, whether or not it is finished. This may have to `wait` until the last file is
    /// closed, and every connection.
    pub async fn end(mut self, wait: bool) {
        self.stop();
        if wait {
            let shared = self.shared.clone();
            let ended = tokio::task::spawn_blocking(move || until_ended(&shared));
            let _ = ended.await;
            // One can have failed since.
            self.shared.ends();
        }
        self.has_ended = true;
    }
}

impl<W: Work> Lanes<W> {
    fn stop(&self) {
        self.stop.store(true, Relaxed);
        self.shared.exchange.give_up();
        self.shared.ends();
    }
}
/// A copy that fails for another reason drops these. The process may end soon after that, and a
/// thread that still writes a file would leave part of it behind.
impl<W: Work> Drop for Lanes<W> {
    fn drop(&mut self) {
        if !self.has_ended {
            self.stop();
            until_ended(&self.shared);
        }
    }
}

/// Wait for all threads. They do no more than what they are at.
fn until_ended<W: Work>(shared: &Shared<W>) {
    loop {
        // Each of them can have started others before it ended.
        let threads = std::mem::take(&mut *shared.threads.lock().unwrap());
        if threads.is_empty() {
            return;
        }
        threads.into_iter().for_each(|thread| drop(thread.join()));
    }
}

#[cfg(test)]
mod tests;
