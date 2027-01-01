use super::super::{
    attempted, back_off,
    tests::{answer, new_budget},
    NEAR_FAR_LATENCY,
};
use super::*;
use crate::s3::admission::{parallel, Concurrency};
use aws_sdk_s3::error::SdkError;
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use futures_util::FutureExt;
use std::{cell::Cell, future::Future, sync::Mutex};
use tokio::sync::Semaphore;

thread_local! {
    /// How long the processors have worked. Each test has a thread of its own.
    static WORKED: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}
fn processors(number: usize) -> Processors {
    let worked = || Some(WORKED.get());
    Processors { number, worked }
}
fn works(time: Duration) {
    WORKED.set(WORKED.get() + time);
}

/// How long a service takes for a file, by the number of the file and the time, in seconds.
#[derive(Clone, Copy, Debug)]
enum Takes {
    Always(f64),
    /// First so long, from this file on so long, and from that file on as long as first.
    Changes(f64, usize, f64, usize),
    /// The same after so many seconds.
    ChangesAt(f64, f64, f64, f64),
    /// One of so many files takes longer.
    Few(f64, usize, f64),
}
use Takes::*;
impl Takes {
    fn seconds(self, file: usize, time: f64) -> f64 {
        match self {
            Always(takes) => takes,
            Changes(_, from, then, to) if (from..to).contains(&file) => then,
            ChangesAt(_, from, then, to) if (from..to).contains(&time) => then,
            Few(_, of, then) if file.is_multiple_of(of) => then,
            Changes(first, ..) | ChangesAt(first, ..) | Few(first, ..) => first,
        }
    }
}

/// Which requests the service refuses.
#[derive(Clone, Copy, Debug)]
enum Refuses {
    Nothing,
    /// So many from this one on.
    Some(usize, usize),
    /// All from this second to that one.
    All(f64, f64),
    /// Those beyond so many at once.
    Over(usize),
    /// Those beyond so many each second.
    Faster(f64),
}
#[derive(Debug, Default)]
struct Service {
    /// How many requests have arrived, and how many of them it is busy with.
    arrived: usize,
    busy: usize,
    /// How many more it takes, as of then.
    takes: Option<(f64, f64)>,
}
impl Service {
    fn refuses(&mut self, refuses: Refuses, time: f64) -> bool {
        self.arrived += 1;
        let refused = match refuses {
            Refuses::Nothing => false,
            Refuses::Some(from, many) => (from..from + many).contains(&self.arrived),
            Refuses::All(from, to) => (from..to).contains(&time),
            Refuses::Over(most) => self.busy >= most,
            Refuses::Faster(rate) => {
                let (left, then) = self.takes.unwrap_or((rate, time));
                let left = rate.min(left + (time - then) * rate);
                let refused = left < 1.0;
                self.takes = Some((if refused { left } else { left - 1.0 }, time));
                refused
            }
        };
        self.busy += usize::from(!refused);
        refused
    }
}

/// A number from 0 to 1 that looks random, but is always the same for `number`.
fn mixed(number: usize) -> f64 {
    let mixed = (number as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mixed = (mixed ^ (mixed >> 31)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    (mixed ^ (mixed >> 29)) as f64 / u64::MAX as f64
}

/// A copy of `files` with `size` bytes each to a service `round` seconds away. Each takes up to
/// `reading` seconds to read, and then `work` seconds of one of the `processors`. A connection
/// takes so many `trips` to open, and a `line` so many seconds for a byte.
#[derive(Clone, Copy, Debug)]
struct Copy {
    files: usize,
    reading: f64,
    refuses: Refuses,
    /// Other copies wait for other times until they send what was refused again.
    salt: usize,
    size: f64,
    round: f64,
    takes: Takes,
    processors: usize,
    work: f64,
    trips: f64,
    line: f64,
}
/// What everything has to pass one after another.
#[derive(Default)]
struct Path(Mutex<Option<Instant>>);
impl Path {
    async fn pass(&self, seconds: f64) {
        let until = {
            let (mut free, now) = (self.0.lock().unwrap(), Instant::now());
            let start = free.unwrap_or(now).max(now);
            *free.insert(start + Duration::from_secs_f64(seconds))
        };
        tokio::time::sleep_until(until).await;
    }
}
fn seconds(seconds: f64) -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_secs_f64(seconds))
}
/// Runs one copy in virtual time, and without I/O.
fn simulate<T>(copy: impl Future<Output = T>) -> T {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_time().start_paused(true).build();
    runtime.unwrap().block_on(copy)
}
impl Copy {
    /// As many requests as memory allows.
    fn most(&self) -> usize {
        super::super::small_object_room(self.size as u64)
    }
    /// As many as start without this.
    fn enough(&self) -> usize {
        let far = self.round >= NEAR_FAR_LATENCY.as_secs_f64();
        self.most().min(if far { usize::MAX } else { 2048 })
    }
    /// How long it takes, and how many may be in flight at the end.
    fn run(self, begin: impl FnOnce(&Arc<Budget>)) -> (f64, usize) {
        simulate(async {
            let budget = new_budget(None, None);
            begin(&budget);
            (self.upload(&budget).await, budget.limit())
        })
    }
    fn at_once(self) -> f64 {
        self.run(|budget| budget.configure(self.enough(), self.most(), false))
            .0
    }
    fn fills(self) -> (f64, usize) {
        self.run(|budget| {
            let round = Duration::from_secs_f64(self.round);
            let spare = Spare::new(self.size as u64, round, processors(self.processors));
            budget.fill(spare, self.enough(), self.most());
        })
    }
    async fn upload(self, budget: &Arc<Budget>) -> f64 {
        let ahead = self.files.min(FAR_SMALL_REQUESTS);
        // How many bytes each connection can send at once that no request has.
        let windows = Arc::new(Mutex::new(vec![FIRST_TRIP as f64; ahead]));
        let free = Arc::new(Semaphore::new(ahead));
        // So many files are read at once.
        let reads = Arc::new(Semaphore::new(512));
        let (processors, line) = <(Arc<Path>, Arc<Path>)>::default();
        let service = Arc::new(Mutex::new(Service::default()));
        let began = Instant::now();
        let time = move || began.elapsed().as_secs_f64();
        let upload = |file: usize| {
            let (budget, windows, free) = (budget.clone(), windows.clone(), free.clone());
            let (processors, line, reads) = (processors.clone(), line.clone(), reads.clone());
            let service = service.clone();
            async move {
                if self.reading > 0.0 {
                    let _one = reads.acquire().await.unwrap();
                    seconds(self.reading * mixed(file)).await;
                }
                let permit = budget.acquire().await;
                let send = async || {
                    if free.available_permits() == 0 {
                        let (windows, free) = (windows.clone(), free.clone());
                        tokio::spawn(async move {
                            seconds(self.trips * self.round).await;
                            windows.lock().unwrap().push(FIRST_TRIP as f64);
                            free.add_permits(1);
                        });
                    }
                    free.acquire().await.unwrap().forget();
                    let mut window = windows.lock().unwrap().pop().unwrap();
                    processors.pass(self.work / self.processors as f64).await;
                    works(Duration::from_secs_f64(self.work));
                    let mut left = self.size + HEADERS;
                    loop {
                        let now = left.min(window);
                        line.pass(now * self.line).await;
                        window += now;
                        left -= now;
                        if left <= 0.0 {
                            break;
                        }
                        seconds(self.round).await;
                    }
                    seconds(self.round / 2.0).await;
                    let (refused, number) = {
                        let mut service = service.lock().unwrap();
                        (service.refuses(self.refuses, time()), service.arrived - 1)
                    };
                    if !refused {
                        seconds(self.takes.seconds(number, time())).await;
                        service.lock().unwrap().busy -= 1;
                    }
                    seconds(self.round / 2.0).await;
                    windows.lock().unwrap().push(window);
                    free.add_permits(1);
                    refused
                };
                let result = permit.upload(self.size as u64, None, |_| async {
                    let mut tries = 0;
                    while send().await {
                        attempted(Some(503), Duration::ZERO);
                        let most = f64::from(1 << tries.min(4));
                        tries += 1;
                        back_off(Duration::from_secs_f64(
                            most * mixed(file + tries + self.salt),
                        ))
                        .await;
                    }
                    attempted(Some(200), Duration::ZERO);
                    Ok(Ok::<_, SdkError<(), HttpResponse>>(()))
                });
                permit.run(result).await?.unwrap();
                Ok(())
            }
        };
        let concurrency = Concurrency {
            objects: self.most(),
            ready: usize::MAX,
            requests: Some(budget.clone()),
        };
        parallel(Vec::from_iter(0..self.files), concurrency, upload)
            .await
            .unwrap();
        time()
    }
}

/// However the service behaves, and however fast the machine is, an upload takes hardly longer
/// than if as many requests as memory allows start at once.
#[test]
fn no_upload_is_held_back_whatever_the_service_does() {
    let patterns = [
        Always(0.0),
        Always(0.05),
        Always(1.2),
        // The first files are answered at once, and later ones are not, or the other way round.
        Changes(0.0, 200, 0.15, usize::MAX),
        Changes(0.0, 200, 0.3, usize::MAX),
        Changes(0.0, 96, 1.2, usize::MAX),
        Changes(0.3, 200, 0.0, usize::MAX),
        // Then it is as fast or as slow as before.
        Changes(0.0, 500, 0.3, 1000),
        Changes(0.3, 100, 0.0, 900),
        ChangesAt(0.01, 0.03, 0.4, 0.5),
        ChangesAt(0.2, 0.1, 0.0, 0.5),
        // Few take much longer, or most.
        Few(0.01, 20, 1.0),
        Few(0.6, 3, 0.0),
    ];
    let mut slow = Vec::new();
    let mut number = 0;
    for takes in patterns {
        for processors in [2, 4, 8, 32] {
            // Those of some machines are more than twice as fast as others.
            for work in [0.00011, 0.00033, 0.0009] {
                // Each has another one of these, so that all come together with all others.
                number += 1;
                let of = |list: &[f64], step: usize| list[number / step % list.len()];
                let copy = Copy {
                    files: [300, 1600, 3600][number % 3],
                    reading: of(&[0.0, 0.0, 0.1, 0.0, 0.4], 7),
                    refuses: Refuses::Nothing,
                    salt: 0,
                    size: of(&[1000.0, 32_768.0, 65_536.0], 2),
                    round: of(&[0.01, 0.02, 0.05, 0.12], 1),
                    takes,
                    processors,
                    work,
                    trips: of(&[1.0, 2.0], 3),
                    line: of(&[0.0, 0.0, 8e-9], 5),
                };
                // Opening a connection later takes as long once, and the processors run out of
                // work for a moment now and then.
                let longer = copy.trips * copy.round + 0.1;
                let (all, (took, _)) = (copy.at_once(), copy.fills());
                if took > all + longer {
                    slow.push(format!("{took:.3} s, not {all:.3}: {copy:?}"));
                }
            }
        }
    }
    assert!(slow.is_empty(), "{slow:#?}");
}

/// It takes as long as well if the service refuses requests, whenever and however many. When
/// each of them goes again is up to chance, so this compares how long several copies take.
#[test]
fn no_upload_waits_longer_for_what_the_service_refuses() {
    let patterns = [
        [Refuses::Some(450, 1), Refuses::Some(700, 20)],
        [Refuses::Some(1, 20), Refuses::Some(300, 400)],
        [Refuses::All(0.0, 0.1), Refuses::All(0.05, 0.3)],
        [Refuses::Over(100), Refuses::Over(1000)],
        [Refuses::Faster(500.0), Refuses::Faster(2000.0)],
    ];
    for refuses in patterns {
        let (mut all, mut some) = (0.0, 0.0);
        for number in 0..16 {
            let of = |list: &[f64], step: usize| list[number / step % list.len()];
            let copy = Copy {
                files: [1600, 3000][number / 2 % 2],
                reading: 0.0,
                refuses: refuses[number % 2],
                salt: number << 20,
                size: of(&[1000.0, 32_768.0], 4),
                round: of(&[0.01, 0.02, 0.05], 1),
                takes: [Always(0.01), Always(0.3), Few(0.01, 20, 0.6)][number / 2 % 3],
                processors: [2, 4, 8, 32][number / 3 % 4],
                work: of(&[0.00011, 0.00033], 3),
                trips: of(&[1.0, 2.0], 5),
                line: 0.0,
            };
            all += copy.at_once();
            some += copy.fills().0;
        }
        assert!(some <= 1.05 * all, "{refuses:?}: {some:.3} s, not {all:.3}");
    }
}

/// While the processors are busy, no more are in flight than started, or only a few more.
#[test]
fn a_machine_gets_no_more_requests_than_it_can_send() {
    for (processors, round, most) in [(2, 0.02, 700), (4, 0.01, 700), (4, 0.02, 1300)] {
        let copy = Copy {
            files: 8000,
            reading: 0.0,
            refuses: Refuses::Nothing,
            salt: 0,
            size: 1000.0,
            round,
            takes: Always(0.0),
            processors,
            work: 0.00036,
            trips: 1.0,
            line: 0.0,
        };
        let (all, (took, limit)) = (copy.at_once(), copy.fills());
        assert!(took <= 1.02 * all, "{processors} {round}: {took} {all}");
        assert!(limit <= most, "{processors} {round}: {limit}");
    }
}

fn start(fixed: Option<usize>, ceiling: Option<usize>, spare: Spare) -> Arc<Budget> {
    let budget = new_budget(fixed, ceiling);
    budget.fill(spare, 4096, 4096);
    budget
}
/// Requests that are never answered, as many as there is room for.
fn busy(budget: &Arc<Budget>) {
    for _ in 0..4096 {
        let budget = budget.clone();
        tokio::spawn(async move {
            let _permit = budget.acquire().await;
            std::future::pending::<()>().await;
        });
    }
}

/// Twice as many start as can be sent at best until the first are answered.
#[tokio::test(start_paused = true)]
async fn the_start_follows_from_the_distance_and_the_machine() {
    let spare =
        |size, millis, number| Spare::new(size, Duration::from_millis(millis), processors(number));
    let limit = |size, millis, number| start(None, None, spare(size, millis, number)).limit();
    // Each takes 0.25 ms of one processor, but no less than 20 us in all, and its bytes 0.4 us.
    assert_eq!(
        [2, 4, 8, 16, 96].map(|n| limit(1000, 20, n)),
        [318, 635, 1263, 1960, 1960]
    );
    assert_eq!(
        [1, 5, 10, 50, 250].map(|ms| limit(1000, ms, 4)),
        [256, 256, 317, 1589, 4096]
    );
    // Larger ones take more round trips on a new connection, 2 or 3.
    assert_eq!(
        [32 << 10, 64 << 10].map(|size| limit(size, 20, 4)),
        [1058, 1352]
    );
    // The user may know better.
    assert_eq!(start(None, Some(100), spare(1000, 20, 4)).limit(), 100);
    assert_eq!(start(Some(7), None, spare(1000, 20, 4)).limit(), 7);
}

/// More go as soon as the first ones may be answered, but only if all that may be are in flight
/// and the processors had time to spare since the last look.
#[tokio::test(start_paused = true)]
async fn more_go_while_the_processors_have_time() {
    let begin = || {
        let round = Duration::from_millis(20);
        start(None, None, Spare::new(1000, round, processors(4)))
    };
    // The processors work for so many milliseconds in each step.
    let limits = async |budget: &Arc<Budget>, work: &[u64]| {
        let mut limits = Vec::new();
        for millis in work {
            works(Duration::from_millis(*millis));
            tokio::time::sleep(STEP).await;
            limits.push(budget.limit());
        }
        limits
    };
    let budget = begin();
    busy(&budget);
    tokio::time::sleep(STEP / 2).await;
    // None can be answered within a round trip.
    assert_eq!(limits(&budget, &[0, 28, 27]).await, [635, 635, 1270]);
    // They have worked for 70% of 40 ms, or less.
    assert_eq!(
        limits(&budget, &[40, 29, 28, 27, 0]).await,
        [1270, 1270, 1270, 1905, 2540]
    );
    assert_eq!(limits(&budget, &[0; 20]).await.last(), Some(&4096));
    // Nobody needs more unless a request waits for its turn.
    let budget = begin();
    let _sent = Vec::from_iter((0..635).map(|_| budget.acquire().now_or_never().unwrap()));
    assert!(budget.acquire().now_or_never().is_none());
    assert_eq!(limits(&budget, &[0; 4]).await, [635; 4]);
    let mut next = std::pin::pin!(budget.acquire());
    assert!(next.as_mut().now_or_never().is_none());
    assert_eq!(limits(&budget, &[0]).await, [1270]);
    // It is not known whether they are busy.
    let worked = || None;
    let unknown = Processors { number: 4, worked };
    let budget = start(None, None, Spare::new(1000, STEP, unknown));
    busy(&budget);
    assert_eq!(limits(&budget, &[40, 40]).await.last(), Some(&(317 + 635)));
}

/// The usual measurements go on once as many are in flight as would have started without this.
#[tokio::test(start_paused = true)]
async fn the_usual_measurements_go_on_from_there() {
    let measures = |budget: &Budget| {
        let state = budget.state.lock().unwrap();
        state.control.as_ref().unwrap().measures()
    };
    let round = Duration::from_millis(10);
    let budget = new_budget(None, None);
    budget.fill(Spare::new(1000, round, processors(4)), 1024, 4096);
    busy(&budget);
    assert_eq!((budget.limit(), measures(&budget)), (317, false));
    tokio::time::sleep(round + STEP / 2).await;
    assert_eq!((budget.limit(), measures(&budget)), (952, false));
    tokio::time::sleep(STEP).await;
    assert_eq!((budget.limit(), measures(&budget)), (1024, true));
    // Nobody looks any more.
    tokio::time::sleep(10 * STEP).await;
    assert_eq!(budget.limit(), 1024);
    // They may start as many at once.
    let budget = new_budget(None, None);
    budget.fill(Spare::new(1000, round, processors(4)), 300, 4096);
    tokio::time::sleep(2 * STEP).await;
    assert_eq!((budget.limit(), measures(&budget)), (300, true));
}

/// Until then, the number never goes down, also if the user allows few and the service is slow for a while.
#[tokio::test(start_paused = true)]
async fn the_number_does_not_go_down() {
    let spare = Spare::new(1000, Duration::from_millis(20), processors(4));
    let budget = start(None, Some(64), spare);
    let service = Path::default();
    let service = &service;
    let budget = &budget;
    let uploads = (0..2000).map(|file| async move {
        let _permit = budget.acquire().await;
        if file < 300 {
            service.pass(0.034).await;
        }
        seconds(0.035).await;
        assert_eq!(budget.limit(), 64);
    });
    futures_util::future::join_all(uploads).await;
}

/// Once the service refuses a request, the upload goes on as if all had started at once: as many
/// are in flight, and each refusal takes a slot of those.
#[tokio::test(start_paused = true)]
async fn a_refusal_counts_as_if_all_had_started() {
    let settle = async || tokio::time::sleep(STEP / 10).await;
    // How many files there are, when the service refuses requests, how many it refuses, and how
    // many were in flight before.
    for (files, steps, refused, started) in [
        (3000, 0, 1, 635),
        (3000, 0, 128, 635),
        (3000, 2, 300, 1270),
        (700, 0, 20, 635),
        (400, 2, 1, 400),
    ] {
        let after = async |budget: Arc<Budget>| {
            let sent = Arc::new(Mutex::new(Vec::new()));
            for _ in 0..files {
                let (budget, sent) = (budget.clone(), sent.clone());
                tokio::spawn(async move {
                    let permit = budget.acquire().await;
                    sent.lock().unwrap().push(permit);
                });
            }
            settle().await;
            tokio::time::sleep(steps * STEP).await;
            let before = sent.lock().unwrap().len();
            let first = Vec::from_iter(sent.lock().unwrap().drain(..refused));
            first.iter().for_each(|permit| answer(permit, 503));
            settle().await;
            let state = budget.state.lock().unwrap();
            (before, (state.limit, state.active, state.waiting))
        };
        let budget = new_budget(None, None);
        budget.configure(2048, 4096, false);
        let all = after(budget).await;
        let budget = new_budget(None, None);
        let spare = Spare::new(1000, Duration::from_millis(20), processors(4));
        budget.fill(spare, 2048, 4096);
        let some = after(budget).await;
        assert_eq!((all.0, some.0), (files.min(2048), started));
        assert_eq!(some.1, all.1, "{files} {steps} {refused}");
    }
}
