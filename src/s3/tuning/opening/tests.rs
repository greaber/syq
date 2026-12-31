use super::super::{
    tests::{answer, new_budget},
    FIRST_TRIP,
};
use super::*;
use aws_sdk_s3::error::SdkError;
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use futures_util::FutureExt;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tokio::sync::Semaphore;

/// The bytes of each file, and what a connection to the usual service costs.
const SIZE: u64 = 4096;
const COST: f64 = LITTLE;

/// A service `round` seconds away, which takes `answer` seconds to store a file. If that
/// `varies`, some files take a tenth of that and some four times as long. Each connection
/// takes `cost` seconds of the path and each upload `request` seconds, one after another.
/// A path that has a `queue` loses what would wait for longer than that, and it goes again
/// a while later.
#[derive(Clone, Copy, Debug)]
struct Service {
    round: f64,
    /// For the first files, up to that many, and for later ones.
    answer: f64,
    later: Option<(usize, f64)>,
    varies: bool,
    needs: Needs,
    cost: f64,
    request: f64,
    queue: f64,
    /// How many times as far apart the connections come as their certificates explain.
    slower: f64,
    /// The connections that were opened ahead are ready one after another once the copy
    /// has started, instead of before.
    late: bool,
    /// One of so many answers takes four seconds longer.
    hangs: Option<usize>,
    /// Some files are ten times as large as others.
    mixed: bool,
}
/// What each file takes. A check costs as much as a connection, and is answered after 10
/// ms.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Needs {
    Upload,
    CheckAndUpload,
    Check,
    /// So many files are only checked, then as many are uploaded, and so on.
    InTurn(usize),
    /// So many files are uploaded, and the others are only checked.
    First(usize),
}
use Needs::*;
/// What everything has to pass one after another.
#[derive(Clone, Default)]
struct Path(Arc<std::sync::Mutex<Option<Instant>>>);
impl Path {
    async fn pass(&self, seconds: f64, queue: f64) {
        let mut again = 0.2;
        loop {
            let until = {
                let (mut free, now) = (self.0.lock().unwrap(), Instant::now());
                let start = free.unwrap_or(now).max(now);
                let room = start.duration_since(now).as_secs_f64() <= queue;
                room.then(|| *free.insert(start + Duration::from_secs_f64(seconds)))
            };
            if let Some(until) = until {
                return tokio::time::sleep_until(until).await;
            }
            tokio::time::sleep(Duration::from_secs_f64(again)).await;
            again *= 2.0;
        }
    }
}

/// Runs one copy in virtual time, and without I/O. Otherwise tokio would look for some at each
/// step of the clock, which takes most of the time on macOS.
fn simulate<T>(copy: impl Future<Output = T>) -> T {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_time().start_paused(true).build();
    runtime.unwrap().block_on(copy)
}
/// The seconds it takes to upload `files`, with as many connections open already as
/// were opened ahead. A request takes the first one that is free, and opens another if there
/// is none at first.
async fn upload(budget: &Arc<Budget>, files: usize, service: Service) -> f64 {
    let seconds = |seconds| tokio::time::sleep(Duration::from_secs_f64(seconds));
    let ahead = files.min(FAR_SMALL_REQUESTS);
    let free = Arc::new(Semaphore::new(if service.late { 0 } else { ahead }));
    // Those that no request has waited for yet.
    let coming = Arc::new(AtomicUsize::new(ahead - free.available_permits()));
    let path = Path::default();
    let began = Instant::now();
    for _ in 0..coming.load(Relaxed) {
        let (path, free) = (path.clone(), free.clone());
        tokio::spawn(async move {
            path.pass(service.cost, 9.0).await;
            free.add_permits(1);
        });
    }
    let uploads: Vec<_> = (0..files)
        .map(|file| {
            let (budget, path) = (budget.clone(), path.clone());
            let (free, coming) = (free.clone(), coming.clone());
            // As many are twice as fast as twice as slow.
            let varies = [0.1, 0.5, 0.7, 1.0, 1.4, 2.0, 4.0][file * 5 % 7];
            let later = service.later.filter(|(from, _)| file >= *from);
            let answer = later.map_or(service.answer, |(_, answer)| answer);
            let answer = answer * if service.varies { varies } else { 1.0 };
            let hangs = service.hangs.is_some_and(|of| file % of == 0);
            let answer = answer + if hangs { 4.0 } else { 0.0 };
            // The largest come together now and then.
            let size = [0.2, 0.3, 0.5, 0.8, 1.2, 2.0, 2.0][(file / 40 * 3 + file) % 7];
            let request = service.request * if service.mixed { size } else { 1.0 };
            let send = move |cost, answer| {
                let (path, free, coming) = (path.clone(), free.clone(), coming.clone());
                async move {
                    let less = |coming: usize| coming.checked_sub(1);
                    let connects = free.available_permits() == 0
                        && coming.fetch_update(Relaxed, Relaxed, less).is_err();
                    if connects {
                        let (path, free) = (path.clone(), free.clone());
                        tokio::spawn(async move {
                            seconds(service.round).await;
                            path.pass(service.cost, service.queue).await;
                            seconds(service.round).await;
                            free.add_permits(1);
                        });
                    }
                    let _connection = free.acquire().await.unwrap();
                    path.pass(cost, service.queue).await;
                    seconds(service.round + answer).await;
                }
            };
            tokio::spawn(async move {
                let needs = match service.needs {
                    InTurn(files) if file / files % 2 == 0 => Check,
                    First(files) if file >= files => Check,
                    InTurn(_) | First(_) => Upload,
                    needs => needs,
                };
                if needs != Upload {
                    let permit = budget.acquire().await;
                    let check = || async {
                        send(service.cost, 0.01).await;
                        Ok::<_, ()>(())
                    };
                    permit.check(check).await.unwrap();
                }
                if needs != Check {
                    let permit = budget.acquire().await;
                    let sent = permit.upload(SIZE, None, |_| async {
                        send(request, answer).await;
                        Ok(Ok::<_, SdkError<(), HttpResponse>>(()))
                    });
                    sent.await.unwrap().unwrap();
                }
            })
        })
        .collect();
    for upload in uploads {
        upload.await.unwrap();
    }
    began.elapsed().as_secs_f64()
}
/// What a connection takes of the path, and what it costs in all if that is known.
fn told(path: f64, all: impl Into<Option<f64>>) -> Option<Cost> {
    let (spaced, all) = (true, all.into());
    Some(Cost { path, spaced, all })
}
/// The same with the number of requests that fit if a connection costs what it seems to.
async fn open(files: usize, service: Service, seems: impl Into<Option<f64>>) -> f64 {
    opened(files, service, seems).await.0
}
/// And how many were allowed at the end.
async fn opened(files: usize, service: Service, seems: impl Into<Option<f64>>) -> (f64, usize) {
    let (budget, seems) = (new_budget(None, None), seems.into());
    let round = Duration::from_secs_f64(service.round);
    // What makes connections come late is not the path.
    let known = Instant::now() + Duration::from_secs_f64(192.0 * service.cost);
    let cost = move || match service.late {
        true => told(COST, seems.filter(|_| Instant::now() >= known)),
        false => told(service.slower * seems?, seems),
    };
    budget.open(Opening::new(files, SIZE, round), 4096, cost);
    let took = upload(&budget, files, service).await;
    (took, budget.limit())
}
/// The seconds it takes with a fixed number of requests.
async fn fixed(requests: usize, files: usize, service: Service) -> f64 {
    upload(&new_budget(Some(requests), None), files, service).await
}
/// Says so if it takes over `most` times as long as with the best fixed number of requests.
fn lags(files: usize, service: Service, seems: f64, most: f64) -> Option<String> {
    let mut best = f64::INFINITY;
    for requests in [64, 128, 256, 512, 1024, 2048, 4096] {
        best = best.min(simulate(fixed(requests, files, service)));
    }
    let took = simulate(open(files, service, seems));
    let times = took / best;
    (times > most).then(|| format!("{times:.2} times {best:.3} s: {files} files, {service:?}"))
}

/// How long the service takes for a file does not vary.
const STEADY: (bool, Needs) = (false, Upload);
const VARIES: (bool, Needs) = (true, Upload);
const CHECKED: (bool, Needs) = (false, CheckAndUpload);
const ONLY_CHECKED: (bool, Needs) = (false, Check);
/// Uploads take longer than all the checks before them, or many of both come in turn.
const FIRST_CHECKED: (bool, Needs) = (false, InTurn(20_000));
const IN_TURN: (bool, Needs) = (false, InTurn(2000));

/// No fixed number of requests is much faster, however far away the service is, how
/// long it takes for a file, and how slow the path is.
#[test]
fn as_many_tiny_uploads_as_fit_are_in_flight() {
    // An upload has a little more than the certificates of a connection. It takes twice as
    // long for the same if the path is slower that way.
    let path = |cost, queue| (cost, 1.25 * cost, 1.0, queue);
    let upward = |cost, queue| (cost, 2.5 * cost, 2.0, queue);
    let (free, fast) = (path(COST, 9.0), path(0.00006, 0.05));
    let (slower, slowest) = (path(0.00036, 0.1), upward(0.001, 0.2));
    let mut slow = Vec::new();
    for (files, round, answer, (varies, needs), path, most) in [
        (300, 0.03, 0.01, STEADY, free, 1.1),
        (2000, 0.03, 0.01, STEADY, free, 1.2),
        (2000, 0.03, 0.2, STEADY, free, 1.1),
        (2000, 0.03, 0.9, STEADY, free, 1.1),
        (2000, 0.03, 0.01, CHECKED, free, 1.3),
        (2000, 0.03, 0.2, CHECKED, free, 1.1),
        (2000, 0.03, 0.9, CHECKED, free, 1.1),
        (2000, 0.1, 0.01, STEADY, free, 1.3),
        (8000, 0.03, 0.01, STEADY, free, 1.2),
        // The service might refuse more than 2,048 at once.
        (8000, 0.03, 0.2, STEADY, free, 1.5),
        (8000, 0.03, 0.9, STEADY, free, 1.5),
        (8000, 0.1, 0.01, STEADY, free, 1.3),
        (8000, 0.22, 0.01, STEADY, free, 1.3),
        (20_000, 0.03, 0.01, STEADY, free, 1.2),
        (2000, 0.03, 0.01, STEADY, fast, 1.2),
        (8000, 0.1, 0.01, STEADY, fast, 1.1),
        (8000, 0.1, 0.2, STEADY, fast, 1.1),
        (2000, 0.03, 0.01, STEADY, slower, 1.1),
        (8000, 0.1, 0.01, STEADY, slower, 1.1),
        (500, 0.03, 0.01, STEADY, slowest, 1.1),
        (2000, 0.1, 0.01, STEADY, slowest, 1.1),
        (2000, 0.03, 0.3, VARIES, free, 1.1),
        (8000, 0.03, 0.3, VARIES, free, 1.2),
        (8000, 0.03, 0.3, VARIES, fast, 1.3),
        (4000, 0.03, 0.3, VARIES, slower, 1.2),
        (1000, 0.03, 0.3, VARIES, slowest, 1.3),
        (2000, 0.03, 0.01, ONLY_CHECKED, free, 1.2),
        (20_000, 0.03, 0.01, ONLY_CHECKED, free, 1.1),
        (20_000, 0.1, 0.01, ONLY_CHECKED, free, 1.2),
        (2000, 0.03, 0.01, ONLY_CHECKED, slower, 1.3),
        (24_000, 0.03, 0.3, FIRST_CHECKED, free, 1.3),
        (24_000, 0.03, 0.3, FIRST_CHECKED, slower, 1.1),
        (12_000, 0.03, 0.1, IN_TURN, free, 1.2),
        (12_000, 0.03, 0.3, IN_TURN, slower, 1.1),
        (6000, 0.03, 0.3, IN_TURN, slowest, 1.1),
        // A queue with little room.
        (2000, 0.03, 0.01, STEADY, path(0.0004, 0.03), 1.1),
        (2000, 0.03, 0.01, STEADY, upward(0.0004, 0.05), 1.1),
        (4000, 0.03, 0.01, STEADY, path(0.0002, 0.05), 1.1),
        // The path is not surely slow, so it does not count here that files send more than
        // connections. Some get lost.
        (4000, 0.03, 0.01, STEADY, path(0.0002, 0.03), 1.8),
        (8000, 0.03, 0.01, STEADY, path(0.0001, 0.05), 1.1),
    ] {
        let (cost, request, slower, queue) = path;
        let service = Service {
            round,
            answer,
            varies,
            needs,
            cost,
            request,
            slower,
            queue,
            ..FREE
        };
        slow.extend(lags(files, service, cost, most));
    }
    assert!(slow.is_empty(), "{slow:#?}");
}

const FREE: Service = Service {
    round: 0.03,
    answer: 0.01,
    later: None,
    varies: false,
    needs: Upload,
    cost: COST,
    request: 1.25 * COST,
    queue: 9.0,
    slower: 1.0,
    late: false,
    hangs: None,
    mixed: false,
};

/// Some services take much longer for a new connection than for a file. The first uploads
/// wait for theirs then.
#[test]
fn expensive_connections_do_not_hold_the_uploads_back() {
    let mut slow = Vec::new();
    for (cost, round) in [(0.0007, 0.03), (0.0015, 0.03), (0.0035, 0.1)] {
        let service = Service {
            round,
            cost,
            request: 0.0003,
            late: true,
            ..FREE
        };
        slow.extend(lags(10_000, service, cost, 1.6));
    }
    assert!(slow.is_empty(), "{slow:#?}");
}

/// The connections that were opened ahead may have been held up by something else. A
/// few files take longer then, but many do not take as much longer.
#[test]
fn long_copies_recover_from_a_wrong_start() {
    for (files, most) in [(8000, 2.2), (30_000, 1.5), (100_000, 1.2)] {
        let best = simulate(fixed(1024, files, FREE));
        let took = simulate(open(files, FREE, 4.0 * COST));
        assert!(took <= most * best, "{files}: {took} {best}");
    }
    // Or if the service becomes a little slower early on, which looks like a full path.
    for (later, most) in [(0.02, 1.5), (0.03, 1.6)] {
        let service = Service {
            later: Some((100, later)),
            ..FREE
        };
        let best = simulate(fixed(2048, 30_000, service));
        let took = simulate(open(30_000, service, 3.0 * COST));
        assert!(took <= most * best, "{later}: {took} {best}");
    }
    // Also on a slow path, where fewer seem to fit than start.
    let service = Service {
        cost: 0.00036,
        request: 0.00045,
        queue: 0.1,
        ..FREE
    };
    let best = simulate(fixed(128, 8000, service));
    let took = simulate(open(8000, service, 4.0 * service.cost));
    assert!(took <= 1.2 * best, "{took} {best}");
    // Also if some answers take much longer than others.
    let service = Service {
        answer: 0.1,
        varies: true,
        ..FREE
    };
    let best = simulate(fixed(4096, 30_000, service));
    let took = simulate(open(30_000, service, 4.0 * COST));
    assert!(took <= 1.5 * best, "{took} {best}");
}

/// A service may get much slower, or a copy come to many files that are only checked, also if
/// the connections had seemed to cost more than they do.
#[test]
fn long_copies_adapt_to_what_changes() {
    let mut slow = Vec::new();
    for (from, seems, most) in [(5000, COST, 1.6), (10_000, 4.0 * COST, 1.8)] {
        let later = Some((from, 0.3));
        slow.extend(lags(40_000, Service { later, ..FREE }, seems, most));
    }
    for seems in [COST, 3.0 * COST] {
        let (answer, needs) = (0.02, First(1000));
        let service = Service {
            answer,
            needs,
            ..FREE
        };
        slow.extend(lags(20_000, service, seems, 1.6));
    }
    // The first checks wait behind uploads that the service takes long for. So checks seem to
    // take longer than they do, and too many are sent for a while.
    let service = Service {
        answer: 0.9,
        needs: First(2000),
        cost: 0.00036,
        request: 0.00045,
        queue: 0.1,
        ..FREE
    };
    slow.extend(lags(30_000, service, 2.0 * service.cost, 1.5));
    assert!(slow.is_empty(), "{slow:#?}");
}

/// A path that drops what would have to wait for more than a short time answers hardly later,
/// however many requests there are. That is not a slower service.
#[test]
fn the_number_does_not_run_away_on_a_full_path() {
    // Lines of 150 and 500 Mbit/s, the latter with larger files.
    for (cost, request, queue, answer, most) in [
        (0.00024, 0.0003, 0.05, 0.2, 1000),
        (0.00024, 0.0003, 0.02, 0.01, 250),
        (0.00007, 0.00019, 0.03, 0.05, 1200),
    ] {
        let service = Service {
            answer,
            cost,
            request,
            queue,
            ..FREE
        };
        let (_, limit) = simulate(opened(15_000, service, cost));
        assert!(limit <= most, "{limit}: {service:?}");
    }
}

/// How many are answered per second and how long they take vary, and the first ones may take
/// much longer than others. A step back finds what is right nevertheless.
#[test]
fn a_step_back_is_not_misled() {
    let line = |cost, request, queue| Service {
        cost,
        request,
        queue,
        ..FREE
    };
    let mut slow = Vec::new();
    // Some requests hang, and take up most of the connections.
    let (round, answer, hangs) = (0.02, 0.005, Some(25));
    let service = Service {
        round,
        answer,
        hangs,
        ..line(0.00018, 0.000225, 0.05)
    };
    slow.extend(lags(30_000, service, service.cost, 1.3));
    // The service was not awake at first.
    let (answer, later) = (0.15, Some((LEAST, 0.03)));
    let service = Service {
        answer,
        later,
        ..line(0.00036, 0.00045, 0.15)
    };
    slow.extend(lags(10_000, service, service.cost, 1.15));
    // Files of different sizes, most of which take more of the path than a connection.
    let mixed = true;
    let service = Service {
        mixed,
        ..line(0.00018, 0.00047, 0.15)
    };
    slow.extend(lags(15_000, service, service.cost, 1.2));
    assert!(slow.is_empty(), "{slow:#?}");
}

/// The usual measurements go on if the connections never tell, for which it waits five
/// seconds with 32 requests.
#[test]
fn the_usual_measurements_take_over() {
    let answer = 0.1;
    let took = simulate(open(5000, Service { answer, ..FREE }, None));
    assert!((5.0..7.5).contains(&took), "{took}");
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
fn opens(budget: &Budget) -> bool {
    let state = budget.state.lock().unwrap();
    state.control.as_ref().unwrap().opening.is_some()
}
/// As if all requests of a group had taken so many seconds, or some of them, and no others had
/// been held up.
fn took(group: &mut Group, at: Instant, seconds: &[f64]) {
    paced(group, at, seconds, f64::INFINITY);
}
/// The same while only so many requests were answered per second.
fn paced(group: &mut Group, at: Instant, seconds: &[f64], pace: f64) {
    let all = seconds.iter().cycle().take(group.sent.len());
    let took = |seconds: &f64| Place {
        at,
        before: 0,
        took: Some((*seconds, pace)),
    };
    group.sent = all.map(|seconds| Some(took(seconds))).collect();
}
/// Each request takes 100 us, so 1,100 fit into a round trip. A new connection takes as long.
fn batch() -> Opening {
    let size = (CERTIFICATES - HEADERS) as u64;
    Opening::new(10_000, size, Duration::from_millis(110))
}

#[tokio::test(start_paused = true)]
async fn the_number_of_tiny_uploads_grows_only_while_it_may() {
    let start = |fixed, ceiling| {
        let budget = new_budget(fixed, ceiling);
        let known = Arc::new(AtomicUsize::new(0));
        let cost = known.clone();
        budget.open(batch(), 2000, move || {
            told(0.0001, 0.0001).filter(|_| cost.load(Relaxed) > 0)
        });
        (budget, known)
    };
    let later = || tokio::time::sleep(Duration::from_secs(1) - STEP);

    // A few until it is known what one costs. Then no faster than they can be sent, to
    // as many as fit, or as the batch or the user allows.
    let (budget, known) = start(None, None);
    busy(&budget);
    tokio::time::sleep(10 * STEP + LOOK / 2).await;
    assert_eq!(budget.limit(), LEAST);
    known.store(1, Relaxed);
    tokio::time::sleep(LOOK).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS);
    tokio::time::sleep(STEP).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 50);
    later().await;
    assert_eq!(budget.limit(), 1100);
    for (fixed, ceiling, limit) in [(None, Some(1000), 1000), (Some(7), None, 7)] {
        let (budget, known) = start(fixed, ceiling);
        busy(&budget);
        known.store(1, Relaxed);
        later().await;
        assert_eq!(budget.limit(), limit);
    }
    // Not while there is room for more.
    let (budget, known) = start(None, None);
    let mut some = Vec::new();
    known.store(1, Relaxed);
    tokio::time::sleep(LOOK).await;
    while some.len() < FAR_SMALL_REQUESTS / 2 - 1 {
        some.push(budget.acquire().await);
    }
    tokio::time::sleep(2 * STEP).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS);
    // Answers do not count then.
    let last = |budget: &Budget| {
        let state = budget.state.lock().unwrap();
        let opening = state.control.as_ref().unwrap().opening.as_ref();
        let last = &opening.unwrap().uploads.last;
        last.sent.iter().flatten().count()
    };
    let answered = |budget: &Budget| {
        for sent in Vec::from_iter((0..99).map(|_| budget.sends(false))) {
            budget.answers(sent, true);
        }
    };
    answered(&budget);
    assert_eq!(last(&budget), 99);
    tokio::time::sleep(STEP).await;
    assert_eq!(last(&budget), 0);
    some.push(budget.acquire().await);
    tokio::time::sleep(STEP).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 50);
    // The usual measurements go on if it never is.
    let (budget, _known) = start(None, None);
    tokio::time::sleep(PATIENCE - LOOK).await;
    assert!(opens(&budget));
    tokio::time::sleep(2 * LOOK).await;
    assert!(!opens(&budget) && budget.limit() == LEAST);
    // Only for the batch that started last.
    let (budget, known) = start(None, None);
    busy(&budget);
    known.store(1, Relaxed);
    tokio::time::sleep(LOOK).await;
    budget.open(batch(), 2000, || told(0.0001, 0.0001));
    tokio::time::sleep(STEP + LOOK).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 50);
    budget.configure(32, 256, false);
    later().await;
    assert_eq!(budget.limit(), 32);
}

/// If the service refuses some of the first requests, those that have been sent since are
/// too many as well. None takes the place of a refused one.
#[tokio::test(start_paused = true)]
async fn a_refusal_ends_it_for_all_that_are_in_flight() {
    for status in [429, 503] {
        let budget = new_budget(None, None);
        budget.open(batch(), 2000, || told(0.0001, 0.0001));
        tokio::time::sleep(LOOK).await;
        let mut sent = Vec::new();
        while let Some(permit) = budget.acquire().now_or_never() {
            sent.push(permit);
        }
        assert_eq!(sent.len(), FAR_SMALL_REQUESTS);
        tokio::time::sleep(STEP).await;
        while let Some(permit) = budget.acquire().now_or_never() {
            sent.push(permit);
        }
        assert_eq!(sent.len(), FAR_SMALL_REQUESTS + 50);
        sent[..128].iter().for_each(|permit| answer(permit, status));
        assert!(!opens(&budget));
        tokio::time::sleep(2 * STEP).await;
        assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 50 - 128);
        assert!(budget.acquire().now_or_never().is_none());
    }
}

/// More requests than are sent while a usual one waits would not help. They would not
/// either if all files are done before a connection is open.
#[test]
fn the_number_follows_from_what_is_left_and_the_first_answers() {
    let limit = |files, cost, age, took: &[f64], before| {
        let mut opening = Opening::new(files, 1000, Duration::from_millis(40));
        let began = opening.began;
        let at = |seconds| began + Duration::from_secs_f64(seconds);
        let sent = Vec::from_iter((0..=LEAST).map(|_| opening.sent(began, false)));
        let first = opening.next(began, (LEAST, began, 4096), told(cost, cost));
        for (sent, took) in sent.iter().rev().zip(took) {
            opening.answered(at(*took), *sent, true);
        }
        // As if many steps had passed.
        let step = |limit, _| opening.next(at(age), (limit, at(age), 4096), None);
        (first, (0..1000).fold(before, step))
    };
    // As many as are sent in that time. A slow path gets fewer from the start.
    assert_eq!(limit(10_000, 0.0001, 0.0, &[], 256), (256, 400));
    assert_eq!(limit(10_000, 0.0004, 0.0, &[], 256), (100, 256));
    assert_eq!(limit(10_000, 0.01, 0.0, &[], 64), (LEAST, 64));
    // The path may have room for more, but not for what the connections cost. No more than
    // allowed start.
    let start = |path, cost: Option<f64>, most| {
        let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
        let began = opening.began;
        // How long uploads have taken by then does not matter.
        took(&mut opening.uploads.first, began, &[0.1]);
        took(&mut opening.uploads.last, began, &[0.1]);
        let start = opening.next(began, (LEAST, began, most), told(path, cost));
        assert!(opening.uploads.last.sent.iter().all(Option::is_none));
        start
    };
    let known = [None, Some(0.01), Some(0.0005)];
    assert_eq!(known.map(|cost| start(0.0004, cost, 4096)), [100, 33, 80]);
    assert_eq!(start(0.0002, Some(0.0001), 4096), 256);
    assert_eq!(start(0.0002, None, 150), 150);
    // Connections may seem to cost next to nothing. A service may refuse more than 2,048.
    assert_eq!(limit(10_000, 0.0, 0.07, &[], 256), (256, 1750));
    assert_eq!(limit(10_000, 0.0, 0.09, &[], 256), (256, 2048));
    // Fewer files are all done sooner than another connection is open, now or after
    // some steps.
    assert_eq!(limit(500, 0.0001, 0.0, &[], 256), (256, 256));
    assert_eq!(limit(700, 0.0001, 0.0, &[], 256), (256, 356));
    // Less than half of the first uploads are answered after a while, and one that is not
    // among them. Then half of them are, and how long they took no longer changes.
    let mut took = vec![0.05; LEAST / 2 + 1];
    // Each step adds one at least, also if that takes longer than a step.
    assert_eq!(limit(10_000, 0.012, 0.9, &[], 32), (LEAST, 75));
    assert_eq!(limit(10_000, 0.0001, 0.15, &took, 256), (256, 1499));
    took.push(0.1);
    assert_eq!(limit(10_000, 0.0001, 0.15, &took, 256), (256, 1000));
    took.push(0.12);
    assert_eq!(limit(10_000, 0.0001, 0.5, &took, 256), (256, 1000));
}

/// A check costs less than most uploads, and may be answered sooner. What a usual request is
/// like follows from how many of each have been sent last.
#[test]
fn the_number_follows_from_what_the_requests_are() {
    let limit = |sent: &[(usize, bool)], usual: Option<(f64, f64)>| {
        let mut opening = Opening::new(100_000, 7500, Duration::from_millis(400));
        let began = opening.began;
        for (count, checks) in sent {
            (0..*count).for_each(|_| _ = opening.sent(began, *checks));
        }
        if let Some((check, upload)) = usual {
            took(&mut opening.checks.first, began, &[check]);
            took(&mut opening.uploads.first, began, &[upload]);
        }
        opening.next(began, (LEAST, began, 4096), told(0.001, 0.001));
        let step = |limit, _| opening.next(began, (limit, began, 4096), None);
        (0..1000).fold(LEAST, step)
    };
    // None has been sent, or only uploads, or only checks, or half of each.
    let (uploads, checks) = ([(99, false)], [(99, true)]);
    let half = [(1, true), (1, false)].repeat(99);
    let sent = |sent: &[_]| limit(sent, None);
    assert_eq!((sent(&[]), sent(&uploads), sent(&checks)), (200, 200, 400));
    assert_eq!(sent(&half), 266);
    // Uploads take 1.6 seconds, and checks no less than a round trip.
    let sent = |sent: &[_]| limit(sent, Some((0.1, 1.6)));
    assert_eq!((sent(&uploads), sent(&checks)), (800, 400));
    assert_eq!(sent(&half) / 10, 66);
    // How many there were of the other kind before does not matter.
    assert_eq!(sent(&[(9000, true), (1000, false)]) / 10, 79);
    assert_eq!(sent(&[(9000, false), (1000, true)]) / 10, 40);
    // An upload costs no less than a connection, however small it is. How large it is does
    // not matter if something else than the path may have held the connections up.
    let fits = |size, path, cost, spaced| {
        // 400 connections take a round trip.
        let mut opening = Opening::new(100_000, size, Duration::from_secs_f64(400.0 * cost));
        let began = opening.began;
        let told = told(path, cost).map(|told| Cost { spaced, ..told });
        opening.next(began, (LEAST, began, 4096), told);
        let step = |limit, _| opening.next(began, (limit, began, 4096), None);
        (0..1000).fold(LEAST, step)
    };
    let sizes = |path, cost, spaced| [0, 3000, 7500].map(|size| fits(size, path, cost, spaced));
    assert_eq!(sizes(0.0001, 0.00031, false), [400, 400, 200]);
    assert_eq!(sizes(0.00059, 0.00029, true), [400, 400, 400]);
    // A path that is slower for uploads, or a machine that is slow to open connections.
    assert_eq!(sizes(0.00061, 0.00029, true), [400, 200, 100]);
    assert_eq!(sizes(0.00061, 0.00029, false), [400, 400, 400]);
    assert_eq!(sizes(0.00061, 0.00031, false), [400, 400, 200]);
    // It costs more if the connections come further apart than they cost, but no more than
    // twice as much.
    let paths = [0.0007, 0.001, 0.0015, 0.002, 0.01].map(|path| fits(7500, path, 0.001, true));
    assert_eq!(paths, [200, 200, 133, 100, 100]);
    // Most files are only checked, or all are uploaded after that. It is the last request
    // of each that counts.
    let left = |uploads| {
        let mut opening = Opening::new(1000, 3500, Duration::from_millis(40));
        let began = opening.began;
        let sent = Vec::from_iter((0..900).map(|_| opening.sent(began, true)));
        (0..uploads).for_each(|_| _ = opening.sent(began, false));
        for sent in sent {
            opening.answered(began, sent, true);
        }
        opening.next(began, (LEAST, began, 4096), told(0.0001, 0.0001));
        opening.next(began, (100, began, 4096), None)
    };
    assert_eq!((left(9), left(400)), (100, 150));
}

/// Later requests that take as long as the first ones show that there is room for more,
/// also if the first estimate was too low.
#[test]
fn the_number_grows_while_answers_take_no_longer() {
    // After each step, half of those that are sent then take so long at most.
    let limit = |steps: &[&[f64]], files, cost, before| {
        let mut opening = Opening::new(files, 1000, Duration::from_millis(40));
        let began = opening.began;
        opening.next(began, (LEAST, began, 4096), told(cost, cost));
        took(&mut opening.uploads.first, began, &[0.04]);
        let mut limit = before;
        for (i, seconds) in steps.iter().enumerate() {
            let now = began + Duration::from_secs(1 + i as u64);
            took(&mut opening.uploads.last, now, seconds);
            // It gets there step by step.
            let next = opening.next(now, (limit, began, 4096), None);
            let (check, upload) = opening.costs.unwrap();
            let step = (STEP.as_secs_f64() / (check + upload)) as usize;
            assert!(next <= limit + step, "{limit} {next}");
            let step = |limit, _| opening.next(now, (limit, began, 4096), None);
            limit = (0..9).fold(next, step);
        }
        limit
    };
    // By a quarter each time.
    let some = |steps: &[&[f64]]| limit(steps, 10_000, 0.0002, 200);
    assert_eq!((some(&[&[0.04]]), some(&[&[0.04], &[0.04]])), (250, 312));
    // A connection costs something in any case.
    assert_eq!(limit(&[&[0.04]], 10_000, 0.0, 1000), 1250);
    // A path that is full takes longer.
    assert_eq!((some(&[&[0.043]]), some(&[&[0.045]])), (250, 200));
    // Later ones are compared with the first ones, unless those have waited behind others, as
    // some that take less show.
    assert_eq!(some(&[&[0.037], &[0.043]]), 312);
    assert_eq!(some(&[&[0.035], &[0.043]]), 250);
    // It does not matter if some take much longer, as long as most do not.
    assert_eq!(some(&[&[0.04, 9.0, 0.01]]), 250);
    assert_eq!(some(&[&[0.04, 9.0, 9.0]]), 200);
    // All files are done before a new connection is open.
    assert_eq!(limit(&[&[0.04]], 400, 0.0002, 200), 200);
    // It is one more at least.
    let few = |steps: &[&[f64]]| limit(steps, 10_000, 0.04, 1);
    assert_eq!((few(&[&[0.04]]), few(&[&[0.04], &[0.04]])), (2, 3));
}

/// A service that refuses too many requests does so before it usually answers.
#[test]
fn the_number_goes_on_if_none_is_refused() {
    let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
    let began = opening.began;
    (0..LEAST).for_each(|_| _ = opening.sent(began, false));
    opening.next(began, (LEAST, began, 9999), told(LITTLE, LITTLE));
    // Twice, as the first look may only notice that it may go on.
    let limit = |opening: &mut Opening, before, millis| {
        let now = began + Duration::from_millis(millis);
        opening.next(now, (before, began, 9999), None);
        opening.next(now, (before, began, 9999), None)
    };
    // It is not known yet how long an answer usually takes, and then not over.
    assert_eq!(limit(&mut opening, 2048, 100), 2048);
    took(&mut opening.uploads.first, began, &[0.24]);
    assert_eq!(limit(&mut opening, 2048, 240), 2048);
    // Then as many go on as fit, no faster than they can be sent.
    assert_eq!(limit(&mut opening, 2048, 241), 2173);
    assert_eq!(limit(&mut opening, 5900, 241), 5999);
    assert_eq!(limit(&mut opening, 5999, 241), 5999);
}

/// A copy for which 200 uploads or checks fit into the 40 ms that each takes.
struct Copy {
    opening: Opening,
    limit: usize,
    most: usize,
    now: Instant,
    changed: Instant,
}
impl Copy {
    fn new(limit: usize, most: usize) -> Self {
        let mut opening = Opening::new(100_000, 1000, Duration::from_millis(40));
        let now = opening.began;
        opening.next(now, (LEAST, now, most), told(0.0002, 0.0002));
        took(&mut opening.checks.first, now, &[0.04]);
        took(&mut opening.uploads.first, now, &[0.04]);
        let changed = now;
        Self {
            opening,
            limit,
            most,
            now,
            changed,
        }
    }
    /// The limit after all steps that it takes `later`.
    fn goes_on(&mut self, later: f64) -> usize {
        self.now += Duration::from_secs_f64(later);
        // The first one may only notice that it may go on.
        for _ in 0..99 {
            let before = (self.limit, self.changed, self.most);
            let limit = self.opening.next(self.now, before, None);
            if limit != self.limit {
                (self.limit, self.changed) = (limit, self.now);
            }
        }
        self.limit
    }
    /// The limit another second later, after half of the last requests took so many times as
    /// long as the first ones did, and so many were answered per second.
    fn after(&mut self, &(times, pace): &(f64, f64)) -> usize {
        let kind = self.opening.kind(self.opening.checking);
        paced(&mut kind.last, self.now, &[0.04 * times], pace);
        self.goes_on(1.0)
    }
}

/// If answers take longer twice in a row, the path is full, or the service has become slower.
/// With a few less in flight, as many are answered only if others had waited in line.
#[test]
fn a_step_back_tells_whether_the_path_is_full() {
    let limits = |limit, seconds: &[(f64, f64)]| {
        let mut copy = Copy::new(limit, 4096);
        let limits = seconds.iter().map(|second| copy.after(second));
        limits.collect::<Vec<_>>()
    };
    // They have to do so twice in a row, and with as many in flight.
    let (longer, usual) = ((1.2, 5000.0), (1.0, 5000.0));
    assert_eq!(limits(200, &[longer, longer]), [200, 160]);
    let grows = [longer, usual, longer, longer];
    assert_eq!(limits(200, &grows)[1..], [250, 250, 200]);
    // Nearly as many are answered then. So no more fit than now. The next step back is as
    // soon, as it costs nothing.
    let full = (1.2, 4501.0);
    let twice = [longer, longer, full, longer, longer, full, longer];
    let expected = [200, 160, 160, 160, 128, 128, 128];
    assert_eq!(limits(200, &twice), expected);
    // Those still take twice as long. So the limit goes back to as many as take no longer
    // than usual, and a quarter more, but no further than by half at once.
    let queued = |times| (times, 4501.0);
    assert_eq!(limits(200, &[longer, longer, queued(2.0)]), [200, 160, 100]);
    assert_eq!(limits(200, &[longer, longer, queued(9.0)]), [200, 160, 80]);
    // If they take less than the first ones did, those had waited. So others take longer.
    let less = [longer, longer, (0.8, 4501.0), usual, usual];
    assert_eq!(limits(200, &less), [200, 160, 160, 160, 128]);
    // Fewer are answered. So there was room for more, and a usual one takes longer now. The
    // next step back is later.
    let (room, longer_still) = ((1.2, 4499.0), (1.4, 5000.0));
    let slower = [longer, longer, room, (1.3, 5000.0), longer_still];
    assert_eq!(limits(200, &slower)[2..], [250, 312, 312]);
    assert_eq!(limits(300, &slower[..3]), [300, 240, 375]);
    let mut later = vec![longer, longer, room];
    later.extend([longer_still; 4]);
    // The one after that is soon again if the path is full.
    later.extend([full, longer_still, longer_still]);
    let expected = [250, 250, 250, 250, 200, 200, 200, 160];
    assert_eq!(limits(200, &later)[2..], expected);
    // Fewer are answered, but sooner. So as many as before are right, and usual ones take no
    // longer. The next step back is later, too.
    let sooner = (1.07, 4499.0);
    let mut right = vec![longer, longer, sooner];
    right.extend([longer; 4]);
    assert_eq!(limits(200, &right)[2..], [200, 200, 200, 200, 160]);
    assert_eq!(limits(300, &right[..3]), [300, 240, 300]);
}

/// If the path is full, requests cost more than they seemed to, of whatever kind.
#[test]
fn a_full_path_puts_the_costs_right() {
    let longer = (1.2, 5000.0);
    // Later, only checks come.
    let fit = |limit, times| {
        let mut copy = Copy::new(limit, 4096);
        for second in [longer, longer, (times, 4501.0)] {
            copy.after(&second);
        }
        let now = copy.now;
        (0..2000).for_each(|_| _ = copy.opening.sent(now, true));
        copy.opening.shown = 0.0;
        copy.limit = 90;
        copy.goes_on(1.0)
    };
    assert_eq!((fit(200, 1.2), fit(200, 2.0)), (160, 100));
    // They do not cost less if more were in flight than seemed to fit.
    assert_eq!(fit(300, 1.2), 200);
}

/// What was sent before the step back does not count, and neither does what others show.
#[test]
fn a_step_back_waits_for_the_requests_after_it() {
    let longer = (1.2, 5000.0);
    let mut copy = Copy::new(300, 4096);
    assert_eq!((copy.after(&longer), copy.after(&longer)), (300, 240));
    let mut begins_anew = |later| {
        let number = copy.opening.uploads.last.number;
        assert_eq!(copy.goes_on(later), 240);
        copy.opening.uploads.last.number > number
    };
    // Half of those before took 48 ms.
    assert_eq!(
        [0.048, 0.001, 9.0].map(&mut begins_anew),
        [true, false, false]
    );
    // Then only checks come, which say nothing about it.
    let now = copy.now;
    (0..2000).for_each(|_| _ = copy.opening.sent(now, true));
    assert_eq!(copy.goes_on(0.01), 300);
    let opening = &copy.opening;
    let first = [&opening.checks, &opening.uploads].map(|kind| kind.first.half(now).0);
    assert_eq!(first, [0.04; 2]);
    // It takes two more to go back again, with as many in flight.
    assert_eq!((copy.after(&longer), copy.after(&longer)), (300, 240));
    let mut copy = Copy::new(200, 4096);
    assert_eq!(copy.after(&longer), 200);
    took(&mut copy.opening.uploads.first, copy.now, &[0.05]);
    let limits = [2.0, 1.5, 1.5].map(|times| copy.after(&(times, 5000.0)));
    assert_eq!(limits, [250, 250, 200]);
    // They have to take longer twice in a row, also if no more are allowed.
    let mut copy = Copy::new(200, 200);
    let limits = [1.2, 1.0, 1.2, 1.2].map(|times| copy.after(&(times, 5000.0)));
    assert_eq!(limits, [200, 200, 200, 160]);
    // Not while most of the first ones wait, which may take as long.
    for checks in [false, true] {
        let mut copy = Copy::new(200, 200);
        copy.opening.part = f64::from(u8::from(!checks));
        copy.goes_on(0.0);
        let limits = [(); 3].map(|()| {
            let sent = copy.now + Duration::from_millis(950);
            let first = &mut copy.opening.kind(checks).first;
            *first = Group::new(LEAST, 0);
            (0..LEAST).for_each(|_| _ = first.send(sent, 0));
            copy.after(&(5.0, 5000.0))
        });
        assert_eq!(limits, [200; 3]);
    }
    // One is always allowed.
    let mut copy = Copy::new(1, 1);
    assert_eq!([longer; 5].map(|longer| copy.after(&longer)), [1; 5]);
    // Also at once if it goes back further, which would leave none.
    let mut copy = Copy::new(1, 1);
    assert_eq!((copy.after(&longer), copy.after(&longer)), (1, 1));
    paced(&mut copy.opening.uploads.last, copy.now, &[0.08], 5000.0);
    let later = copy.now + Duration::from_secs(1);
    let next = copy.opening.next(later, (1, copy.changed, 1), None);
    assert_eq!((next, copy.opening.back.is_none()), (1, true));
}

/// Answers have to take longer twice in a row for requests of the same kind.
#[test]
fn other_requests_begin_anew() {
    let mut copy = Copy::new(200, 4096);
    let turns = [0.21, 0.19, 0.19, 0.21, 0.21].map(|part| {
        copy.opening.part = part;
        // Others come within the second, so those that are answered then do not count.
        (copy.after(&(1.2, 5000.0)), copy.opening.checking)
    });
    let checking = [false, true, true, false, false];
    assert_eq!(turns, checking.map(|checking| (200, checking)));
}

/// It is known how long half of a group take at most once no other one can take less.
#[test]
fn half_of_a_group_tell_how_long_its_requests_take() {
    let mut group = Group::new(4, 7);
    let start = Instant::now();
    let at = |millis| start + Duration::from_millis(millis);
    let half = |group: &Group, millis| {
        let (took, pace) = group.half(at(millis));
        ((took * 1e3).round(), pace.map(f64::round))
    };
    // Those that have yet to be sent may take no time.
    assert_eq!(group.send(at(0), 5), Some((7, 0)));
    assert_eq!(half(&group, 90), (0.0, None));
    assert_eq!(group.send(at(0), 0), Some((7, 1)));
    // The others may take longer than it is since they were sent.
    let last = [50, 60, 60].map(|millis| group.send(at(millis), 10));
    assert_eq!(last, [Some((7, 2)), Some((7, 3)), None]);
    assert_eq!(half(&group, 90), (90.0, None));
    group.answered(Some((7, 0)), Some(0.1), 25);
    group.answered(Some((7, 3)), Some(0.04), 20);
    assert_eq!(half(&group, 100), (100.0, None));
    // One of an earlier group does not count.
    group.answered(Some((6, 2)), Some(0.08), 24);
    assert_eq!(half(&group, 100), (100.0, None));
    // While the one that took longest of those waited, 20 were answered.
    group.answered(Some((7, 2)), Some(0.08), 24);
    assert_eq!(half(&group, 130), (100.0, Some(200.0)));
    // One that fails tells nothing, however long ago that was. Another one takes its place.
    group.answered(Some((7, 1)), None, 30);
    assert_eq!(half(&group, 150), (80.0, None));
    assert_eq!(half(&group, 900), (80.0, None));
    let last = [150, 150].map(|millis| group.send(at(millis), 30));
    assert_eq!(last, [Some((7, 1)), None]);
    assert_eq!(half(&group, 300), (100.0, Some(200.0)));
}

/// Each kind has groups of its own, and an answer belongs to the one that the request was
/// sent in.
#[test]
fn answers_belong_to_their_groups() {
    let mut opening = Opening::new(1000, 1000, Duration::ZERO);
    let (at, now) = (opening.began, opening.began + Duration::from_secs(1));
    let done = |group: &Group| {
        let sent = group.sent.iter().flatten();
        sent.filter(|sent| sent.took.is_some()).count()
    };
    let sent = Vec::from_iter((0..LEAST + 1).map(|_| opening.sent(at, false)));
    let check = opening.sent(at, true);
    sent[1..]
        .iter()
        .for_each(|sent| opening.answered(now, *sent, true));
    opening.answered(now, sent[0], false);
    let uploads = &opening.uploads;
    assert_eq!((uploads.sent, uploads.done), (LEAST + 1, LEAST));
    assert_eq!(
        (done(&uploads.first), done(&uploads.last)),
        (LEAST - 1, LEAST)
    );
    // The first ones stay when a new group begins.
    opening.look_anew();
    opening.answered(now, check, true);
    let checks = &opening.checks;
    assert_eq!((checks.sent, checks.done), (1, 1));
    assert_eq!((done(&checks.first), done(&checks.last)), (1, 0));
    // While it waited, 32 others were answered.
    let took = checks.first.sent[0].unwrap().took;
    assert_eq!(took, Some((1.0, 33.0)));
    opening.sent(now, false);
    assert_eq!(opening.uploads.last.sent[0].unwrap().before, 33);
}

/// A service `round` seconds away, whose connections do not tell what a request costs. It takes
/// `answer` seconds to store a file of `size` bytes. A connection takes a round trip to open,
/// and can send twice as much with each round trip. All that is sent passes one after another
/// and takes `costs`, for each file and each byte.
#[derive(Clone, Copy, Debug)]
struct Plain {
    round: f64,
    answer: f64,
    size: f64,
    costs: (f64, f64),
}
/// The seconds that it takes to upload `files`, as many of which as were opened ahead find a
/// connection that is open.
async fn upload_plain(budget: &Arc<Budget>, files: usize, service: Plain) -> f64 {
    let seconds = |seconds| tokio::time::sleep(Duration::from_secs_f64(seconds));
    let ahead = files.min(FAR_SMALL_REQUESTS);
    // How many bytes each connection can send at once that no request has.
    let windows = Arc::new(std::sync::Mutex::new(vec![FIRST_TRIP as f64; ahead]));
    let free = Arc::new(Semaphore::new(ahead));
    let (path, began) = (Path::default(), Instant::now());
    let uploads = Vec::from_iter((0..files).map(|_| {
        let (budget, path) = (budget.clone(), path.clone());
        let (windows, free) = (windows.clone(), free.clone());
        tokio::spawn(async move {
            let permit = budget.acquire().await;
            let sent = permit.upload(service.size as u64, None, |_| async {
                if free.available_permits() == 0 {
                    let (windows, free) = (windows.clone(), free.clone());
                    tokio::spawn(async move {
                        seconds(service.round).await;
                        windows.lock().unwrap().push(FIRST_TRIP as f64);
                        free.add_permits(1);
                    });
                }
                free.acquire().await.unwrap().forget();
                let mut window = windows.lock().unwrap().pop().unwrap();
                path.pass(service.costs.0, 9.0).await;
                let mut left = service.size + HEADERS;
                loop {
                    let now = left.min(window);
                    path.pass(now * service.costs.1, 9.0).await;
                    // It can send as much more from then on.
                    window += now;
                    left -= now;
                    if left <= 0.0 {
                        break;
                    }
                    seconds(service.round).await;
                }
                seconds(service.round + service.answer).await;
                windows.lock().unwrap().push(window);
                free.add_permits(1);
                Ok(Ok::<_, SdkError<(), HttpResponse>>(()))
            });
            sent.await.unwrap().unwrap();
        })
    }));
    for upload in uploads {
        upload.await.unwrap();
    }
    began.elapsed().as_secs_f64()
}
/// A fast machine that always has time.
const IDLE: Machine = Machine {
    threads: 32,
    used: || Duration::ZERO,
};
/// As many requests as memory allows for files of `size` bytes, as all started once.
fn most(size: f64) -> usize {
    super::super::small_object_room(size as u64)
}

/// Where the connections do not tell, no upload takes noticeably longer than if all requests
/// that memory allows start at once, however fast this machine and the path are.
#[test]
fn no_upload_is_slower_if_the_connections_do_not_tell() {
    let usual = (0.00004, 0.8e-9);
    let mut slow = Vec::new();
    for (costs, longer) in [((QUICKEST, BYTE), 0.1), (usual, 0.06)] {
        for size in [1000.0, 32_768.0, 131_072.0] {
            for answer in [0.0, 0.05, 0.3] {
                for round in [0.01, 0.02, 0.05, 0.12, 0.25] {
                    let service = Plain {
                        round,
                        answer,
                        size,
                        costs,
                    };
                    for files in [1, 300, 2000, 8000] {
                        let all = new_budget(Some(most(size)), None);
                        let all = simulate(upload_plain(&all, files, service));
                        let took = simulate(async {
                            let budget = new_budget(None, None);
                            let round = Duration::from_secs_f64(round);
                            let opening = Opening::untold(files, size as u64, round, IDLE);
                            budget.open(opening, most(size), || None);
                            upload_plain(&budget, files, service).await
                        });
                        if took > all + longer {
                            slow.push(format!("{took:.3} s, not {all:.3}: {files}, {service:?}"));
                        }
                    }
                }
            }
        }
    }
    assert!(slow.is_empty(), "{slow:#?}");
}

/// As many start as can be sent in a round trip. More follow only while the first ones are not
/// answered, and no more than would be sent by then.
#[tokio::test(start_paused = true)]
async fn as_many_start_as_a_round_trip_has_room_for() {
    let start = |fixed, ceiling, size: u64, millis| {
        let budget = new_budget(fixed, ceiling);
        let round = Duration::from_millis(millis);
        let opening = Opening::untold(10_000, size, round, IDLE);
        budget.open(opening, most(size as f64), || None);
        budget
    };
    // Each takes 20 us, and as much more for its bytes as they take at 20 Gbit/s.
    let limits = |size| [10, 20, 50, 120, 250].map(|ms| start(None, None, size, ms).limit());
    assert_eq!(limits(1000), [490, 980, 2450, 4096, 4096]);
    assert_eq!(limits(32 << 10), [302, 604, 1510, 3624, 4096]);
    // Memory has no room for more than this.
    assert_eq!(limits(1 << 20), [256; 5]);
    // As many connections are open already, however close the service is.
    assert_eq!(start(None, None, 1000, 1).limit(), FAR_SMALL_REQUESTS);
    // The user may know better.
    assert_eq!(start(None, Some(700), 1000, 50).limit(), 700);
    assert_eq!(start(Some(7), None, 1000, 50).limit(), 7);

    // The service is no slower than the way there: as many go on.
    let round = Duration::from_millis(20);
    let budget = start(None, None, 1000, 20);
    let sent = Vec::from_iter((0..LEAST).map(|_| budget.sends(false)));
    busy(&budget);
    tokio::time::sleep(round).await;
    sent.into_iter().for_each(|sent| budget.answers(sent, true));
    tokio::time::sleep(10 * round).await;
    assert_eq!(budget.limit(), 980);
    // It takes 50 ms longer.
    let budget = start(None, None, 1000, 20);
    let sent = Vec::from_iter((0..LEAST).map(|_| budget.sends(false)));
    busy(&budget);
    for (millis, limit) in [(41, 1960), (20, 2941), (10, 3431)] {
        tokio::time::sleep(Duration::from_millis(millis)).await;
        assert_eq!(budget.limit(), limit);
    }
    sent.into_iter().for_each(|sent| budget.answers(sent, true));
    tokio::time::sleep(10 * round).await;
    assert_eq!(budget.limit(), 3480);
}

/// No more go while this machine is busy with those that it has. It looks at the time since the
/// last step only.
#[tokio::test(start_paused = true)]
async fn a_busy_machine_gets_no_more_requests() {
    use std::sync::atomic::AtomicU64;
    static USED: AtomicU64 = AtomicU64::new(0);
    let machine = Machine {
        threads: 4,
        used: || Duration::from_micros(USED.load(Relaxed)),
    };
    let budget = new_budget(None, None);
    let round = Duration::from_millis(20);
    // What each takes of four threads is 62.5 us.
    budget.open(Opening::untold(10_000, 0, round, machine), 4096, || None);
    assert_eq!(budget.limit(), 320);
    (0..LEAST).for_each(|_| _ = budget.sends(false));
    busy(&budget);
    // The requests are not answered. The threads are busy for so many milliseconds in each step.
    let limits = async |threads: [u64; 6]| {
        let mut limits = Vec::new();
        for millis in threads {
            USED.fetch_add(1000 * millis, Relaxed);
            tokio::time::sleep(STEP).await;
            limits.push(budget.limit());
        }
        limits
    };
    tokio::time::sleep(STEP / 2).await;
    assert_eq!(limits([40, 40, 40, 33, 32, 40]).await, [320; 6]);
    // They have caught up. Twice as many follow as they can send at best until the next step.
    assert_eq!(
        limits([31, 0, 40, 0, 40, 40]).await,
        [640, 960, 960, 1280, 1280, 1280]
    );
}

/// A machine with few processors is not taken to be faster than it can be.
#[test]
fn a_request_costs_what_the_processors_take_for_it() {
    let least = |threads, size| {
        let used = || Duration::ZERO;
        let (check, upload) = Machine { threads, used }.least(size);
        [check, upload].map(|seconds| (seconds * 1e7).round() / 10.0)
    };
    assert_eq!(
        [1, 2, 4, 8].map(|n| least(n, 0)[0]),
        [250.0, 125.0, 62.5, 31.3]
    );
    // However many there are, something else is in the way then.
    assert_eq!([13, 32].map(|threads| least(threads, 0)[0]), [20.0; 2]);
    // The contents pass the same path.
    assert_eq!(least(4, 100_000), [62.5, 102.5]);
    let machine = Machine::this();
    assert!((1..=32).contains(&machine.threads));
    let before = (machine.used)();
    let mut sum = 0u64;
    while (machine.used)() == before {
        sum = std::hint::black_box(sum + 1);
    }
}
