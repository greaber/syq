use super::super::tests::{answer, new_budget};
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
                    InTurn(_) => Upload,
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
                        send(service.request, answer).await;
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
    let (budget, seems) = (new_budget(None, None), seems.into());
    let round = Duration::from_secs_f64(service.round);
    // What makes connections come late is not the path.
    let known = Instant::now() + Duration::from_secs_f64(192.0 * service.cost);
    let cost = move || match service.late {
        true => told(COST, seems.filter(|_| Instant::now() >= known)),
        false => told(service.slower * seems?, seems),
    };
    budget.open(Opening::new(files, SIZE, round), 4096, cost);
    upload(&budget, files, service).await
}
/// Says so if it takes over `most` times as long as with the best fixed number of requests.
async fn lags(files: usize, service: Service, seems: f64, most: f64) -> Option<String> {
    let mut best = f64::INFINITY;
    for fixed in [64, 128, 256, 512, 1024, 2048, 4096] {
        let budget = new_budget(Some(fixed), None);
        best = best.min(upload(&budget, files, service).await);
    }
    let took = open(files, service, seems).await;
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
#[tokio::test(start_paused = true)]
async fn as_many_tiny_uploads_as_fit_are_in_flight() {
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
        slow.extend(lags(files, service, cost, most).await);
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
};

/// Some services take much longer for a new connection than for a file. The first uploads
/// wait for theirs then.
#[tokio::test(start_paused = true)]
async fn expensive_connections_do_not_hold_the_uploads_back() {
    let mut slow = Vec::new();
    for (cost, round) in [(0.0007, 0.03), (0.0015, 0.03), (0.0035, 0.1)] {
        let service = Service {
            round,
            cost,
            request: 0.0003,
            late: true,
            ..FREE
        };
        slow.extend(lags(10_000, service, cost, 1.6).await);
    }
    assert!(slow.is_empty(), "{slow:#?}");
}

/// The connections that were opened ahead may have been held up by something else. A
/// few files take longer then, but many do not take as much longer.
#[tokio::test(start_paused = true)]
async fn long_copies_recover_from_a_wrong_start() {
    for (files, most) in [(8000, 2.2), (30_000, 1.5), (100_000, 1.2)] {
        let budget = new_budget(Some(1024), None);
        let best = upload(&budget, files, FREE).await;
        let took = open(files, FREE, 4.0 * COST).await;
        assert!(took <= most * best, "{files}: {took} {best}");
    }
    // Or if the service becomes a little slower early on, which looks like a full path.
    for (later, most) in [(0.02, 1.5), (0.03, 1.6)] {
        let service = Service {
            later: Some((100, later)),
            ..FREE
        };
        let budget = new_budget(Some(2048), None);
        let best = upload(&budget, 30_000, service).await;
        let took = open(30_000, service, 3.0 * COST).await;
        assert!(took <= most * best, "{later}: {took} {best}");
    }
    // Also on a slow path, where fewer seem to fit than start.
    let service = Service {
        cost: 0.00036,
        request: 0.00045,
        queue: 0.1,
        ..FREE
    };
    let budget = new_budget(Some(128), None);
    let best = upload(&budget, 8000, service).await;
    let took = open(8000, service, 4.0 * service.cost).await;
    assert!(took <= 1.2 * best, "{took} {best}");
    // Also if some answers take much longer than others.
    let service = Service {
        answer: 0.1,
        varies: true,
        ..FREE
    };
    let budget = new_budget(Some(4096), None);
    let best = upload(&budget, 30_000, service).await;
    let took = open(30_000, service, 4.0 * COST).await;
    assert!(took <= 1.5 * best, "{took} {best}");
}

/// The usual measurements go on where the first answers and the connections do not help.
#[tokio::test(start_paused = true)]
async fn the_usual_measurements_take_over() {
    // The service gets much slower during the copy, also if the connections had seemed to
    // cost more than they do.
    for (from, seems) in [(5000, COST), (10_000, 4.0 * COST)] {
        let later = Some((from, 0.3));
        let slower = Service { later, ..FREE };
        let best = upload(&new_budget(Some(4096), None), 40_000, slower).await;
        let took = open(40_000, slower, seems).await;
        assert!(took <= 2.0 * best, "{seems}: {took} {best}");
    }
    // The connections never tell, for which it waits five seconds with 32 requests.
    let answer = 0.1;
    let took = open(5000, Service { answer, ..FREE }, None).await;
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
/// As if all requests of a group had taken so many seconds, or some of them.
fn took(group: &mut Group, at: Instant, seconds: &[f64]) {
    let all = seconds.iter().cycle().take(group.sent.len());
    group.sent = all.map(|seconds| Some((at, Some(*seconds)))).collect();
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
    // Or once answers have taken much longer twice in a row.
    for over in [1, 2] {
        let (budget, known) = start(None, None);
        known.store(1, Relaxed);
        tokio::time::sleep(LOOK).await;
        {
            let control = &mut budget.state.lock().unwrap().control;
            let opening = control.as_mut().unwrap().opening.as_mut();
            opening.unwrap().over = over;
        }
        tokio::time::sleep(STEP).await;
        assert_eq!(opens(&budget), over < 2);
    }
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
    // A path that is full takes longer. Later ones are compared with the first ones, also if
    // others were faster in between.
    assert_eq!((some(&[&[0.043]]), some(&[&[0.045]])), (250, 200));
    assert_eq!(some(&[&[0.01], &[0.043]]), 312);
    // It does not matter if some take much longer, as long as most do not.
    assert_eq!(some(&[&[0.04, 9.0, 0.01]]), 250);
    assert_eq!(some(&[&[0.04, 9.0, 9.0]]), 200);
    // All files are done before a new connection is open.
    assert_eq!(limit(&[&[0.04]], 400, 0.0002, 200), 200);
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

/// If a path or the service gets slower during a copy, more requests may help or not. The
/// usual measurements find out.
#[test]
fn answers_that_take_much_longer_end_it() {
    // How often in a row half of the requests take that many times as long, if no more than
    // so many are allowed.
    let over = |looks: &[&[f64]], most: usize| {
        let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
        let began = opening.began;
        opening.next(began, (LEAST, began, most), told(0.0002, 0.0002));
        took(&mut opening.uploads.first, began, &[0.04]);
        for times in looks {
            let seconds = Vec::from_iter(times.iter().map(|times| 0.04 * times));
            took(&mut opening.uploads.last, began, &seconds);
            let now = began + Duration::from_secs(1);
            opening.next(now, (most.min(240), began, most), None);
        }
        opening.over
    };
    // The path takes a fifth longer to send 240 requests than one of them waits.
    let once = |times: &[f64]| over(&[times], 4096);
    assert_eq!((once(&[2.41]), once(&[2.39])), (1, 0));
    // Fewer than half may have been lost on the path.
    assert_eq!((once(&[1.2, 25.0, 1.2]), once(&[1.2, 25.0, 25.0])), (0, 1));
    // Fewer requests than fit do not take less.
    assert_eq!((over(&[&[2.01]], 100), over(&[&[1.99]], 100)), (1, 0));
    // As many as were shown to fit take no longer.
    assert_eq!(over(&[&[1.0], &[2.01]], 240), 1);
    assert_eq!(over(&[&[1.2], &[2.01]], 240), 0);
    // It has to last. Also if no more are allowed.
    assert_eq!(over(&[&[4.0], &[4.0]], 240), 2);
    assert_eq!(over(&[&[4.0], &[1.0], &[4.0]], 240), 1);
    // Not while most of the first ones wait, which may take as long.
    let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
    let (began, now) = (opening.began, opening.began + Duration::from_secs(1));
    opening.next(began, (LEAST, began, 240), told(0.0002, 0.0002));
    let at = now - Duration::from_millis(50);
    (0..LEAST).for_each(|_| _ = opening.sent(at, false));
    took(&mut opening.uploads.last, began, &[0.2]);
    opening.next(now, (240, began, 240), None);
    assert_eq!(opening.over, 0);
}

/// When checks follow uploads that took longer, fewer fit. The limit goes back to those once
/// they take much longer than usual, without an end to the rule.
#[test]
fn the_number_goes_back_after_other_requests() {
    let mut opening = Opening::new(100_000, 1000, Duration::from_millis(40));
    let began = opening.began;
    let at = |seconds| began + Duration::from_secs(seconds);
    opening.next(began, (LEAST, began, 4096), told(0.0002, 0.0002));
    took(&mut opening.checks.first, began, &[0.04]);
    took(&mut opening.uploads.first, began, &[0.16]);
    // 800 uploads fit, and a quarter more are shown to do so.
    took(&mut opening.uploads.last, began, &[0.16]);
    assert_eq!(opening.next(at(1), (800, began, 4096), None), 800);
    assert_eq!(opening.next(at(1), (800, began, 4096), None), 825);
    // Then only checks come. They may take less at first, as the uploads only wait.
    (0..2000).for_each(|_| _ = opening.sent(began, true));
    let mut limit = |times: f64| {
        took(&mut opening.checks.last, began, &[0.04 * times]);
        let limit = opening.next(at(2), (1000, began, 4096), None);
        (limit, opening.over)
    };
    assert_eq!((limit(1.0), limit(1.9)), ((1000, 0), (1000, 0)));
    // 200 of them fit, and also a quarter more.
    assert_eq!(limit(2.1), (250, 0));
    let next = opening.next(at(3), (250, began, 4096), None);
    assert_eq!(next, 250);
}

/// If answers take a little longer for some time, a path is full, or the service has become
/// slower. With a few less in flight, only the former ones take less.
#[test]
fn a_step_back_tells_how_long_a_usual_one_takes_now() {
    let mut opening = Opening::new(100_000, 1000, Duration::from_millis(40));
    let began = opening.began;
    opening.next(began, (LEAST, began, 4096), told(0.0002, 0.0002));
    took(&mut opening.uploads.first, began, &[0.04]);
    let now = began + Duration::from_secs(1);
    // Half of the last ones take so many times as long as the first ones.
    let look = |opening: &mut Opening, limit, times: f64| {
        took(&mut opening.uploads.last, began, &[0.04 * times]);
        opening.next(now, (limit, began, 4096), None)
    };
    // As many as fit are in flight. The limit goes a step back when that is so four times in
    // a row.
    let longer = |opening: &mut Opening, limit, looks| {
        let limits = (0..looks).map(|_| look(opening, limit, 1.2));
        limits.collect::<Vec<_>>()
    };
    assert_eq!(longer(&mut opening, 200, 4), [200, 200, 200, 160]);
    // It waits for the answers to those. They take less, so the path is full. The limit goes
    // on again, no faster than at first.
    assert_eq!(opening.next(now, (160, began, 4096), None), 160);
    assert_eq!(look(&mut opening, 160, 1.0), 185);
    assert_eq!(opening.next(now, (185, began, 4096), None), 200);
    assert_eq!(opening.uploads.first.half(now), (0.04, true));
    // It takes twice as many until the next time. Now they take no less.
    assert_eq!(longer(&mut opening, 200, 8)[6..], [200, 160]);
    assert_eq!(look(&mut opening, 160, 1.15), 185);
    let steps = (0..9).fold(185, |limit, _| {
        opening.next(now, (limit, began, 4096), None)
    });
    assert_eq!(steps, 229);
    // One is always allowed.
    let mut opening = Opening::new(100_000, 1000, Duration::from_millis(40));
    opening.next(began, (1, began, 1), told(0.0002, 0.0002));
    took(&mut opening.uploads.first, began, &[0.04]);
    for _ in 0..9 {
        took(&mut opening.uploads.last, began, &[0.05]);
        assert_eq!(opening.next(now, (1, began, 1), None), 1);
    }
}

/// It is known how long half of a group take at most once no other one can take less.
#[test]
fn half_of_a_group_tell_how_long_its_requests_take() {
    let mut group = Group::new(4, 7);
    let start = Instant::now();
    let at = |millis| start + Duration::from_millis(millis);
    let half = |group: &Group, millis| {
        let (took, known) = group.half(at(millis));
        ((took * 1e3).round(), known)
    };
    // Those that have yet to be sent may take no time.
    assert_eq!(group.send(at(0)), Some((7, 0)));
    assert_eq!(half(&group, 90), (0.0, false));
    assert_eq!(group.send(at(0)), Some((7, 1)));
    // The others may take longer than it is since they were sent.
    let last = [50, 60, 60].map(|millis| group.send(at(millis)));
    assert_eq!(last, [Some((7, 2)), Some((7, 3)), None]);
    assert_eq!(half(&group, 90), (90.0, false));
    group.answered(Some((7, 0)), Some(0.1));
    group.answered(Some((7, 3)), Some(0.04));
    assert_eq!(half(&group, 100), (100.0, false));
    // One of an earlier group does not count.
    group.answered(Some((6, 2)), Some(0.08));
    assert_eq!(half(&group, 100), (100.0, false));
    group.answered(Some((7, 2)), Some(0.08));
    assert_eq!(half(&group, 130), (100.0, true));
    // One that fails tells nothing, however long ago that was. Another one takes its place.
    group.answered(Some((7, 1)), None);
    assert_eq!(half(&group, 150), (80.0, false));
    assert_eq!(half(&group, 900), (80.0, false));
    let last = [150, 150].map(|millis| group.send(at(millis)));
    assert_eq!(last, [Some((7, 1)), None]);
    assert_eq!(half(&group, 300), (100.0, true));
}

/// Each kind has groups of its own, and an answer belongs to the one that the request was
/// sent in.
#[test]
fn answers_belong_to_their_groups() {
    let mut opening = Opening::new(1000, 1000, Duration::ZERO);
    let (at, now) = (opening.began, opening.began + Duration::from_secs(1));
    let done = |group: &Group| {
        let sent = group.sent.iter().flatten();
        sent.filter(|(_, took)| took.is_some()).count()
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
}
