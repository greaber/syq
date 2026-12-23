use super::super::tests::{answer, new_budget};
use super::*;
use aws_sdk_s3::error::SdkError;
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use futures_util::FutureExt;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tokio::sync::Semaphore;

/// The bytes of each file, and what a connection to the usual service costs.
const SIZE: u64 = 4096;
const COST: f64 = 0.00002;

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
                if service.needs != Upload {
                    let permit = budget.acquire().await;
                    let check = || async {
                        send(service.cost, 0.01).await;
                        Ok::<_, ()>(())
                    };
                    permit.check(check).await.unwrap();
                }
                if service.needs != Check {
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
/// The same with the number of requests that fit if a connection costs what it seems to.
async fn open(files: usize, service: Service, seems: impl Into<Option<f64>>) -> f64 {
    let (budget, seems) = (new_budget(None, None), seems.into());
    let round = Duration::from_secs_f64(service.round);
    // What makes connections come late is not the path.
    let known = Instant::now() + Duration::from_secs_f64(192.0 * service.cost);
    let cost = move || match service.late {
        true => Some((COST, seems.filter(|_| Instant::now() >= known))),
        false => Some((seems?, seems)),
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

/// No fixed number of requests is much faster, however far away the service is, how
/// long it takes for a file, and how slow the path is.
#[tokio::test(start_paused = true)]
async fn as_many_tiny_uploads_as_fit_are_in_flight() {
    // Their connections cost about half of what they do themselves.
    let path = |cost, queue| (cost, 2.0 * cost, queue);
    let (free, fast) = (path(COST, 9.0), path(0.00003, 0.03));
    let (slower, slowest) = (path(0.0002, 0.1), path(0.001, 0.2));
    let mut slow = Vec::new();
    for (files, round, answer, (varies, needs), path, most) in [
        (300, 0.03, 0.01, STEADY, free, 1.1),
        (2000, 0.03, 0.01, STEADY, free, 1.1),
        (2000, 0.03, 0.2, STEADY, free, 1.1),
        (2000, 0.03, 0.9, STEADY, free, 1.1),
        (2000, 0.03, 0.01, CHECKED, free, 1.2),
        (2000, 0.03, 0.2, CHECKED, free, 1.1),
        (2000, 0.03, 0.9, CHECKED, free, 1.1),
        (2000, 0.1, 0.01, STEADY, free, 1.2),
        (8000, 0.03, 0.01, STEADY, free, 1.2),
        // The service might refuse more than 2,048 at once.
        (8000, 0.03, 0.2, STEADY, free, 1.4),
        (8000, 0.03, 0.9, STEADY, free, 1.5),
        (8000, 0.1, 0.01, STEADY, free, 1.2),
        (8000, 0.22, 0.01, STEADY, free, 1.2),
        (20_000, 0.03, 0.01, STEADY, free, 1.2),
        (2000, 0.03, 0.01, STEADY, fast, 1.1),
        (8000, 0.1, 0.01, STEADY, fast, 1.1),
        (8000, 0.1, 0.2, STEADY, fast, 1.1),
        (2000, 0.03, 0.01, STEADY, slower, 1.1),
        (8000, 0.1, 0.01, STEADY, slower, 1.1),
        (500, 0.03, 0.01, STEADY, slowest, 1.1),
        (2000, 0.1, 0.01, STEADY, slowest, 1.1),
        (2000, 0.03, 0.3, VARIES, free, 1.1),
        (8000, 0.03, 0.3, VARIES, free, 1.2),
        (8000, 0.03, 0.3, VARIES, fast, 1.1),
        (4000, 0.03, 0.3, VARIES, slower, 1.2),
        (1000, 0.03, 0.3, VARIES, slowest, 1.3),
        (2000, 0.03, 0.01, ONLY_CHECKED, free, 1.2),
        (20_000, 0.03, 0.01, ONLY_CHECKED, free, 1.1),
        (20_000, 0.1, 0.01, ONLY_CHECKED, free, 1.2),
        (2000, 0.03, 0.01, ONLY_CHECKED, slower, 1.3),
        // A queue with little room.
        (2000, 0.03, 0.01, STEADY, path(0.0004, 0.03), 1.1),
        (4000, 0.03, 0.01, STEADY, path(0.0002, 0.05), 1.1),
        (4000, 0.03, 0.01, STEADY, path(0.0002, 0.03), 1.3),
        (8000, 0.03, 0.01, STEADY, path(0.0001, 0.05), 1.1),
    ] {
        let (cost, request, queue) = path;
        let service = Service {
            round,
            answer,
            varies,
            needs,
            cost,
            request,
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
    request: 2.0 * COST,
    queue: 9.0,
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
        slow.extend(lags(10_000, service, cost, 1.3).await);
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
}

/// The usual measurements go on where the first answers and the connections do not help.
#[tokio::test(start_paused = true)]
async fn the_usual_measurements_take_over() {
    // The service gets much slower during the copy.
    let later = Some((5000, 0.3));
    let slower = Service { later, ..FREE };
    let best = upload(&new_budget(Some(4096), None), 40_000, slower).await;
    let took = open(40_000, slower, COST).await;
    assert!(took <= 2.0 * best, "{took} {best}");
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
/// Each request takes 100 us, so 1,100 fit into a round trip.
fn batch() -> Opening {
    let size = (HANDSHAKE - HEADERS) as u64;
    Opening::new(10_000, size, Duration::from_millis(110))
}

#[tokio::test(start_paused = true)]
async fn the_number_of_tiny_uploads_grows_only_while_it_may() {
    let start = |fixed, ceiling| {
        let budget = new_budget(fixed, ceiling);
        let known = Arc::new(AtomicUsize::new(0));
        let cost = known.clone();
        budget.open(batch(), 2000, move || {
            (cost.load(Relaxed) > 0).then_some((0.0001, Some(0.0001)))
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
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 100);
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
    some.push(budget.acquire().await);
    tokio::time::sleep(STEP).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 100);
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
    budget.open(batch(), 2000, || Some((0.0001, Some(0.0001))));
    tokio::time::sleep(STEP + LOOK).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 100);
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
        budget.open(batch(), 2000, || Some((0.0001, Some(0.0001))));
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
        assert_eq!(sent.len(), FAR_SMALL_REQUESTS + 100);
        sent[..128].iter().for_each(|permit| answer(permit, status));
        assert!(!opens(&budget));
        tokio::time::sleep(2 * STEP).await;
        assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 100 - 128);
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
        let first = opening.next(began, (LEAST, began, 4096), Some((cost, Some(cost))));
        for (sent, took) in sent.iter().rev().zip(took) {
            opening.answered(at(*took), *sent, true);
        }
        // As if many steps had passed.
        let step = |limit, _| opening.next(at(age), (limit, at(age), 4096), None);
        (first, (0..1000).fold(before, step))
    };
    // As many as are sent in that time. A slow path gets fewer from the start.
    assert_eq!(limit(10_000, 0.0001, 0.0, &[], 256), (256, 400));
    assert_eq!(limit(10_000, 0.0004, 0.0, &[], 256), (200, 256));
    assert_eq!(limit(10_000, 0.01, 0.0, &[], 64), (LEAST, 64));
    // The path may have room for more, but not for what the connections cost. No more than
    // allowed start.
    let start = |path, cost: Option<f64>, most| {
        let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
        let began = opening.began;
        // How long uploads have taken by then does not matter.
        opening.uploads.usual = cost.map(|_| 0.1);
        opening.next(began, (LEAST, began, most), Some((path, cost)))
    };
    let known = [None, Some(0.01), Some(0.0005)];
    assert_eq!(known.map(|cost| start(0.0008, cost, 4096)), [100, 100, 160]);
    assert_eq!(start(0.0004, None, 150), 150);
    // A service may refuse more.
    assert_eq!(limit(10_000, 0.00002, 0.0, &[], 256), (256, 1999));
    assert_eq!(limit(10_000, 0.00001, 0.0, &[], 256), (256, 2048));
    // Fewer files are all done sooner than another connection is open, now or after
    // some steps.
    assert_eq!(limit(500, 0.0001, 0.0, &[], 256), (256, 256));
    assert_eq!(limit(700, 0.0001, 0.0, &[], 256), (256, 356));
    // Less than half of the first uploads are answered after a while, and one that is not
    // among them. Then half of them are, and how long they took no longer changes.
    let mut took = vec![0.05; LEAST / 2];
    // Each step adds one at least, also if that takes longer than a step.
    assert_eq!(limit(10_000, 0.012, 0.9, &[], 32), (LEAST, 75));
    assert_eq!(limit(10_000, 0.0001, 0.15, &took, 256), (256, 1499));
    took.push(0.1);
    assert_eq!(limit(10_000, 0.0001, 0.15, &took, 256), (256, 1000));
    took.push(0.12);
    assert_eq!(limit(10_000, 0.0001, 0.5, &took, 256), (256, 1000));
}

/// A check costs less than most uploads, and may be answered sooner. What a usual request is
/// like follows from how many of each have been sent.
#[test]
fn the_number_follows_from_what_the_requests_are() {
    // A request costs no less than a connection, also for an empty file.
    let share = |size| Opening::new(1, size, Duration::ZERO).share;
    assert_eq!((share(0), share(1000), share(3500)), (1.0, 1.0, 2.0));
    let limit = |files, checks, uploads, usual| {
        let mut opening = Opening::new(files, 3500, Duration::from_millis(40));
        let began = opening.began;
        (0..checks).for_each(|_| _ = opening.sent(began, true));
        (0..uploads).for_each(|_| _ = opening.sent(began, false));
        (opening.checks.usual, opening.uploads.usual) = usual;
        opening.next(began, (LEAST, began, 4096), Some((0.0001, Some(0.0001))));
        let step = |limit, _| opening.next(began, (limit, began, 4096), None);
        (0..1000).fold(100, step)
    };
    let many = 100_000;
    // None has been sent, or only uploads, or only checks, or half of each.
    let unknown = (None, None);
    let sent = |checks, uploads| limit(many, checks, uploads, unknown);
    assert_eq!((sent(0, 0), sent(0, 99), sent(99, 0)), (200, 200, 400));
    assert_eq!(sent(99, 99), 266);
    // Uploads take 160 ms, and checks no less than a round trip.
    let known = (Some(0.01), Some(0.16));
    let sent = |checks, uploads| limit(many, checks, uploads, known);
    assert_eq!((sent(0, 99), sent(99, 0), sent(99, 99)), (800, 400, 666));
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
        opening.next(began, (LEAST, began, 4096), Some((0.0001, Some(0.0001))));
        opening.next(began, (100, began, 4096), None)
    };
    assert_eq!((left(9), left(400)), (100, 176));
}

/// Later answers that take as long as the first ones show that there is room for more,
/// also if the first estimate was too low.
#[test]
fn the_number_grows_while_answers_take_no_longer() {
    let limit = |answers: &[(usize, f64)], files, cost, before| {
        let mut opening = Opening::new(files, 1000, Duration::from_millis(40));
        let began = opening.began;
        opening.next(began, (LEAST, began, 4096), Some((cost, Some(cost))));
        // A check takes half as long as an upload.
        (opening.checks.usual, opening.uploads.usual) = (Some(0.02), Some(0.04));
        let (mut now, mut limit) = (began + Duration::from_secs(1), before);
        for (answers, took) in answers {
            // These requests are sent when the ones before are answered.
            let at = now;
            now += Duration::from_secs_f64(*took);
            for i in 0..*answers {
                let (checks, first) = (i % 2 == 0, false);
                let at = if checks { at + (now - at) / 2 } else { at };
                opening.answered(now, Sent { at, checks, first }, true);
            }
            // It gets there step by step.
            let next = opening.next(now, (limit, began, 4096), None);
            let step = (STEP.as_secs_f64() / opening.cost.unwrap()) as usize;
            assert!(next <= limit + step, "{limit} {next}");
            let step = |limit, _| opening.next(now, (limit, began, 4096), None);
            limit = (0..9).fold(next, step);
        }
        limit
    };
    let full = ENOUGH;
    // By a quarter, once there are enough answers.
    assert_eq!(limit(&[(full, 0.04)], 10_000, 0.0002, 200), 250);
    assert_eq!(limit(&[(full - 1, 0.04)], 10_000, 0.0002, 200), 200);
    // A connection costs something in any case.
    assert_eq!(limit(&[(full, 0.04)], 10_000, 0.0, 2048), 3999);
    // A path that is full takes longer.
    let others = |took| limit(&[(full, took)], 10_000, 0.0002, 200);
    assert_eq!((others(0.043), others(0.045)), (250, 200));
    // If they take less, it was the first ones that waited for something. The next ones
    // are compared with these.
    let then = |took| limit(&[(full, 0.03), (full, took)], 10_000, 0.0002, 200);
    assert_eq!((others(0.03), then(0.032), then(0.034)), (250, 312, 250));
    // Each step has to show it anew, not from requests that were sent before.
    let steps = [(full, 0.04), (full, 0.04), (full - 1, 0.04), (1, 0.04)];
    assert_eq!(limit(&steps[..2], 10_000, 0.0002, 200), 312);
    assert_eq!(limit(&steps[1..3], 10_000, 0.0002, 200), 250);
    assert_eq!(limit(&steps, 10_000, 0.0002, 200), 390);
    // All files are done before a new connection is open.
    assert_eq!(limit(&[(full, 0.04)], full / 2 + 400, 0.0002, 200), 200);
}

/// A service that refuses too many requests does so before it usually answers.
#[test]
fn the_number_goes_on_by_a_quarter_while_none_is_refused() {
    let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
    let began = opening.began;
    (0..LEAST).for_each(|_| _ = opening.sent(began, false));
    opening.next(began, (LEAST, began, 9999), Some((0.00001, Some(0.00001))));
    // Twice, as the first look may only notice that it may go on.
    let limit = |opening: &mut Opening, before, millis| {
        let now = began + Duration::from_millis(millis);
        opening.next(now, (before, began, 9999), None);
        opening.next(now, (before, began, 9999), None)
    };
    // It is not known yet how long an answer usually takes, and then not over.
    assert_eq!(limit(&mut opening, 2048, 100), 2048);
    opening.uploads.usual = Some(0.06);
    assert_eq!(limit(&mut opening, 2048, 60), 2048);
    assert_eq!(limit(&mut opening, 2048, 61), 2560);
    assert_eq!(limit(&mut opening, 2560, 61), 3200);
    // As many as fit, and at once if all answers take about as long.
    assert_eq!(limit(&mut opening, 5500, 61), 5999);
    assert_eq!(limit(&mut opening, 5999, 61), 5999);
    for (millis, after) in [(61, 5000), (60, 4000)] {
        opening.shown = 0.0;
        opening.took = vec![1.05; ENOUGH];
        assert_eq!(limit(&mut opening, 4000, millis), after);
    }
}

/// If a path or the service gets slower during a copy, more requests may help or not. The
/// usual measurements find out.
#[test]
fn answers_that_take_much_longer_end_it() {
    let over = |middle, slower: usize, most| {
        let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
        let began = opening.began;
        opening.next(began, (LEAST, began, most), Some((0.0002, Some(0.0002))));
        // The path takes half as long again to send 300 requests as one waits.
        opening.took = vec![middle; ENOUGH - slower];
        opening.took.extend(std::iter::repeat_n(25.0, slower));
        let now = began + Duration::from_secs(1);
        opening.next(now, (300, began, most), None);
        opening.over
    };
    let few = ENOUGH / 2 - 1;
    assert!(over(3.01, 0, 4096) && !over(2.99, 0, 4096));
    // Fewer than half may have been lost on the path.
    assert!(!over(1.2, few, 4096) && over(1.2, few + 1, 4096));
    // Also if no more are allowed.
    assert!(over(3.01, 0, 300));
}

/// Requests that fail do not show how long the service takes for others.
#[test]
fn only_requests_that_are_done_count() {
    let mut opening = Opening::new(1000, 1000, Duration::ZERO);
    let at = |millis| opening.began + Duration::from_millis(millis);
    let (early, late, end) = (at(0), at(20), at(100));
    let first = Vec::from_iter((0..LEAST).map(|_| opening.sent(early, false)));
    for sent in &first[..LEAST - 1] {
        opening.answered(end, *sent, false);
    }
    assert_eq!((opening.uploads.sent, opening.uploads.done), (LEAST, 0));
    // Others take their place, but not that of the first checks.
    let second = Vec::from_iter((0..LEAST).map(|_| opening.sent(late, false)));
    assert!(second[LEAST - 2].first && !second[LEAST - 1].first);
    assert!(opening.sent(late, true).first);
    opening.answered(end, second[LEAST - 1], true);
    for sent in &second[..LEAST / 2] {
        assert_eq!(opening.uploads.usual, None);
        opening.answered(end, *sent, true);
    }
    assert_eq!(
        (opening.uploads.usual, opening.checks.usual),
        (Some(0.08), None)
    );
    // The one that made it known is the first to be compared.
    opening.answered(end, second[LEAST / 2], false);
    assert_eq!(opening.took, [1.0]);
}
