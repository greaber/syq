use super::super::tests::{answer, new_budget};
use super::*;
use aws_sdk_s3::error::SdkError;
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// The bytes of each file, and what a connection to the usual service costs.
const SIZE: u64 = 4096;
const COST: f64 = 0.00002;

/// A service `round` seconds away, which takes `answer` seconds to store a file, and 10
/// ms if it is checked first. If that `varies`, some files take a tenth of that and some
/// four times as long. Each connection takes `cost` seconds of the path and each
/// request `request` seconds, one after another. A path that has a `queue` loses what
/// would wait for longer than that, and it goes again a while later.
#[derive(Clone, Copy, Debug)]
struct Service {
    round: f64,
    answer: f64,
    varies: bool,
    checks: bool,
    cost: f64,
    request: f64,
    queue: f64,
}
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
/// were opened ahead.
async fn upload(budget: &Arc<Budget>, files: usize, service: Service) -> f64 {
    let seconds = |seconds| tokio::time::sleep(Duration::from_secs_f64(seconds));
    let ahead = files.min(FAR_SMALL_REQUESTS).min(budget.capacity());
    let idle = Arc::new(AtomicUsize::new(ahead));
    let path = Path::default();
    let began = Instant::now();
    let uploads: Vec<_> = (0..files)
        .map(|file| {
            let (budget, path, idle) = (budget.clone(), path.clone(), idle.clone());
            // As many are twice as fast as twice as slow.
            let varies = [0.1, 0.5, 0.7, 1.0, 1.4, 2.0, 4.0][file * 5 % 7];
            let answer = service.answer * if service.varies { varies } else { 1.0 };
            let send = move |answer| {
                let (path, idle) = (path.clone(), idle.clone());
                async move {
                    let take = |n: usize| n.checked_sub(1);
                    if idle.fetch_update(Relaxed, Relaxed, take).is_err() {
                        seconds(service.round).await;
                        path.pass(service.cost, service.queue).await;
                        seconds(service.round).await;
                    }
                    path.pass(service.request, service.queue).await;
                    seconds(service.round + answer).await;
                    idle.fetch_add(1, Relaxed);
                }
            };
            tokio::spawn(async move {
                if service.checks {
                    let _permit = budget.acquire().await;
                    send(0.01).await;
                }
                let permit = budget.acquire().await;
                let sent = permit.upload(SIZE, None, |_| async {
                    send(answer).await;
                    Ok(Ok::<_, SdkError<(), HttpResponse>>(()))
                });
                sent.await.unwrap().unwrap();
            })
        })
        .collect();
    for upload in uploads {
        upload.await.unwrap();
    }
    began.elapsed().as_secs_f64()
}
/// The same with the number of requests that fit if a connection costs what it seems to.
async fn open(files: usize, service: Service, seems: f64) -> f64 {
    let budget = new_budget(None, None);
    // The service took 10 ms to list what is there already.
    let round = Duration::from_secs_f64(service.round + 0.01);
    budget.open(Opening::new(files, SIZE, round), 4096, move || Some(seems));
    upload(&budget, files, service).await
}

/// How long the service takes for a file does not vary, and it is not checked first.
const STEADY: (bool, bool) = (false, false);
const VARIES: (bool, bool) = (true, false);
const CHECKED: (bool, bool) = (false, true);

/// No fixed number of requests is much faster, however far away the service is, how
/// long it takes for a file, and how slow the path is.
#[tokio::test(start_paused = true)]
async fn as_many_tiny_uploads_as_fit_are_in_flight() {
    // Their connections cost about half of what they do themselves.
    let path = |cost, queue| (cost, 2.0 * cost, queue);
    let (free, fast) = (path(COST, 9.0), path(0.00003, 0.03));
    let (slow, slower) = (path(0.0002, 0.1), path(0.001, 0.2));
    for (files, round, answer, (varies, checks), path, most) in [
        (300, 0.03, 0.01, STEADY, free, 1.1),
        (2000, 0.03, 0.01, STEADY, free, 1.1),
        (2000, 0.03, 0.2, STEADY, free, 1.1),
        (2000, 0.03, 0.9, STEADY, free, 1.1),
        (2000, 0.03, 0.01, CHECKED, free, 1.1),
        (2000, 0.03, 0.2, CHECKED, free, 1.1),
        (2000, 0.03, 0.9, CHECKED, free, 1.1),
        (2000, 0.1, 0.01, STEADY, free, 1.2),
        (8000, 0.03, 0.01, STEADY, free, 1.1),
        // The service might refuse more than 2,048 at once.
        (8000, 0.03, 0.2, STEADY, free, 1.2),
        (8000, 0.03, 0.9, STEADY, free, 1.4),
        (8000, 0.1, 0.01, STEADY, free, 1.1),
        (8000, 0.22, 0.01, STEADY, free, 1.2),
        (20_000, 0.03, 0.01, STEADY, free, 1.1),
        (2000, 0.03, 0.01, STEADY, fast, 1.1),
        (8000, 0.1, 0.01, STEADY, fast, 1.1),
        (8000, 0.1, 0.2, STEADY, fast, 1.1),
        (2000, 0.03, 0.01, STEADY, slow, 1.1),
        (8000, 0.1, 0.01, STEADY, slow, 1.1),
        (500, 0.03, 0.01, STEADY, slower, 1.1),
        (2000, 0.1, 0.01, STEADY, slower, 1.1),
        (2000, 0.03, 0.3, VARIES, free, 1.1),
        (8000, 0.03, 0.3, VARIES, free, 1.1),
        (8000, 0.03, 0.3, VARIES, fast, 1.1),
        (4000, 0.03, 0.3, VARIES, slow, 1.1),
        (1000, 0.03, 0.3, VARIES, slower, 1.3),
    ] {
        let (cost, request, queue) = path;
        let service = Service {
            round,
            answer,
            varies,
            checks,
            cost,
            request,
            queue,
        };
        let mut best = f64::INFINITY;
        for fixed in [64, 128, 256, 512, 1024, 2048, 4096] {
            let budget = new_budget(Some(fixed), None);
            best = best.min(upload(&budget, files, service).await);
        }
        let took = open(files, service, cost).await;
        assert!(took <= most * best, "{files} {service:?}: {took} {best}");
    }
}

/// The connections that were opened ahead may have been held up by something else. A
/// few files take longer then, but many do not take as much longer.
#[tokio::test(start_paused = true)]
async fn long_copies_recover_from_a_wrong_start() {
    let service = Service {
        round: 0.03,
        answer: 0.01,
        varies: false,
        checks: false,
        cost: COST,
        request: 2.0 * COST,
        queue: 9.0,
    };
    for (files, most) in [(8000, 2.2), (30_000, 1.5), (100_000, 1.2)] {
        let budget = new_budget(Some(1024), None);
        let best = upload(&budget, files, service).await;
        let took = open(files, service, 4.0 * COST).await;
        assert!(took <= most * best, "{files}: {took} {best}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_number_of_tiny_uploads_grows_only_while_it_may() {
    // Each request takes 100 us, so 1,100 fit into a round trip.
    let opening = || {
        let size = (HANDSHAKE - HEADERS) as u64;
        Opening::new(10_000, size, Duration::from_millis(110))
    };
    let start = |fixed, ceiling| {
        let budget = new_budget(fixed, ceiling);
        let known = Arc::new(AtomicUsize::new(0));
        let cost = known.clone();
        budget.open(opening(), 2000, move || {
            (cost.load(Relaxed) > 0).then_some(0.0001)
        });
        (budget, known)
    };
    let later = || tokio::time::sleep(Duration::from_secs(1));

    // A few until it is known what one costs. Then no faster than they can be sent, to
    // as many as fit, or as the batch or the user allows.
    let (budget, known) = start(None, None);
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
        known.store(1, Relaxed);
        later().await;
        assert_eq!(budget.limit(), limit);
    }
    // The usual measurements go on if it never is.
    let opens = |budget: &Budget| {
        let state = budget.state.lock().unwrap();
        state.control.as_ref().unwrap().opening.is_some()
    };
    let (budget, _known) = start(None, None);
    tokio::time::sleep(PATIENCE - LOOK).await;
    assert!(opens(&budget));
    tokio::time::sleep(2 * LOOK).await;
    assert!(!opens(&budget) && budget.limit() == LEAST);
    // Only for the batch that started last.
    let (budget, known) = start(None, None);
    known.store(1, Relaxed);
    tokio::time::sleep(LOOK).await;
    budget.open(opening(), 2000, || Some(0.0001));
    tokio::time::sleep(STEP + LOOK).await;
    assert_eq!(budget.limit(), FAR_SMALL_REQUESTS + 100);
    budget.configure(32, 256, false);
    later().await;
    assert_eq!(budget.limit(), 32);
    // Not once the service has refused a request.
    let (budget, known) = start(None, None);
    known.store(1, Relaxed);
    tokio::time::sleep(LOOK).await;
    let refused = budget.acquire().await;
    answer(&refused, 503);
    let limit = budget.limit();
    tokio::time::sleep(2 * STEP).await;
    assert!(limit <= FAR_SMALL_REQUESTS && budget.limit() <= limit);
    assert!(!opens(&budget));
}

/// More requests than are sent while a usual one waits would not help. They would not
/// either if all files are sent before a connection is open.
#[test]
fn the_number_follows_from_what_is_left_and_the_first_answers() {
    let limit = |files, cost, age, took: &[f64], before| {
        let mut opening = Opening::new(files, 1000, Duration::from_millis(40));
        let began = opening.began;
        let at = |seconds| began + Duration::from_secs_f64(seconds);
        let sent = Vec::from_iter((0..=LEAST).map(|_| opening.sent(began)));
        let first = opening.next(began, (LEAST, began), Some(cost));
        for (sent, took) in sent.iter().rev().zip(took) {
            opening.answered(at(*took), *sent, false);
        }
        // As if many steps had passed.
        let step = |limit, _| opening.next(at(age), (limit, at(age)), None);
        (first, (0..1000).fold(before, step))
    };
    // A request costs no less than a connection, also for an empty file.
    let share = |size| Opening::new(1, size, Duration::ZERO).share;
    assert_eq!((share(0), share(1000), share(3500)), (1.0, 1.0, 2.0));
    // As many as are sent in that time. A slow path gets fewer from the start.
    assert_eq!(limit(10_000, 0.0001, 0.0, &[], 256), (256, 400));
    assert_eq!(limit(10_000, 0.0004, 0.0, &[], 256), (200, 256));
    assert_eq!(limit(10_000, 0.01, 0.0, &[], 64), (LEAST, 64));
    // A service may refuse more.
    assert_eq!(limit(10_000, 0.00002, 0.0, &[], 256), (256, 1999));
    assert_eq!(limit(10_000, 0.00001, 0.0, &[], 256), (256, 2048));
    // Fewer files are all sent sooner than another connection is open, now or after
    // some steps.
    assert_eq!(limit(500, 0.0001, 0.0, &[], 256), (256, 256));
    assert_eq!(limit(700, 0.0001, 0.0, &[], 256), (256, 356));
    // Less than half of the first uploads are answered after a while, and one that is not
    // among them. Then half of them are, and how long they took no longer changes.
    let mut took = vec![0.05; LEAST / 2];
    assert_eq!(limit(10_000, 0.0001, 0.15, &took, 256), (256, 1499));
    took.push(0.1);
    assert_eq!(limit(10_000, 0.0001, 0.15, &took, 256), (256, 1000));
    took.push(0.12);
    assert_eq!(limit(10_000, 0.0001, 0.5, &took, 256), (256, 1000));
}

/// Later answers that take as long as the first ones show that there is room for more,
/// also if the first estimate was too low.
#[test]
fn the_number_grows_while_answers_take_no_longer() {
    let limit = |answers: &[(usize, f64)], files, cost, before| {
        let mut opening = Opening::new(files, 1000, Duration::from_millis(40));
        let began = opening.began;
        opening.next(began, (LEAST, began), Some(cost));
        opening.usual = Some(0.04);
        let (mut now, mut limit) = (began, before);
        for (answers, took) in answers {
            // These requests are sent when the ones before are answered.
            let sent = now;
            now += Duration::from_secs_f64(*took);
            let sent = Sent {
                at: sent,
                first: false,
            };
            (0..*answers).for_each(|_| opening.answered(now, sent, false));
            // It gets there step by step.
            let next = opening.next(now, (limit, now), None);
            let step = (STEP.as_secs_f64() / opening.request.unwrap()) as usize;
            assert!(next <= limit + step, "{limit} {next}");
            limit = (0..9).fold(next, |limit, _| opening.next(now, (limit, now), None));
        }
        limit
    };
    let full = FAR_SMALL_REQUESTS;
    // By an eighth, once there are enough answers.
    assert_eq!(limit(&[(full, 0.04)], 10_000, 0.0002, 200), 225);
    assert_eq!(limit(&[(full - 1, 0.04)], 10_000, 0.0002, 200), 200);
    // Or to as many as fit, if that is more.
    assert_eq!(limit(&[(full, 0.04)], 10_000, 0.00001, 2048), 3999);
    assert_eq!(limit(&[(full - 1, 0.04)], 10_000, 0.00001, 2048), 2048);
    // A connection costs something in any case.
    assert_eq!(limit(&[(full, 0.04)], 10_000, 0.0, 2048), 3999);
    // A path that is full takes longer. Answers that come sooner only show that they vary.
    let others = |took| limit(&[(full, took)], 10_000, 0.0002, 200);
    assert_eq!((others(0.043), others(0.045)), (225, 200));
    assert_eq!((others(0.037), others(0.035)), (225, 200));
    // Each step has to show it anew, not from requests that were sent before.
    let steps = [(full, 0.04), (full, 0.04), (full - 1, 0.04), (1, 0.04)];
    assert_eq!(limit(&steps[..2], 10_000, 0.0002, 200), 253);
    assert_eq!(limit(&steps[1..3], 10_000, 0.0002, 200), 225);
    assert_eq!(limit(&steps, 10_000, 0.0002, 200), 284);
    // All files are sent before a new connection is open.
    assert_eq!(limit(&[(full, 0.04)], 400, 0.0002, 200), 200);
}

/// A service that refuses too many requests does so before it usually answers.
#[test]
fn the_number_goes_on_by_a_quarter_while_none_is_refused() {
    let mut opening = Opening::new(10_000, 1000, Duration::from_millis(40));
    let began = opening.began;
    opening.next(began, (LEAST, began), Some(0.00001));
    // Twice, as the first look may only notice that it may go on.
    let limit = |opening: &mut Opening, before, millis| {
        let now = began + Duration::from_millis(millis);
        opening.next(now, (before, began), None);
        opening.next(now, (before, began), None)
    };
    // It is not known yet how long an answer usually takes, and then not over.
    assert_eq!(limit(&mut opening, 2048, 100), 2048);
    opening.usual = Some(0.06);
    assert_eq!(limit(&mut opening, 2048, 59), 2048);
    assert_eq!(limit(&mut opening, 2048, 60), 2560);
    assert_eq!(limit(&mut opening, 2560, 60), 3200);
    // As many as fit.
    assert_eq!(limit(&mut opening, 5500, 60), 5999);
    assert_eq!(limit(&mut opening, 5999, 60), 5999);
}

/// The files that are left decide too. Those that fail are tried again.
#[test]
fn stored_files_are_no_longer_left() {
    let mut opening = Opening::new(2, 1000, Duration::ZERO);
    let now = opening.began;
    let sent = opening.sent(now);
    for (stored, left) in [(false, 2), (true, 1), (true, 0), (true, 0)] {
        opening.answered(now, sent, stored);
        assert_eq!(opening.files, left);
    }
}
