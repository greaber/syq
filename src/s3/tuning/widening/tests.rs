use super::*;
use crate::s3::tuning::{tests::answer, INITIAL_REQUESTS};
use futures_util::FutureExt as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// How many requests a batch of large files may have in flight if its connections move
/// `megabits` per second from `from` milliseconds on, in bursts for a second.
async fn limit(
    megabits: u64,
    from: u64,
    (fixed, ceiling): (Option<usize>, Option<usize>),
    with: impl Fn(&Arc<Budget>),
) -> usize {
    let budget = Arc::new(Budget::new(fixed, ceiling));
    budget.configure(INITIAL_REQUESTS, 256, false);
    let moved = Arc::new(AtomicU64::new(7 << 30));
    let counter = moved.clone();
    let most = Most {
        fast: Some(150),
        faster: 200,
    };
    budget.widen_if(speed(PLENTY, move || counter.load(Relaxed)), most);
    with(&budget);
    for ms in 0..from + 1000 {
        tokio::time::sleep(Duration::from_millis(1)).await;
        if ms >= from && ms % 50 < 15 {
            moved.fetch_add(megabits * 125, Relaxed);
        }
    }
    budget.limit()
}

#[tokio::test(start_paused = true)]
async fn only_a_fast_path_gets_more_requests_at_once() {
    let as_usual = |_: &Arc<Budget>| ();
    // The files may take a while to read before anything is sent.
    for from in [0, 400, 7000] {
        assert_eq!(limit(5000, from, (None, None), as_usual).await, 150);
        assert_eq!(limit(1400, from, (None, None), as_usual).await, 150);
        // And even more if that is not all it can do.
        assert_eq!(limit(25_000, from, (None, None), as_usual).await, 200);
        assert_eq!(
            limit(1000, from, (None, None), as_usual).await,
            INITIAL_REQUESTS
        );
    }
    assert_eq!(limit(5000, 0, (None, Some(100)), as_usual).await, 100);
    assert_eq!(limit(5000, 0, (None, Some(20)), as_usual).await, 20);
    assert_eq!(limit(5000, 0, (Some(8), None), as_usual).await, 8);
}

/// Over a long distance, the number doubles each round trip while the path has room, and the
/// path can still prove fast. It goes on growing as before, and slowly once there are as many as
/// a fast path takes.
#[tokio::test(start_paused = true)]
async fn uploads_double_while_a_long_path_has_room() {
    const ROUND: Duration = Duration::from_millis(100);
    for (room, gigabits, limits, slowly) in [
        ([true, true, true, true], 0, [64, 128, 150, 150], true),
        ([false, true, false, false], 0, [32, 64, 64, 64], false),
        ([true, false, false, false], 2, [150; 4], true),
    ] {
        let budget = Arc::new(Budget::new(None, None));
        budget.configure(INITIAL_REQUESTS, 256, false);
        let moved = Arc::new(AtomicU64::new(0));
        let counter = moved.clone();
        let speed = speed(PLENTY_SENT, move || counter.load(Relaxed));
        let (began, round) = (Instant::now(), ROUND.as_millis());
        let has_room = move || {
            let rounds = began.elapsed().as_millis() / round;
            room.get(rounds as usize).is_some_and(|room| *room)
        };
        let most = Most {
            fast: Some(150),
            faster: 200,
        };
        budget.widen_if(speed_or_room(speed, ROUND, has_room), most);
        let mut found = Vec::new();
        for _ in limits {
            for ms in 0..ROUND.as_millis() {
                tokio::time::sleep(Duration::from_millis(1)).await;
                moved.fetch_add(gigabits * 125_000, Relaxed);
                if ms == 50 {
                    found.push(budget.limit());
                }
            }
        }
        assert_eq!(found, limits, "{room:?}");
        assert_eq!(budget.gradual(), slowly, "{room:?}");
    }
}

/// After a first step, the path can still prove faster for a while, unless the service refuses
/// requests.
#[tokio::test(start_paused = true)]
async fn a_second_step_follows_the_first() {
    for (pause, refuses, steps) in [
        (0, false, true),
        (4, false, true),
        (6, false, false),
        (0, true, false),
    ] {
        let budget = Arc::new(Budget::new(None, None));
        budget.configure(INITIAL_REQUESTS, 256, false);
        let moved = Arc::new(AtomicU64::new(0));
        let counter = moved.clone();
        let most = Most {
            fast: Some(150),
            faster: 200,
        };
        budget.widen_if(speed(PLENTY, move || counter.load(Relaxed)), most);
        let moves = async |megabits: u64| {
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(1)).await;
                moved.fetch_add(megabits * 125, Relaxed);
            }
        };
        moves(5000).await;
        assert_eq!(budget.limit(), 150);
        tokio::time::sleep(Duration::from_secs(pause)).await;
        if refuses {
            let permit = budget.acquire().now_or_never().unwrap();
            answer(&permit, 503);
        }
        moves(25_000).await;
        let limit = budget.limit();
        assert_eq!(limit == 200, steps, "{limit} after {pause} s");
        assert!(steps || limit <= 150, "{limit} after {pause} s");
    }
}

/// An upload needs a much faster path than a download to go on with even more.
#[tokio::test(start_paused = true)]
async fn uploads_need_a_faster_path_for_the_second_step() {
    for (plenty, gigabits, path) in [
        (PLENTY, 11, Path::Fast),
        (PLENTY, 14, Path::Faster),
        (PLENTY_SENT, 14, Path::Fast),
        (PLENTY_SENT, 24, Path::Fast),
        (PLENTY_SENT, 27, Path::Faster),
    ] {
        let moved = Arc::new(AtomicU64::new(0));
        let counter = moved.clone();
        let mut speed = speed(plenty, move || counter.load(Relaxed));
        let mut found = speed();
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            moved.fetch_add(gigabits * 125_000, Relaxed);
            found = speed();
        }
        assert_eq!(found, path, "{gigabits} Gbit/s");
    }
}

/// What the connections move counts for the batch that has just started, and no longer once
/// another has.
#[tokio::test(start_paused = true)]
async fn another_batch_starts_as_it_should() {
    let other = |budget: &Arc<Budget>| budget.configure(40, 256, false);
    assert_eq!(limit(5000, 0, (None, None), other).await, 40);
}

/// If the service refuses requests meanwhile, it gets no more of them.
#[tokio::test(start_paused = true)]
async fn refusals_count_more_than_a_fast_path() {
    let refuses = |budget: &Arc<Budget>| {
        let permit = budget.acquire().now_or_never().unwrap();
        answer(&permit, 503);
    };
    assert!(limit(5000, 0, (None, None), refuses).await <= INITIAL_REQUESTS);
}

/// A download that grows slowly goes on with more if the path is faster than its start was
/// for. That is looked for only for a while.
#[tokio::test(start_paused = true)]
async fn a_download_goes_on_with_more_on_a_faster_path() {
    for (gigabits, from, expected) in [(25, 30, 256), (10, 30, 70), (25, 6000, 70)] {
        let budget = Arc::new(Budget::new(None, None));
        budget.configure(70, 256, true);
        let moved = Arc::new(AtomicU64::new(0));
        let counter = moved.clone();
        let most = Most {
            fast: None,
            faster: 256,
        };
        budget.widen_if(speed(PLENTY, move || counter.load(Relaxed)), most);
        for ms in 0..7000 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            if ms >= from {
                moved.fetch_add(gigabits * 125_000, Relaxed);
            }
        }
        assert_eq!(budget.limit(), expected, "{gigabits} Gbit/s from {from} ms");
    }
}
