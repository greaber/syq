use super::*;
use crate::s3::tuning::Budget;
use futures_util::FutureExt;
use std::{
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    time::Duration,
};

/// Counts the jobs in progress and the most seen at once.
#[derive(Clone, Default)]
struct Progress {
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}
impl Progress {
    fn start(&self) {
        self.peak
            .fetch_max(self.active.fetch_add(1, SeqCst) + 1, SeqCst);
    }
    fn finish(&self) {
        self.active.fetch_sub(1, SeqCst);
    }
    fn peak(&self) -> usize {
        self.peak.load(SeqCst)
    }
}

#[test]
fn objects_in_progress_are_twice_the_request_limit_within_their_ceiling() {
    let requests = Arc::new(Budget::new(None, None));
    let following = |objects| Concurrency {
        objects,
        ready: usize::MAX,
        requests: Some(requests.clone()),
    };
    assert_eq!(following(4096).limit(), 64);
    assert_eq!(following(40).limit(), 40);
    requests.set_limit(1);
    assert_eq!(following(4096).limit(), 2);
    let fixed = Concurrency {
        objects: 7,
        ready: usize::MAX,
        requests: None,
    };
    assert_eq!(fixed.limit(), 7);
}

#[tokio::test(start_paused = true)]
async fn admission_follows_the_request_limit_as_it_grows_and_shrinks() {
    let requests = Arc::new(Budget::new(None, None));
    requests.configure(crate::s3::tuning::INITIAL_REQUESTS, 4096, false);
    let progress = Progress::default();
    let (release, released) = tokio::sync::watch::channel(0usize);
    let run = {
        let (requests, progress) = (requests.clone(), progress.clone());
        tokio::spawn(async move {
            parallel(
                (0..1000).collect(),
                Concurrency {
                    objects: 300,
                    ready: usize::MAX,
                    requests: Some(requests),
                },
                |n: usize| {
                    let progress = progress.clone();
                    let mut released = released.clone();
                    async move {
                        progress.start();
                        let _ = released.wait_for(|released| *released > n).await;
                        progress.finish();
                        Ok(())
                    }
                },
            )
            .await
        })
    };
    let settle = || async {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;
    assert_eq!(progress.active.load(SeqCst), 64);
    // Growth admits more at once, without any object finishing.
    requests.set_limit(100);
    settle().await;
    assert_eq!(progress.active.load(SeqCst), 200);
    // Never past the batch's ceiling.
    requests.set_limit(1000);
    settle().await;
    assert_eq!(progress.active.load(SeqCst), 300);
    // A lower limit lets the objects in progress finish, then admits fewer.
    requests.set_limit(10);
    release.send_replace(290);
    settle().await;
    assert_eq!(progress.active.load(SeqCst), 20);
    release.send_replace(usize::MAX);
    run.await.unwrap().unwrap();
    assert_eq!(progress.peak(), 300);
    assert_eq!(progress.active.load(SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn every_job_runs_once_while_the_limit_moves() {
    let requests = Arc::new(Budget::new(None, None));
    requests.configure(crate::s3::tuning::INITIAL_REQUESTS, 4096, false);
    let seen = Arc::new((0..16384).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
    let mover = {
        let requests = requests.clone();
        tokio::spawn(async move {
            for limit in [1, 64, 3, 200, 17].into_iter().cycle().take(40) {
                tokio::time::sleep(Duration::from_millis(3)).await;
                requests.set_limit(limit);
            }
        })
    };
    let progress = Progress::default();
    parallel(
        (0..16384).collect(),
        Concurrency {
            objects: 256,
            ready: usize::MAX,
            requests: Some(requests.clone()),
        },
        |n: usize| {
            let (seen, progress) = (seen.clone(), progress.clone());
            async move {
                progress.start();
                tokio::time::sleep(Duration::from_millis(2)).await;
                seen[n].fetch_add(1, SeqCst);
                progress.finish();
                Ok(())
            }
        },
    )
    .await
    .unwrap();
    mover.abort();
    assert!(progress.peak() <= 256);
    assert!(seen.iter().all(|count| count.load(SeqCst) == 1));
}

#[tokio::test(start_paused = true)]
async fn a_fixed_count_keeps_that_many_objects_in_progress() {
    let progress = Progress::default();
    parallel(
        (0..100).collect(),
        Concurrency {
            objects: 7,
            ready: usize::MAX,
            requests: None,
        },
        |_: usize| {
            let progress = progress.clone();
            async move {
                progress.start();
                tokio::time::sleep(Duration::from_millis(5)).await;
                progress.finish();
                Ok(())
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(progress.peak(), 7);
}

#[tokio::test]
async fn a_failure_stops_admission_and_drains_started_jobs() {
    let started = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicUsize::new(0));
    let error = parallel(
        (0..20).collect(),
        Concurrency {
            objects: 2,
            ready: usize::MAX,
            requests: None,
        },
        |n: usize| {
            let started = started.clone();
            let finished = finished.clone();
            async move {
                started.fetch_add(1, SeqCst);
                if n == 0 {
                    anyhow::bail!("fixture failure");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                finished.fetch_add(1, SeqCst);
                Ok(())
            }
        },
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("fixture failure"));
    assert_eq!(started.load(SeqCst), 2);
    assert_eq!(finished.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn objects_that_need_no_request_do_not_wait_for_the_request_limit() {
    // Most objects are already up to date and finish without a request;
    // the others each send one, 100 ms away. The few permits go to the
    // objects that need them, and the rest pass through at once.
    let requests = Arc::new(Budget::new(Some(4), None));
    let progress = Progress::default();
    let started = tokio::time::Instant::now();
    parallel(
        (0..10_000).collect(),
        Concurrency {
            objects: 4096,
            ready: usize::MAX,
            requests: Some(requests.clone()),
        },
        |n: usize| {
            let (requests, progress) = (requests.clone(), progress.clone());
            async move {
                if n.is_multiple_of(1000) {
                    let _permit = requests.acquire().await;
                    progress.start();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    progress.finish();
                }
                Ok(())
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(progress.peak(), 4);
    // Ten requests, four at a time: three round trips.
    assert!(started.elapsed() <= Duration::from_millis(350));
}

/// Four requests at a time, and up to `most` objects in progress with those that
/// have arrived.
fn four_requests(most: usize) -> Arc<Budget> {
    let requests = Arc::new(Budget::new(Some(4), None));
    requests.count_arrived(most);
    requests
}

/// Download 1,000 files with a request of 1 ms each, and write them for a second.
/// `small` ones need no more once they have arrived. Return the most in progress,
/// and the milliseconds that all took.
async fn download(requests: Arc<Budget>, small: bool) -> (usize, u128) {
    let (progress, started) = (Progress::default(), tokio::time::Instant::now());
    let workers = Concurrency {
        objects: 4096,
        ready: usize::MAX,
        requests: Some(requests.clone()),
    };
    let work = |_: usize| {
        let (requests, progress) = (requests.clone(), progress.clone());
        async move {
            progress.start();
            let permit = requests.acquire().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            drop(permit);
            let _arrived = small.then(|| requests.arrived());
            tokio::time::sleep(Duration::from_secs(1)).await;
            progress.finish();
            Ok(())
        }
    };
    parallel((0..1000).collect(), workers, work).await.unwrap();
    (progress.peak(), started.elapsed().as_millis())
}

#[tokio::test(start_paused = true)]
async fn a_slow_destination_has_files_to_write_however_few_requests_there_are() {
    // The requests take a quarter of a second in all. So files are there to be
    // written as soon as others have begun to be, and take four rounds.
    let (most, took) = download(four_requests(256), true).await;
    assert_eq!(most, 256);
    assert!((4000..4300).contains(&took), "{took} ms");
    // Where fewer files may be open, there are fewer.
    assert_eq!(download(four_requests(40), true).await.0, 40);
}

#[tokio::test(start_paused = true)]
async fn files_count_towards_the_request_limit_until_they_have_arrived() {
    // Larger files never do before they are written, and others only count if
    // they are to.
    assert_eq!(download(four_requests(256), false).await.0, 8);
    let requests = four_requests(0);
    assert!(requests.arrived().is_none());
    assert_eq!(download(requests, true).await.0, 8);
}

#[tokio::test(start_paused = true)]
async fn no_more_files_begin_while_the_service_refuses_requests() {
    let requests = Arc::new(Budget::new(None, None));
    requests.configure(4, 4096, false);
    requests.count_arrived(256);
    let (begun, arrived) = (Arc::new(AtomicUsize::new(0)), Progress::default());
    let workers = Concurrency {
        objects: 4096,
        ready: usize::MAX,
        requests: Some(requests.clone()),
    };
    let work = {
        let (requests, begun, arrived) = (requests.clone(), begun.clone(), arrived.clone());
        move |n: usize| {
            let (requests, arrived) = (requests.clone(), arrived.clone());
            begun.fetch_add(1, SeqCst);
            async move {
                let permit = requests.acquire().await;
                if n >= 50 {
                    let (refused, wait) = (Some(503), Duration::from_secs(600));
                    permit
                        .run(async { crate::s3::tuning::attempted(refused, wait) })
                        .await;
                    permit.back_off(Duration::ZERO).await;
                }
                drop(permit);
                let _arrived = requests.arrived();
                arrived.start();
                // Some are written during the pause.
                tokio::time::sleep(Duration::from_secs(10 * n as u64)).await;
                arrived.finish();
                Ok(())
            }
        }
    };
    let run = tokio::spawn(parallel((0..1000).collect(), workers, work));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(arrived.active.load(SeqCst) >= 49);
    let to_arrive = || begun.load(SeqCst) - 50;
    for _ in 0..10 {
        let most = 2 * requests.room();
        assert!(to_arrive() <= most, "{} of {most}", to_arrive());
        tokio::time::sleep(Duration::from_secs(50)).await;
    }
    run.abort();
}

#[tokio::test(start_paused = true)]
async fn streamed_jobs_run_as_they_arrive_within_the_limit() {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let progress = Progress::default();
    let done = Arc::new(AtomicUsize::new(0));
    let feed = tokio::spawn(async move {
        for job in 0..100 {
            sender.send(job).await.unwrap();
            // Jobs can arrive more slowly than they finish.
            if job % 10 == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    });
    let fixed = Concurrency {
        objects: 3,
        ready: usize::MAX,
        requests: None,
    };
    parallel_stream(receiver, vec![1000, 1001], fixed, |_| {
        let (progress, done) = (progress.clone(), done.clone());
        async move {
            progress.start();
            tokio::time::sleep(Duration::from_millis(10)).await;
            progress.finish();
            done.fetch_add(1, SeqCst);
            Ok(())
        }
    })
    .await
    .unwrap();
    feed.await.unwrap();
    assert_eq!(done.load(SeqCst), 102);
    assert_eq!(progress.peak(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_stream_can_lower_its_limit_while_admitting_queued_jobs() {
    let requests = Arc::new(Budget::new(None, None));
    let workers = Concurrency {
        objects: 8,
        ready: usize::MAX,
        requests: Some(requests.clone()),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel(8);
    for i in 0..8 {
        sender.try_send(i).unwrap();
    }
    drop(sender);
    let progress = Progress::default();
    parallel_stream(receiver, vec![], workers, |i| {
        if i == 1 {
            requests.fit(2, 2);
        }
        let progress = progress.clone();
        progress.start();
        async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            progress.finish();
            Ok(())
        }
    })
    .await
    .unwrap();
    assert_eq!(progress.peak(), 2);
}

#[tokio::test(start_paused = true)]
async fn streamed_jobs_stop_arriving_after_an_error() {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    // Sends until told to stop, and says how many jobs were taken.
    let feed = tokio::spawn(async move {
        let mut sent = 0;
        while sender.send(sent).await.is_ok() {
            sent += 1;
        }
        sent
    });
    let started = Arc::new(AtomicUsize::new(0));
    let fixed = Concurrency {
        objects: 2,
        ready: usize::MAX,
        requests: None,
    };
    let result = parallel_stream(receiver, Vec::new(), fixed, |job: usize| {
        let started = started.clone();
        async move {
            started.fetch_add(1, SeqCst);
            tokio::time::sleep(Duration::from_millis(1)).await;
            anyhow::ensure!(job != 5, "job failed");
            Ok(())
        }
    })
    .await;
    assert_eq!(result.unwrap_err().to_string(), "job failed");
    // The job in progress beside the one that failed finished, and none
    // started after it; the sender was no more than the queue ahead.
    let started = started.load(SeqCst);
    assert!((6..=7).contains(&started), "{started} jobs started");
    assert!(feed.await.unwrap() <= started + 2);
}

/// The order in which jobs begin, one after another, if `first` are there and
/// `later` arrive.
async fn begun(first: Waiting<&'static str>, later: &[&'static str]) -> Vec<&'static str> {
    let (sender, receiver) = tokio::sync::mpsc::channel(8);
    for job in later {
        sender.try_send(*job).unwrap();
    }
    drop(sender);
    let one = Concurrency {
        objects: 1,
        ready: usize::MAX,
        requests: None,
    };
    let mut order = Vec::new();
    parallel_stream(receiver, first, one, |job| {
        order.push(job);
        std::future::ready(Ok(()))
    })
    .await
    .unwrap();
    order
}

/// The first `count` jobs that begin if none ends.
async fn under_way(
    first: Waiting<&'static str>,
    later: &[&'static str],
    count: usize,
) -> Vec<&'static str> {
    let (sender, receiver) = tokio::sync::mpsc::channel(8);
    for job in later {
        sender.try_send(*job).unwrap();
    }
    let room = Concurrency {
        objects: count,
        ready: usize::MAX,
        requests: None,
    };
    let mut order = Vec::new();
    let begun = parallel_stream(receiver, first, room, |job| {
        order.push(job);
        std::future::pending()
    });
    assert!(begun.now_or_never().is_none());
    order
}

#[tokio::test]
async fn jobs_can_be_spread_over_directories() {
    let first = vec!["a/1", "a/2", "b/1"];
    let later = ["b/2", "b/3", "c/1"];
    let in_order = begun(first.clone().into(), &later).await;
    assert_eq!(in_order, ["a/1", "a/2", "b/1", "b/2", "b/3", "c/1"]);
    // One after another they go to the first directories, as none is full.
    let spread = begun(
        Waiting::spread(first, Spread::new(|job| Some(job), || None)),
        &later,
    )
    .await;
    assert_eq!(spread, in_order);
    // Those that wait for others are passed. All that have arrived count.
    let many: Vec<_> = std::iter::repeat_n("a/", 1).chain(["a/1"; 5]).collect();
    let file = |job: &&'static str| job.strip_suffix('/').is_none().then_some(*job);
    let spread = Waiting::spread(many, Spread::new(file, || None));
    let order = under_way(spread, &["b/", "b/1"], 5).await;
    assert_eq!(order, [&["a/"][..], &["a/1"; 2], &["b/", "b/1"]].concat());
}

#[tokio::test(start_paused = true)]
async fn no_more_jobs_begin_than_the_destination_has_a_use_for() {
    // Unless the user has fixed their number.
    for (requests, most, peak) in [
        (Some(20), Some(5), 5),
        (Some(20), None, 40),
        (None, Some(5), 40),
    ] {
        let limits = Concurrency {
            objects: 40,
            ready: usize::MAX,
            requests: requests.map(|count| Arc::new(Budget::new(Some(count), None))),
        };
        let progress = Progress::default();
        let how = Spread::new(|_: &usize| None, move || most);
        parallel_waiting(Waiting::spread((0..200).collect(), how), limits, |_| {
            let progress = progress.clone();
            progress.start();
            async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                progress.finish();
                Ok(())
            }
        })
        .await
        .unwrap();
        assert_eq!(progress.peak(), peak);
    }
}

fn asked<T, F>(lookups: impl Iterator<Item = F>) -> impl Stream<Item = Either<Result<T>, F>> {
    stream::iter(lookups.map(Either::Right))
}

#[tokio::test(start_paused = true)]
async fn lookups_run_ahead_of_the_next_result_as_the_request_limit_allows() {
    let requests = Arc::new(Budget::new(Some(4), None));
    let progress = Progress::default();
    let started = Arc::new(AtomicUsize::new(0));
    let lookups = (0..40u64).map(|n| {
        let (requests, progress) = (requests.clone(), progress.clone());
        let started = started.clone();
        async move {
            started.fetch_add(1, SeqCst);
            let _slot = requests.acquire().await;
            progress.start();
            // The earlier ones of each round take longer.
            tokio::time::sleep(Duration::from_millis(100 - n % 4)).await;
            progress.finish();
            Ok(n)
        }
    });
    let begun = tokio::time::Instant::now();
    let results = in_order(asked(lookups), requests.clone(), usize::MAX);
    let mut results = std::pin::pin!(results);
    assert_eq!(results.next().await.unwrap().unwrap(), 0);
    // Twice the limit: those that wait for a slot show that there is demand.
    assert_eq!(started.load(SeqCst), 8);
    let mut found = vec![0];
    while let Some(result) = results.next().await {
        found.push(result.unwrap());
    }
    assert_eq!(found, Vec::from_iter(0..40));
    assert_eq!(progress.peak(), 4);
    assert!(begun.elapsed() <= Duration::from_millis(1000));

    // Fewer where each may hold much.
    let started = AtomicUsize::new(0);
    let lookups = (0..40).map(|_| {
        started.fetch_add(1, SeqCst);
        std::future::ready(Ok(()))
    });
    let results = in_order(asked(lookups), requests.clone(), 3);
    let mut results = std::pin::pin!(results);
    results.next().await.unwrap().unwrap();
    assert_eq!(started.load(SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn finished_files_make_room_behind_a_slow_lookup() {
    let requests = Arc::new(Budget::new(Some(4), None));
    let progress = Progress::default();
    let started = Arc::new(AtomicUsize::new(0));
    let lookups = (0..12).map(|n| {
        let (progress, started) = (progress.clone(), started.clone());
        async move {
            started.fetch_add(1, SeqCst);
            progress.start();
            tokio::time::sleep(Duration::from_millis(if n == 0 { 100 } else { 1 })).await;
            progress.finish();
            Ok(n)
        }
    });
    let mut results = std::pin::pin!(source_lookups(lookups, requests, 3, |_| true));
    assert_eq!(results.next().await.unwrap().unwrap(), 0);
    // One slow file and five finished ones. Only three may ask at once.
    assert_eq!(started.load(SeqCst), 6);
    assert_eq!(progress.peak(), 3);
    for n in 1..12 {
        assert_eq!(results.next().await.unwrap().unwrap(), n);
    }
    assert!(results.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn finished_files_make_room_even_when_the_request_limit_is_small() {
    let requests = Arc::new(Budget::new(Some(2), None));
    let started = Arc::new(AtomicUsize::new(0));
    let lookups = (0..20).map(|n| {
        let started = started.clone();
        async move {
            started.fetch_add(1, SeqCst);
            if n == 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(n)
        }
    });
    let mut results = std::pin::pin!(source_lookups(lookups, requests, 16, |_| true));
    assert_eq!(results.next().await.unwrap().unwrap(), 0);
    // Two lookups per request, and one more round for completed files.
    assert_eq!(started.load(SeqCst), 8);
}

#[tokio::test(start_paused = true)]
async fn whole_pages_wait_for_their_turn_even_with_fewer_requests_than_places() {
    let requests = Arc::new(Budget::new(Some(2), None));
    let started = Arc::new(AtomicUsize::new(0));
    let lookups = (0..40).map(|n| {
        let started = started.clone();
        async move {
            started.fetch_add(1, SeqCst);
            if n == 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(n)
        }
    });
    let mut results = std::pin::pin!(source_lookups(lookups, requests, 16, |_| false));
    for n in 0..40 {
        assert_eq!(results.next().await.unwrap().unwrap(), n);
        assert!(started.load(SeqCst) <= n + 4);
    }
    assert!(results.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn directories_and_failures_keep_their_places_until_their_turn() {
    let requests = Arc::new(Budget::new(Some(4), None));
    let started = Arc::new(AtomicUsize::new(0));
    let lookups = (0..8).map(|n| {
        let started = started.clone();
        async move {
            started.fetch_add(1, SeqCst);
            if n == 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            anyhow::ensure!(n != 3, "missing source");
            Ok(n)
        }
    });
    // The second name is a file. Its place goes to the fourth lookup,
    // which fails. The other two places belong to directories.
    let mut results = std::pin::pin!(source_lookups(lookups, requests, 3, |&n| n == 1));
    assert_eq!(results.next().await.unwrap().unwrap(), 0);
    assert_eq!(started.load(SeqCst), 4);
    assert_eq!(results.next().await.unwrap().unwrap(), 1);
    assert_eq!(results.next().await.unwrap().unwrap(), 2);
    let error = results.next().await.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "missing source");
}

#[tokio::test(start_paused = true)]
async fn a_failure_behind_a_slow_lookup_stops_new_lookups() {
    let requests = Arc::new(Budget::new(Some(2), None));
    let started = Arc::new(AtomicUsize::new(0));
    let lookups = (0..20).map(|n| {
        let started = started.clone();
        async move {
            started.fetch_add(1, SeqCst);
            anyhow::ensure!(n != 1, "second name");
            tokio::time::sleep(Duration::from_millis(if n == 0 { 100 } else { 1 })).await;
            Ok(n)
        }
    });
    let mut results = std::pin::pin!(source_lookups(lookups, requests, 16, |_| true));
    assert_eq!(results.next().await.unwrap().unwrap(), 0);
    let error = results.next().await.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "second name");
    // Nothing beyond the initial four, even as the last two finish.
    assert_eq!(started.load(SeqCst), 4);
}

#[tokio::test(start_paused = true)]
async fn dropping_a_source_scan_stops_later_lookups() {
    let requests = Arc::new(Budget::new(Some(1), None));
    let (active, mut started) = mpsc::unbounded_channel();
    let lookups = (0..20).map(move |n| {
        let active = active.clone();
        async move {
            if n == 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                anyhow::bail!("no such source");
            }
            active.send(n).unwrap();
            std::future::pending::<Result<()>>().await
        }
    });
    let mut results = Box::pin(source_lookups(lookups, requests, 8, |_| true));
    let error = results.next().await.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "no such source");
    // The limit allows at most two lookups even though there are places
    // for eight directories.
    assert_eq!(started.try_recv().unwrap(), 1);
    drop(results);
    let closed = tokio::time::timeout(Duration::from_secs(1), started.recv());
    assert_eq!(closed.await.expect("a lookup is still running"), None);
}

/// The caller may send requests of its own between two results. Lookups that
/// run ahead must not keep the slots these need.
#[tokio::test(start_paused = true)]
async fn lookups_finish_their_requests_while_the_caller_is_busy() {
    let requests = Arc::new(Budget::new(Some(2), None));
    let lookups = (0..8).map(|n| {
        let requests = requests.clone();
        async move {
            let _slot = requests.acquire().await;
            tokio::time::sleep(Duration::from_millis(100 * n)).await;
            Ok(n)
        }
    });
    let results = in_order(asked(lookups), requests.clone(), usize::MAX);
    let mut results = std::pin::pin!(results);
    for n in 0..8 {
        assert_eq!(results.next().await.unwrap().unwrap(), n);
        let own = tokio::time::timeout(Duration::from_secs(5), requests.acquire());
        drop(own.await.expect("a lookup keeps its slot"));
    }
    assert!(results.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn results_do_not_wait_for_lookups_still_to_come() {
    let requests = Arc::new(Budget::new(None, None));
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let lookups = stream::unfold(receiver, |mut receiver| async move {
        let n: usize = receiver.recv().await?;
        Some((Either::Right(async move { Ok(n) }), receiver))
    });
    let mut results = std::pin::pin!(in_order(lookups, requests, usize::MAX));
    for n in 0..3 {
        sender.send(n).await.unwrap();
        assert_eq!(results.next().await.unwrap().unwrap(), n);
    }
    assert!(futures_util::poll!(results.next()).is_pending());
    drop(sender);
    assert!(results.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn lookups_after_a_failure_end_with_their_results() {
    let requests = Arc::new(Budget::new(None, None));
    let progress = Progress::default();
    let lookups = (0..8).map(|n| {
        let progress = progress.clone();
        async move {
            anyhow::ensure!(n != 1, "lookup failed");
            if n > 1 {
                /// Counts as finished also when it is dropped.
                struct Running(Progress);
                impl Drop for Running {
                    fn drop(&mut self) {
                        self.0.finish();
                    }
                }
                progress.start();
                let _running = Running(progress);
                std::future::pending::<()>().await;
            }
            Ok(n)
        }
    });
    let mut results = Box::pin(in_order(asked(lookups), requests, usize::MAX));
    assert_eq!(results.next().await.unwrap().unwrap(), 0);
    let error = results.next().await.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "lookup failed");
    tokio::task::yield_now().await;
    assert_eq!(progress.active.load(SeqCst), 6);
    drop(results);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(progress.active.load(SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn known_results_wait_for_the_lookups_before_them() {
    let requests = Arc::new(Budget::new(None, None));
    let lookups = (0..12u64).map(|n| match n % 3 {
        0 => Either::Right(async move {
            tokio::time::sleep(Duration::from_millis(100 - n)).await;
            Ok(n)
        }),
        _ => Either::Left(Ok(n)),
    });
    let begun = tokio::time::Instant::now();
    let results = in_order(stream::iter(lookups), requests, usize::MAX);
    let found: Vec<_> = results.map(|n| n.unwrap()).collect().await;
    assert_eq!(found, Vec::from_iter(0..12));
    assert!(begun.elapsed() <= Duration::from_millis(101));
}
