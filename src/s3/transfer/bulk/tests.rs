use super::*;
use crate::s3::transfer::tests::engine;

type Names = Jobs<String, ()>;

fn jobs(retries: u32, expected: usize) -> Names {
    Jobs::new(retries, &Arc::new(Outage::new(retries)), expected)
}
fn names(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|n| format!("{n:05}")).collect()
}
fn refused() -> Ending {
    Ending::of(
        &Answer {
            job: (),
            result: Err(Lost::Unread),
        },
        b"",
    )
}

#[test]
fn each_job_is_handed_out_once_and_in_order() {
    let jobs = jobs(1, 5_000);
    assert!(!jobs.has_begun() && jobs.expected.load(Relaxed) == 5_000);
    assert_eq!(jobs.take(32).1, Prepared::None(None));
    for range in [0..1, 1..700, 700..700, 700..1_000] {
        jobs.add(names(range));
    }
    assert!(jobs.has_begun() && jobs.expected.load(Relaxed) == 0);
    let mut taken = Vec::new();
    while let (some, prepared @ Prepared::Some) = jobs.take(32) {
        assert_eq!(some.len(), 32);
        taken.extend(some);
        assert_eq!(prepared, Prepared::Some);
    }
    // The last ones came with the news that there are no others.
    assert_eq!(taken.len(), 992);
    assert_eq!(
        (jobs.count.load(Relaxed), jobs.unfinished.load(Relaxed)),
        (0, 1_000)
    );
    let taken: Vec<_> = taken.iter().map(|job| job.what().clone()).collect();
    assert_eq!(taken, names(0..992));
    jobs.done(1_000);
    assert!(!jobs.is_over(), "others can still come");
    jobs.complete();
    assert!(jobs.is_over());
}

#[test]
fn one_that_has_to_go_again_waits_for_its_time() {
    let jobs = jobs(1, 0);
    jobs.add(names(0..2));
    jobs.complete();
    let (mut both, _) = jobs.take(2);
    let (second, first) = (both.pop().unwrap(), both.pop().unwrap());
    // One that nobody has looked at goes at once.
    jobs.put_back(second, None);
    assert!(!jobs.is_over());
    let (again, _) = jobs.take(2);
    assert_eq!(again[0].what(), "00001");
    jobs.done(1);
    jobs.put_back(first, Some(Duration::from_millis(30)));
    let (none, prepared) = jobs.take(2);
    let Prepared::None(Some(at)) = prepared else {
        panic!("{prepared:?}, though it has a time");
    };
    assert!(none.is_empty() && !jobs.is_over());
    std::thread::sleep(at.saturating_duration_since(Instant::now()));
    assert_eq!(jobs.take(2).0[0].what(), "00000");
    jobs.done(1);
    assert!(jobs.is_over());
}

#[test]
fn a_job_fails_after_as_many_tries_as_the_user_allows() {
    for retries in [0, 2] {
        let jobs = jobs(retries, 0);
        jobs.add(names(0..1));
        for tries in 0..=retries {
            assert!(jobs.failed.lock().unwrap().is_empty());
            // Whatever its time is.
            for (at, _) in &mut jobs.waiting.lock().unwrap().later {
                *at = Instant::now();
            }
            let job = jobs.take(1).0.pop().unwrap();
            assert_eq!(job.tries, tries);
            jobs.try_again(job, refused(), false, None);
        }
        assert_eq!(jobs.failed.lock().unwrap().len(), 1);
        // Somebody has yet to report it.
        jobs.complete();
        assert!(!jobs.is_over());
        jobs.done(1);
        assert!(jobs.is_over());
    }
}

/// Where none of them suits this way, the others do not have to find out one by one.
#[test]
fn everything_goes_the_usual_way_after_a_few_that_must() {
    let jobs = jobs(1, 0);
    jobs.add(names(0..500));
    let (taken, _) = jobs.take(20);
    jobs.put_back(
        taken.into_iter().next().unwrap(),
        Some(Duration::from_secs(60)),
    );
    let (taken, _) = jobs.take(8);
    for job in &taken[..7] {
        jobs.does_not_suit(job);
    }
    assert!(!jobs.gave_up.load(Relaxed));
    jobs.does_not_suit(&taken[7]);
    assert!(jobs.gave_up.load(Relaxed));
    // All but the 19 that somebody still has.
    assert_eq!(jobs.left.lock().unwrap().len(), 481);
    assert_eq!(
        (jobs.count.load(Relaxed), jobs.unfinished.load(Relaxed)),
        (0, 19)
    );
}

#[test]
fn asks_for_other_credentials_in_time() {
    let after = |left| until_others_are_due(Duration::from_secs(left)).as_secs_f64();
    assert_eq!(after(3_600), 3_300.0);
    // Until then, whoever gives them may not have others.
    assert_eq!([after(300), after(31)], [20.0, 20.0]);
    assert!(after(15) < 6.0 && after(15) > 5.0);
    assert_eq!([after(10), after(0)], [1.0, 1.0]);
}

/// What is sent before the whole source is known must not depend on the rest of it.
#[test]
fn only_a_copy_that_goes_file_by_file_begins_before_it_has_a_plan() {
    let may = |extra: &[&str]| {
        let args = ["cp", "--srcs-in", "a", "--to", "s3://bucket", "--into", "b"];
        engine(&[&args[..], extra].concat()).may_send_early()
    };
    assert!(may(&[]) && may(&["--s3-directory-markers=none"]));
    for other in [
        "--s3-directory-markers=empty",
        "--prune",
        "--dry-run",
        "--if-exists=keep",
    ] {
        assert!(!may(&[other]), "{other}");
    }
}
