use super::*;
use crate::s3::{lanes::Reply, transfer::tests::engine};
use futures_util::FutureExt as _;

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
            for Later { at, .. } in &mut jobs.waiting.lock().unwrap().later {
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

/// By the time that a service takes requests again, each of the last ones may wait for as long as it
/// had refused them before.
#[tokio::test(start_paused = true)]
async fn what_was_refused_goes_on_once_the_service_accepts_others() {
    let jobs = jobs(10, 0);
    jobs.add(names(0..3));
    let (mut all, _) = jobs.take(3);
    let told = Some(Duration::from_secs(5));
    for (mut job, wait) in all.drain(..).zip([None, told, None]) {
        // It will take ten seconds at least.
        job.tries = 7;
        jobs.try_again(job, refused(), true, wait);
    }
    let goes_on = || -> Vec<String> {
        let (jobs, _) = jobs.take(3);
        jobs.iter().map(|job| job.what().clone()).collect()
    };
    tokio::time::advance(Duration::from_secs(4)).await;
    jobs.responded();
    assert!(
        goes_on().is_empty(),
        "the service accepts some all the time"
    );
    tokio::time::advance(Duration::from_secs(6)).await;
    jobs.responded();
    assert!(goes_on().is_empty(), "nothing was refused since");
    jobs.outage.refused();
    tokio::time::advance(Duration::from_secs(6)).await;
    jobs.responded();
    // The service has said how long the other one should wait.
    assert_eq!(goes_on(), ["00000", "00002"]);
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
    let (mut taken, _) = jobs.take(8);
    let last = taken.pop().unwrap();
    for job in taken {
        jobs.does_not_suit(job);
    }
    assert_eq!(jobs.gave_up.load(Relaxed), 0);
    jobs.does_not_suit(last);
    assert_eq!(jobs.gave_up.load(Relaxed), NEW);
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

/// Jobs for which others prepare requests and finish answers.
struct Fake<const READS: bool>(Names);
impl<const READS: bool> Work for Fake<READS> {
    type Job = Job<String, ()>;
    const READS: bool = READS;
    fn expects(&self, _: &Self::Job) -> usize {
        unreachable!()
    }
    fn prepare(&self, _: usize, _: &mut Requests<Self::Job>) -> Prepared {
        unreachable!()
    }
    fn look_at(&self, _: &mut Self::Job, _: u16, _: &[u8]) -> Order {
        unreachable!()
    }
    fn finish(&self, _: &mut Answers<Self::Job>) {
        unreachable!()
    }
    fn waiting(&self) -> usize {
        unreachable!()
    }
    fn expected(&self) -> usize {
        unreachable!()
    }
    fn is_over(&self) -> bool {
        self.0.is_over()
    }
    fn unreachable(&self, _: io::Error) {
        unreachable!()
    }
}
impl<const READS: bool> Bulk for Fake<READS> {
    type What = String;
    type Sent = ();
    fn jobs(&self) -> &Names {
        &self.0
    }
    fn template(&self) -> &RwLock<Arc<Template>> {
        unreachable!()
    }
    fn key(name: &String) -> &str {
        name
    }
    async fn error(&self, _: &String, _: Ending) -> anyhow::Error {
        unreachable!()
    }
    fn failed(&self, _: &String, _: anyhow::Error) {
        unreachable!()
    }
}

/// Where a job is after its request ended like this, and how often it was tried by then. The
/// request was signed so long ago.
fn ends<const READS: bool>(result: Result<Reply, Lost>, bytes: &[u8], age: u64) -> (&str, u32) {
    let work = Fake::<READS>(jobs(1, 0));
    work.0.add(names(0..1));
    let (mut taken, _) = work.0.take(1);
    let mut job = taken.pop().unwrap();
    job.signed = Some(SystemTime::now() - Duration::from_secs(age));
    work.went_wrong(Answer { job, result }, bytes);
    let waiting = work.0.waiting.lock().unwrap();
    let first = |ended: &Mutex<Vec<(Job<String, ()>, Ending)>>| {
        let ended = ended.lock().unwrap();
        ended.first().map(|(job, _)| job.tries)
    };
    let found = [
        ("at once", waiting.again.first().map(|job| job.tries)),
        ("later", waiting.later.first().map(|later| later.job.tries)),
        ("failed", first(&work.0.failed)),
        ("disputed", first(&work.0.disputed)),
        (
            "the usual way",
            work.0.left.lock().unwrap().first().map(|_| 0),
        ),
    ];
    let mut found = found
        .iter()
        .filter_map(|(what, tries)| Some((*what, (*tries)?)));
    let only = found.next().unwrap();
    assert_eq!(found.next(), None);
    only
}

/// Nobody has looked at some, and then nothing was tried. And an upload may have been stored before
/// its connection ended, while reading twice does no harm.
#[test]
fn a_request_goes_again_if_that_can_help() {
    let lost = || Arc::new(io::Error::from(io::ErrorKind::ConnectionReset));
    assert_eq!(ends::<true>(Err(Lost::Unread), b"", 0), ("at once", 0));
    assert_eq!(ends::<false>(Err(Lost::Unread), b"", 0), ("at once", 0));
    let behind = || Err(Lost::Behind(lost()));
    assert_eq!(ends::<true>(behind(), b"", 0), ("at once", 0));
    assert_eq!(ends::<false>(behind(), b"", 0), ("later", 1));
    let unknown = || Err(Lost::Unknown(lost()));
    assert_eq!(ends::<true>(unknown(), b"", 0), ("later", 1));
    assert_eq!(ends::<false>(unknown(), b"", 0), ("later", 1));
    let reply = |status: u16, code: &str| {
        let head = format!("HTTP/1.1 {status} X\r\nContent-Length: 1\r\n\r\n");
        let all = format!("{head}<Error><Code>{code}</Code></Error>");
        let reply = Reply {
            status,
            head: 0..head.len(),
            body: head.len()..all.len(),
            in_doubt: false,
        };
        (reply, all.into_bytes())
    };
    let (cut, bytes) = reply(200, "");
    assert_eq!(ends::<true>(Err(Lost::Cut(cut)), &bytes, 0), ("later", 1));
    for (status, code, age, expected) in [
        (503, "SlowDown", 0, ("later", 1)),
        (403, "AccessDenied", 0, ("failed", 0)),
        (301, "PermanentRedirect", 0, ("the usual way", 0)),
        // The clocks differ, or it is only that this one had to wait here for so long.
        (403, "RequestTimeTooSkewed", 0, ("disputed", 0)),
        (403, "RequestTimeTooSkewed", 400, ("later", 1)),
    ] {
        let (answer, bytes) = reply(status, code);
        assert_eq!(
            ends::<false>(Ok(answer), &bytes, age),
            expected,
            "{status} {code} after {age} s"
        );
    }
    // Maybe these are for another request. But nobody has to know what they mean to try again.
    for (status, code, expected) in [
        (503, "SlowDown", ("later", 1)),
        (400, "Throttling", ("later", 1)),
        (400, "BadDigest", ("later", 1)),
        (403, "AccessDenied", ("at once", 0)),
        (403, "RequestTimeTooSkewed", ("at once", 0)),
        (301, "PermanentRedirect", ("at once", 0)),
    ] {
        let (mut answer, bytes) = reply(status, code);
        answer.in_doubt = true;
        let found = ends::<false>(Ok(answer), &bytes, 0);
        assert_eq!(found, expected, "{status} {code} in doubt");
    }
}

/// Some are stored although nobody hears of that. Whoever gets one of these later has to know.
#[test]
fn those_that_may_be_stored_stay_known_when_they_leave() {
    let jobs = jobs(3, 0);
    jobs.add(names(0..3));
    let (taken, _) = jobs.take(3);
    let mut taken = taken.into_iter();
    jobs.leave(taken.next().unwrap());
    let refused = |status| Ending::Reply {
        status,
        head: b"HTTP/1.1 503 X\r\n\r\n".to_vec(),
        body: Vec::new(),
    };
    // One that was refused for good measure is not there, and one with a failure of the service may be.
    for status in [429, 503] {
        jobs.try_again(taken.next().unwrap(), refused(status), true, None);
    }
    jobs.give_up(ALL);
    assert_eq!(*jobs.left.lock().unwrap(), names(0..3));
    assert_eq!(*jobs.maybe_stored.lock().unwrap(), names(2..3));
}

/// If one connection ends again and again, others can still get through.
#[test]
fn requests_that_were_lost_together_are_no_outage() {
    for together in [false, true] {
        let work = Fake::<false>(jobs(0, 0));
        work.0.add(names(0..20));
        for job in work.0.take(20).0 {
            let error = Arc::new(io::ErrorKind::ConnectionReset.into());
            let lost = match together {
                true => Lost::Behind(error),
                false => Lost::Unknown(error),
            };
            let result = Err(lost);
            work.went_wrong(Answer { job, result }, b"");
        }
        assert_eq!(work.0.failed.lock().unwrap().len(), 20);
        let stopped = work.0.outage.stopped().now_or_never();
        assert_eq!(stopped.is_some(), !together);
    }
}

/// Nobody else knows how often one may still be tried, and when.
#[test]
fn what_was_tried_goes_on_here_when_the_others_take_the_usual_way() {
    let jobs = jobs(3, 0);
    jobs.add(names(0..5));
    let (mut taken, _) = jobs.take(3);
    let mut next = || taken.remove(0);
    jobs.try_again(next(), refused(), true, Some(Duration::from_secs(9)));
    let mut doubtful = next();
    doubtful.alone = true;
    jobs.put_back(doubtful, None);
    jobs.give_up(NEW);
    assert_eq!(*jobs.left.lock().unwrap(), names(3..5));
    // One that somebody had then.
    jobs.put_back(next(), None);
    assert_eq!(jobs.left.lock().unwrap().pop().unwrap(), "00002");
    let (again, prepared) = jobs.take(5);
    assert_eq!((again.len(), again[0].what().as_str()), (1, "00001"));
    let Prepared::None(Some(at)) = prepared else {
        panic!("{prepared:?}, though one waits");
    };
    assert!(at > Instant::now() + Duration::from_secs(8));
    assert_eq!(jobs.count.load(Relaxed), 1);
    // Unless nothing goes this way at all.
    jobs.give_up(ALL);
    assert_eq!(jobs.left.lock().unwrap().pop().unwrap(), "00000");
    assert_eq!(jobs.count.load(Relaxed), 0);
}

/// The usual way would store it again and not look whether that went well.
#[test]
fn one_with_a_wrong_checksum_is_not_left_to_others() {
    let jobs = jobs(3, 0);
    jobs.add(names(0..1));
    let mut job = jobs.take(1).0.pop().unwrap();
    job.damaged = true;
    jobs.try_again(job, Ending::OtherContents, false, None);
    jobs.give_up(ALL);
    assert!(jobs.left.lock().unwrap().is_empty());
    let failed = jobs.failed.lock().unwrap();
    assert!(matches!(failed[..], [(_, Ending::OtherContents)]));
}

#[test]
fn nothing_waits_for_lanes_that_have_been_given_up() {
    let jobs = jobs(1, 0);
    jobs.add(names(0..4));
    let (mut taken, _) = jobs.take(2);
    jobs.give_up(ALL);
    assert_eq!(*jobs.left.lock().unwrap(), names(2..4));
    jobs.add(names(4..6));
    jobs.put_back(taken.pop().unwrap(), None);
    jobs.put_back(taken.pop().unwrap(), Some(Duration::from_secs(9)));
    let mut left = std::mem::take(&mut *jobs.left.lock().unwrap());
    left.sort();
    assert_eq!(left, names(0..6));
    jobs.complete();
    assert!(jobs.is_over() && jobs.count.load(Relaxed) == 0);
}

/// Lanes only know how to copy files to places where nothing is.
#[test]
fn whoever_wants_more_than_a_plain_copy_gets_the_usual_way() {
    let allowed = |args: &[&str], extra: &[&str]| {
        let engine = engine(&[args, extra].concat());
        let copies = match engine.options.route {
            Route::Upload => engine.allows_bulk_uploads(),
            _ => engine.allows_bulk_downloads(),
        };
        copies && engine.allows_lanes()
    };
    let up = ["cp", "--srcs-in", "a", "--to", "s3://bucket", "--into", "b"];
    let down = [
        "cp",
        "--from",
        "s3://bucket",
        "--srcs-in",
        "a",
        "--into",
        "b",
    ];
    for args in [&up[..], &down[..]] {
        assert!(allowed(args, &[]));
        assert!(allowed(
            args,
            &["--s3-header", "x-amz-request-payer: requester"]
        ));
        for extra in [
            &["--copy-if", "src.size > 2B"][..],
            &["--copy-if", "not dst.exists"],
            &["--dry-run"],
            &["--s3-header", "User-Agent: other"],
            &["--link", "src->dst,bwlimit=1M"],
            &["--performance-tuning", "s3-objects=3"],
        ] {
            assert!(!allowed(args, extra), "{args:?} {extra:?}");
        }
    }
    assert!(!allowed(&down, &["--widen-dirs", "all"]));
}
