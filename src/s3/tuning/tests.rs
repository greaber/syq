use super::*;
use crate::s3::outage::Outage;
use futures_util::FutureExt;
use std::{future::Future, task::Context};

#[test]
fn temporary_checksum_readers_cannot_displace_retained_sources() {
    for (slots, objects, readers) in [(32, 1, 31), (32, 2, 30), (8, 1, 7), (8, 12, 0), (0, 1, 0)] {
        let files = UploadFiles::new(slots, objects);
        let spare = files.readers.as_ref().map(|pool| {
            assert_eq!(pool.available_permits(), readers);
            pool.try_acquire_many(readers as u32).unwrap()
        });
        assert_eq!(spare.is_some(), readers > 0);
        let retained = files
            .retained
            .try_acquire_many(objects.min(slots) as u32)
            .unwrap();
        assert_eq!(retained.num_permits() + readers, slots);
        assert!(files.retained.try_acquire().is_err());
    }
}

pub(super) fn new_budget(fixed: Option<usize>, ceiling: Option<usize>) -> Arc<Budget> {
    Arc::new(Budget::new(fixed, ceiling))
}

/// Have the service answer `permit`'s request with `status`, as the client's
/// response interceptor reports it.
pub(super) fn answer(permit: &Permit, status: u16) {
    permit
        .run(async { attempted(Some(status), Duration::ZERO) })
        .now_or_never()
        .unwrap();
}

/// A window with `in_flight` requests on average, which spent `time` seconds
/// in flight per unit of work.
fn sample(in_flight: f64, time: f64) -> Sample {
    Sample {
        in_flight,
        time,
        rate: in_flight / time,
    }
}

#[tokio::test(start_paused = true)]
async fn unused_slots_do_not_count_as_requests_or_delay_the_first_increase() {
    let budget = new_budget(None, None);
    budget.configure(32, 64, false);
    let mut slots = Vec::new();
    for _ in 0..32 {
        slots.push(budget.acquire().await);
    }
    // One HEAD answers. A listing spared the other 31 while they waited.
    tokio::time::advance(Duration::from_millis(40)).await;
    drop(slots.pop().unwrap());
    for slot in slots.drain(..) {
        slot.unused();
    }
    {
        let state = budget.state.lock().unwrap();
        let window = &state.control.as_ref().unwrap().window;
        assert_eq!((window.completed, window.work), (1, REQUEST_CREDIT));
    }
    // The next wave fills the limit and completes the first 50 ms window.
    // Waiting for the 31 unused slots again would keep it open.
    for _ in 0..32 {
        slots.push(budget.acquire().await);
    }
    tokio::time::advance(Duration::from_millis(15)).await;
    drop(slots);
    assert_eq!(budget.limit(), 64);
}

/// Even a full window of successful downloads normally adds an eighth.
/// Only a long queue of shared, round-trip-limited reads justifies more.
#[tokio::test(start_paused = true)]
async fn shared_reads_grow_faster_only_while_they_pay() {
    let start = FAR_SMALL_REQUESTS;
    let gradual = start + start / 8;
    for (elapsed, shared, files, ceiling, all_small, last_body, expected) in [
        (160, start, 30_000, 4096, true, Some(4096), start * 2),
        (160, start, 30_000, 4096, false, Some(4096), gradual),
        (160, 224, 2_048, 4096, true, Some(0), start * 2),
        (160, 224, 2_048, 4096, true, None, gradual),
        (160, 223, 2_048, 4096, true, Some(4096), gradual),
        (160, start, 2_047, 4096, true, Some(4096), gradual),
        (160, start, 30_000, 400, true, Some(4096), 400),
        (160, start, u64::MAX, 4096, true, Some(4096), gradual),
        (240, start, 30_000, 4096, true, Some(4096), gradual),
        (160, 0, 30_000, 4096, true, Some(4096), gradual),
    ] {
        let budget = new_budget(None, Some(ceiling));
        budget.configure(start, 4096, true);
        let last = FIRST_TRIP + u64::from(!all_small);
        budget.planned_downloads(files != u64::MAX, [4096, last].into_iter());
        let control = Arc::new(ControlSamples::default());
        control.observe(Duration::from_millis(150));
        budget.follow(control, move || (u64::MAX, files));
        let mut reads = Vec::new();
        for _ in 0..start {
            reads.push(budget.acquire().await);
        }
        tokio::time::advance(Duration::from_millis(elapsed)).await;
        for (i, mut read) in reads.into_iter().enumerate() {
            read.run(async {
                sends("GET");
                shared_read();
                if i >= shared {
                    // This read took another attempt on a separate connection.
                    sends("GET");
                }
                attempted(Some(200), Duration::ZERO);
            })
            .await;
            // A successful status can still be followed by a failed body.
            if i + 1 != shared {
                read.completed(4096);
            } else if let Some(bytes) = last_body {
                read.completed(bytes);
            }
        }
        assert_eq!(
            budget.limit(),
            expected,
            "{elapsed} ms, {shared} shared, {files} left, {all_small}, {last_body:?}"
        );
    }
}

fn small_download_budget() -> Arc<Budget> {
    let budget = new_budget(None, None);
    budget.configure(FAR_SMALL_REQUESTS, 4096, true);
    budget.planned_downloads(true, [FIRST_TRIP].into_iter());
    let control = Arc::new(ControlSamples::default());
    control.observe(Duration::from_millis(150));
    budget.follow(control, || (u64::MAX, 30_000));
    budget
}

async fn shared_headers(mut read: Permit, complete: bool) {
    read.run(async {
        sends("GET");
        shared_read();
        attempted(Some(200), Duration::ZERO);
    })
    .await;
    if complete {
        read.completed(0);
    }
}

async fn shared_window(budget: &Arc<Budget>, successful: usize, expected: usize) {
    let mut reads = Vec::new();
    for _ in 0..budget.limit() {
        reads.push(budget.acquire().await);
    }
    tokio::time::advance(Duration::from_millis(160)).await;
    for (i, read) in reads.into_iter().enumerate() {
        shared_headers(read, i < successful).await;
    }
    assert_eq!(budget.limit(), expected);
}

#[tokio::test(start_paused = true)]
async fn failed_bodies_do_not_pay_for_a_jump_in_shared_reads() {
    // At most as many bodies arrive as before doubling. Even if none
    // arrive, a second such window confirms it's time to back off.
    for successful in [0, 256] {
        let budget = small_download_budget();
        shared_window(&budget, 256, 512).await;
        shared_window(&budget, successful, 512).await;
        shared_window(&budget, successful, 256).await;
        shared_window(&budget, 0, 256).await;
    }
}

#[tokio::test(start_paused = true)]
async fn failed_bodies_do_not_pay_for_the_next_gradual_step_either() {
    let budget = small_download_budget();
    shared_window(&budget, 256, 512).await;
    // Half again as many successes paid for the doubling. The smaller
    // step which follows it only added failures.
    shared_window(&budget, 384, 576).await;
    shared_window(&budget, 384, 576).await;
    shared_window(&budget, 384, 512).await;
}

#[tokio::test(start_paused = true)]
async fn shared_reads_still_outstanding_count_toward_the_average() {
    let budget = small_download_budget();
    let mut reads = Vec::new();
    for _ in 0..256 {
        reads.push(budget.acquire().await);
    }
    // Three quarters answer every 160 ms. The others have taken at
    // least twice as long when the second set of answers comes in.
    for _ in 0..2 {
        tokio::time::advance(Duration::from_millis(160)).await;
        for read in reads.drain(64..) {
            shared_headers(read, true).await;
        }
        for _ in 0..192 {
            reads.push(budget.acquire().await);
        }
    }
    assert_eq!(budget.limit(), 288);
}

#[test]
fn shared_reads_keep_gradual_growth_after_backoff_or_refusal() {
    let mut policy = Policy {
        growth: Growth::IfShared,
        ..Policy::default()
    };
    let read = |policy: &mut Policy, limit, time| {
        policy.decide(limit, 4096, sample(limit as f64, time), true)
    };
    let mut refused = policy;
    refused.refused();
    assert_eq!(read(&mut refused, 256, 1.), 288);
    let mut raised = policy;
    raised.double_to = Some(256);
    assert_eq!(read(&mut raised, 256, 1.), 288);
    // Even a clipped jump that's just over an eighth has to pay as a
    // larger step. A 4% gain is too small for 13% more requests.
    let mut clipped = policy;
    assert_eq!(clipped.decide(256, 290, sample(256., 1.), true), 290);
    let time = 290. / (256. * 1.04);
    assert_eq!(read(&mut clipped, 290, time), 290);
    assert!(read(&mut clipped, 290, time) < 290);
    assert_eq!(read(&mut policy, 256, 1.), 512);
    // At 25% more throughput this step would pay for gradual growth
    // but falls short of what doubling needs.
    assert_eq!(read(&mut policy, 512, 1.6), 512);
    assert_eq!(read(&mut policy, 512, 1.6), 320);
    assert_eq!(read(&mut policy, 320, 1.), 280);
    assert_eq!(read(&mut policy, 280, 1.), 320);
    assert_eq!(read(&mut policy, 320, 1.), 360);
}

#[test]
fn growth_doubles_while_requests_fill_the_limit_and_keep_paying() {
    let mut policy = Policy::default();
    // Fewer requests than the limit allowed were in flight: more would go
    // unused.
    assert_eq!(policy.observe(32, 4096, sample(20.0, 0.1)), 32);
    assert_eq!(policy.observe(32, 4096, sample(32.0, 0.1)), 64);
    // Each step's requests carried their share of the rate.
    assert_eq!(policy.observe(64, 4096, sample(64.0, 0.1)), 128);
    // Never past the batch's ceiling.
    assert_eq!(policy.observe(128, 200, sample(128.0, 0.1)), 200);
    assert_eq!(policy.observe(200, 200, sample(200.0, 0.1)), 200);
}

#[test]
fn a_batch_of_signatures_can_start_requests_on_both_services_at_once() {
    let budget = Budget::new(None, Some(4096));
    let policy = || {
        let state = budget.state.lock().unwrap();
        state.control.as_ref().unwrap().policy
    };
    budget.configure_signed_relay(4096);
    let mut relay = policy();
    assert_eq!(relay.observe(256, 4096, sample(256.0, 0.1)), 512);
    assert_eq!(relay.observe(512, 4096, sample(512.0, 0.1)), 576);
    budget.configure_callbacks(4096, None);
    let mut callbacks = policy();
    assert_eq!(callbacks.observe(512, 4096, sample(512.0, 0.1)), 1024);
    assert_eq!(callbacks.observe(1024, 4096, sample(1024.0, 0.1)), 1152);

    let limited = Budget::new(None, Some(7));
    limited.configure_signed_relay(4096);
    assert_eq!((limited.limit(), limited.capacity()), (7, 7));
    let fixed = Budget::new(Some(11), None);
    fixed.configure_signed_relay(4096);
    assert_eq!((fixed.limit(), fixed.capacity()), (11, 11));
}

#[test]
fn a_step_up_that_does_not_pay_is_undone_to_what_the_rate_needs() {
    let mut policy = Policy::default();
    assert_eq!(policy.observe(32, 4096, sample(32.0, 0.1)), 64);
    // Twice the requests raise the rate only by 28%: about 41 requests
    // fill the path. New connections start slowly, so one window is not
    // enough to undo the step,
    let saturated = |requests: f64| sample(requests, requests / 409.6);
    assert_eq!(policy.observe(64, 4096, saturated(64.0)), 64);
    // but a second is. 32 requests carried 320 units; 409.6 need 41.
    assert_eq!(policy.observe(64, 4096, saturated(64.0)), 41);
    // Steps down follow, until one costs as much rate as it removed
    assert_eq!(policy.observe(41, 4096, saturated(41.0)), 36);
    assert_eq!(policy.observe(36, 4096, sample(36.0, 0.1)), 41);
    // and growth resumes, by an eighth at a time.
    assert_eq!(policy.observe(41, 4096, saturated(41.0)), 46);
}

#[test]
fn gradual_steps_keep_a_modest_gain_unless_the_service_throttled() {
    let mut policy = Policy::default();
    let at = |requests: f64, rate: f64| sample(requests, requests / rate);
    // Doubling does nothing. Try fewer than the original 32 requests.
    assert_eq!(policy.observe(32, 256, at(32.0, 320.0)), 64);
    assert_eq!(policy.observe(64, 256, at(64.0, 320.0)), 64);
    assert_eq!(policy.observe(64, 256, at(64.0, 320.0)), 32);
    assert_eq!(policy.observe(32, 256, at(32.0, 320.0)), 28);
    // Losing 4% per step would compound. Restore the four slots and try
    // another four when the rate recovers.
    assert_eq!(policy.observe(28, 256, at(28.0, 308.0)), 32);
    assert_eq!(policy.observe(32, 256, at(32.0, 320.0)), 36);

    // After a refusal, a similar gain no longer justifies a full step.
    policy.refused();
    assert_eq!(policy.observe(18, 256, at(18.0, 180.0)), 20);
    assert_eq!(policy.observe(20, 256, at(20.0, 186.0)), 20);
    assert_eq!(policy.observe(20, 256, at(20.0, 186.0)), 19);
}

#[test]
fn steps_down_that_reach_one_request_probe_upwards_again() {
    let mut policy = Policy::default();
    // The path carries the same rate however many requests share it.
    let saturated = |requests: f64| sample(requests, requests / 100.0);
    assert_eq!(policy.observe(2, 4096, saturated(2.0)), 4);
    assert_eq!(policy.observe(4, 4096, saturated(4.0)), 4);
    assert_eq!(policy.observe(4, 4096, saturated(4.0)), 2);
    assert_eq!(policy.observe(2, 4096, saturated(2.0)), 1);
    // There is no step below one request; the limit does not stay there.
    assert_eq!(policy.observe(1, 4096, saturated(1.0)), 2);
    assert_eq!(policy.observe(2, 4096, saturated(2.0)), 2);
    assert_eq!(policy.observe(2, 4096, saturated(2.0)), 1);
    assert_eq!(policy.observe(1, 4096, saturated(1.0)), 2);
}

#[test]
fn a_slow_first_window_does_not_undo_growth() {
    let mut policy = Policy::default();
    assert_eq!(policy.observe(64, 4096, sample(64.0, 0.1)), 128);
    // Requests on new connections take longer at first.
    assert_eq!(policy.observe(128, 4096, sample(128.0, 0.17)), 128);
    assert_eq!(policy.observe(128, 4096, sample(128.0, 0.105)), 256);
}

#[test]
fn a_slower_service_does_not_lower_a_judged_limit() {
    let mut policy = Policy::default();
    assert_eq!(policy.observe(512, 1024, sample(512.0, 0.05)), 1024);
    assert_eq!(policy.observe(1024, 1024, sample(1024.0, 0.05)), 1024);
    // Each request takes four times as long, with no change of the limit:
    // nothing this copy did.
    assert_eq!(policy.observe(1024, 1024, sample(1024.0, 0.2)), 1024);
    assert_eq!(policy.observe(1024, 1024, sample(1024.0, 0.2)), 1024);
}

#[test]
fn a_refusal_ends_doubling() {
    let mut policy = Policy::default();
    policy.refused();
    assert_eq!(policy.observe(50, 4096, sample(50.0, 0.1)), 56);
}

#[test]
fn each_batch_starts_where_planning_chose_within_its_ceiling() {
    let budget = new_budget(None, None);
    assert_eq!(budget.limit(), INITIAL_REQUESTS);
    assert_eq!(budget.capacity(), DEFAULT_CEILING);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    assert_eq!(
        (budget.limit(), budget.capacity()),
        (INITIAL_REQUESTS, 4096)
    );
    // A wide start for far small objects, up to the ceiling.
    budget.configure(4096, 4096, false);
    assert_eq!((budget.limit(), budget.capacity()), (4096, 4096));
    budget.configure(INITIAL_REQUESTS, 8, false);
    assert_eq!((budget.limit(), budget.capacity()), (8, 8));
    budget.configure(0, 8, false);
    assert_eq!(budget.limit(), 1);

    // A ceiling the user set bounds every batch.
    let capped = new_budget(None, Some(16));
    capped.configure(4096, 4096, false);
    assert_eq!((capped.limit(), capped.capacity()), (16, 16));
    capped.configure(INITIAL_REQUESTS, 4, false);
    assert_eq!((capped.limit(), capped.capacity()), (4, 4));

    // A count the user fixed stays.
    let fixed = new_budget(Some(6), None);
    fixed.configure(4096, 4096, false);
    assert_eq!((fixed.limit(), fixed.capacity()), (6, 6));
}

#[tokio::test(start_paused = true)]
async fn a_batch_goes_on_from_what_it_measured_under_another_ceiling() {
    let budget = new_budget(None, None);
    budget.configure(256, 4096, true);
    assert_eq!(budget.objects(), None);
    budget.set_limit(1000);
    budget.fit(2000, 1500);
    assert_eq!((budget.limit(), budget.capacity()), (1000, 2000));
    assert_eq!(budget.objects(), Some(1500));
    // Those above a lower ceiling end first. It is still time for small steps.
    let mut requests = Vec::new();
    for _ in 0..300 {
        requests.push(budget.acquire().await);
    }
    budget.fit(256, 32);
    assert_eq!((budget.limit(), budget.room()), (256, 256));
    assert!(budget.gradual());
    assert!(budget.acquire().now_or_never().is_none());
    requests.truncate(255);
    let last = budget.acquire().now_or_never().unwrap();
    assert!(budget.acquire().now_or_never().is_none());
    // With more room, only measurements add requests.
    budget.fit(512, 64);
    assert_eq!((budget.limit(), budget.capacity()), (256, 512));
    drop((requests, last));
    // Admission hears of room for more objects also where the limit stays.
    let mut room = budget.subscribe();
    room.mark_unchanged();
    budget.fit(512, 64);
    assert!(!room.has_changed().unwrap());
    budget.fit(512, 65);
    assert!(room.has_changed().unwrap());
    // The next batch begins afresh.
    budget.configure(32, 128, false);
    assert_eq!((budget.limit(), budget.objects()), (32, None));

    // Neither what the user allows nor a count they fixed is exceeded.
    let capped = new_budget(None, Some(100));
    capped.configure(32, 4096, false);
    capped.fit(256, 256);
    assert_eq!(capped.capacity(), 100);
    let fixed = new_budget(Some(300), None);
    fixed.fit(256, 256);
    assert_eq!((fixed.limit(), fixed.capacity()), (300, 300));
}

#[tokio::test(start_paused = true)]
async fn a_service_that_accepts_requests_again_gets_no_more_than_a_new_ceiling() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let mut requests = Vec::new();
    for _ in 0..64 {
        requests.push(budget.acquire().await);
    }
    answer(&requests[0], 503);
    assert!(budget.state.lock().unwrap().pressure.is_some());
    budget.fit(16, 16);
    drop(requests);
    while budget.state.lock().unwrap().pressure.is_some() {
        let requests: Vec<_> = std::iter::from_fn(|| budget.acquire().now_or_never()).collect();
        assert!(requests.len() <= 16);
        for mut request in requests {
            answer(&request, 200);
            tokio::time::advance(Duration::from_millis(10)).await;
            request.completed(1 << 20);
        }
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    assert!(budget.limit() <= 16, "{}", budget.limit());
}

#[tokio::test(start_paused = true)]
async fn refusals_before_a_batch_do_not_cut_it() {
    let budget = new_budget(None, None);
    // Checks of the last batch, or before this one, were refused.
    let held = [budget.acquire().await, budget.acquire().await];
    held.iter().for_each(|permit| answer(permit, 503));
    assert!(budget.limit() < INITIAL_REQUESTS);
    budget.configure(INITIAL_REQUESTS, 64, false);
    assert_eq!(budget.limit(), INITIAL_REQUESTS);
}

fn poll_permit(budget: &Arc<Budget>, cx: &mut Context<'_>) -> Permit {
    let std::task::Poll::Ready(permit) = Box::pin(budget.acquire()).as_mut().poll(cx) else {
        panic!("slot unavailable");
    };
    permit
}

#[tokio::test(start_paused = true)]
async fn idle_time_before_the_first_request_is_not_measured() {
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    // Planning, listing or preparation take a while before any request.
    tokio::time::advance(Duration::from_secs(10)).await;
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut held: Vec<_> = (0..32).map(|_| poll_permit(&budget, &mut cx)).collect();
    // Half the requests finish after 100 ms, and others take their places:
    // the fastest half of a window.
    tokio::time::advance(Duration::from_millis(100)).await;
    held.drain(..16);
    held.extend((0..16).map(|_| poll_permit(&budget, &mut cx)));
    assert_eq!(budget.limit(), 32);
    // Once as many have finished as were in flight, the window describes
    // the limit. Had it started at the batch rather than at the first
    // request, it would have ended at the first 16.
    tokio::time::advance(Duration::from_millis(100)).await;
    held.drain(..15);
    assert_eq!(budget.limit(), 32);
    held.drain(..1);
    assert_eq!(budget.limit(), 64);
}

/// Back `permit`'s request off for `delay` in a task that then returns it.
fn back_off(permit: Permit, delay: Duration) -> tokio::task::JoinHandle<Permit> {
    tokio::spawn(async move {
        permit.back_off(delay).await;
        permit
    })
}
async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_accepted_request_hands_its_slot_to_one_refused_before_any_new_one() {
    let budget = new_budget(None, None);
    budget.configure(4, 4096, false);
    let mut permits = Vec::new();
    for _ in 0..4 {
        permits.push(budget.acquire().await);
    }
    // The service accepts one of four.
    let accepted = permits.pop().unwrap();
    let refused: Vec<_> = permits
        .into_iter()
        .map(|permit| {
            answer(&permit, 503);
            back_off(permit, Duration::from_secs(8))
        })
        .collect();
    assert_eq!(budget.limit(), 1);
    let new = tokio::spawn({
        let budget = budget.clone();
        async move { budget.acquire().await }
    });
    settle().await;
    assert!(refused.iter().all(|request| !request.is_finished()));
    // Objects in progress may have the refused requests besides new ones.
    assert_eq!(budget.room(), 4);
    let start = Instant::now();
    answer(&accepted, 200);
    drop(accepted);
    settle().await;
    // Its slot goes to the one refused first.
    let finished: Vec<_> = refused
        .iter()
        .map(|request| request.is_finished())
        .collect();
    assert_eq!(finished, [true, false, false]);
    assert!(!new.is_finished());
    for request in refused {
        let permit = request.await.unwrap();
        answer(&permit, 200);
    }
    settle().await;
    assert!(new.is_finished());
    assert_eq!(start.elapsed(), Duration::ZERO, "nobody slept");
    drop(new.await.unwrap());
    let state = budget.state.lock().unwrap();
    assert_eq!((state.active, state.refused), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn without_an_acceptance_requests_keep_their_backoffs() {
    // Three files while the service is briefly down: their limit is far
    // above three, but sending them again at once would only use up their
    // retries.
    let budget = new_budget(None, None);
    budget.configure(256, 4096, false);
    let mut permits = Vec::new();
    for seconds in [1, 2, 3] {
        permits.push((seconds, budget.acquire().await));
    }
    let start = Instant::now();
    let mut requests = Vec::new();
    for (seconds, permit) in permits {
        answer(&permit, 503);
        requests.push((seconds, back_off(permit, Duration::from_secs(seconds))));
    }
    let mut requests = requests.into_iter();
    let (_, first) = requests.next().unwrap();
    let first = first.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    // Once the service accepts one, the others need not wait any longer.
    answer(&first, 200);
    drop(first);
    for (_, request) in requests {
        let permit = request.await.unwrap();
        answer(&permit, 200);
    }
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

/// The service accepts plenty of other requests, for as long as the result
/// is kept.
fn accept_others(budget: &Arc<Budget>) -> tokio::task::JoinSet<()> {
    let mut others = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let budget = budget.clone();
        others.spawn(async move {
            loop {
                let other = budget.acquire().await;
                tokio::time::sleep(ROUND_TRIP).await;
                answer(&other, 200);
            }
        });
    }
    others
}

/// Refuse `request`, which was just refused, time and again, each time with a
/// backoff of five seconds. It takes the next slot twice, then rests longer each
/// time, and in the end waits its backoffs out.
async fn refuse_time_and_again(mut request: Permit) {
    let mut waits = Vec::new();
    for _ in 0..7 {
        let start = Instant::now();
        request = back_off(request, Duration::from_secs(5)).await.unwrap();
        waits.push(start.elapsed().as_secs_f64());
        tokio::time::sleep(ROUND_TRIP).await;
        answer(&request, 503);
    }
    for (wait, least) in waits.iter().zip([0.0, 0.0, 0.1, 0.5, 2.5, 5.0, 5.0]) {
        assert!((least..least + 0.2).contains(wait), "{waits:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_refused_time_and_again_waits_out_its_backoffs() {
    let budget = new_budget(None, None);
    budget.configure(8, 4096, false);
    let unlucky = budget.acquire().await;
    let _others = accept_others(&budget);
    tokio::time::sleep(ROUND_TRIP).await;
    answer(&unlucky, 503);
    refuse_time_and_again(unlucky).await;
}

#[tokio::test(start_paused = true)]
async fn early_turns_are_counted_while_most_requests_are_refused() {
    let budget = new_budget(None, None);
    budget.configure(8, 4096, false);
    let (other, request) = (budget.acquire().await, budget.acquire().await);
    answer(&request, 503);
    // The service accepts one, and then nothing for a while.
    answer(&other, 200);
    drop(other);
    refuse_time_and_again(request).await;
}

async fn accept_another(budget: &Arc<Budget>) {
    let other = budget.acquire().await;
    answer(&other, 200);
}

/// A request that went early so many times and is in flight again.
async fn refused_early(budget: &Arc<Budget>, times: usize) -> Permit {
    let request = budget.acquire().await;
    for _ in 0..times {
        answer(&request, 503);
        accept_another(budget).await;
        request.back_off(Duration::from_secs(5)).await;
    }
    request
}

#[tokio::test(start_paused = true)]
async fn a_request_is_judged_apart_once_it_was_refused_three_times() {
    let backoff = Duration::from_secs(5);
    for early in [true, false] {
        let budget = new_budget(None, None);
        budget.configure(8, 4096, false);
        let mut apart = Vec::new();
        for times in 1..5 {
            let request = budget.acquire().await;
            for _ in 0..times {
                answer(&request, 503);
                if early {
                    accept_another(&budget).await;
                }
                let start = Instant::now();
                request.back_off(backoff).await;
                assert_eq!(start.elapsed() < backoff, early);
            }
            apart.push(request.turn.place.lock().unwrap().apart.is_some());
            assert_eq!(budget.state.lock().unwrap().apart.is_idle(), times < 3);
        }
        assert_eq!(apart, [false, false, true, true]);
    }
}

/// So many requests that were refused time and again.
async fn often_refused(budget: &Arc<Budget>, count: usize) -> Vec<Permit> {
    let mut requests = Vec::new();
    for _ in 0..count {
        let request = budget.acquire().await;
        request.turn.place.lock().unwrap().refusals = apart::OFTEN;
        requests.push(request);
    }
    requests
}

/// The service goes on to refuse so many of them, for as long as the result is
/// kept. Each backs off for a second then. Counts how often they are sent.
async fn refuse_always(
    budget: &Arc<Budget>,
    count: usize,
) -> (tokio::task::JoinSet<()>, Arc<AtomicUsize>) {
    let sent = Arc::new(AtomicUsize::new(0));
    let mut requests = tokio::task::JoinSet::new();
    for request in often_refused(budget, count).await {
        let sent = sent.clone();
        requests.spawn(async move {
            loop {
                sent.fetch_add(1, Relaxed);
                tokio::time::sleep(ROUND_TRIP).await;
                answer(&request, 503);
                request.back_off(Duration::from_secs(1)).await;
            }
        });
    }
    (requests, sent)
}

/// While the service accepts nothing, nothing shows how many requests it would
/// take. These wait in line all the same, unless so many first tries are refused
/// that it looks like chance.
#[tokio::test(start_paused = true)]
async fn requests_refused_time_and_again_wait_in_line_during_an_outage() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let (_requests, sent) = refuse_always(&budget, 20).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    // They go together at first, and then about one each second.
    let sent = sent.load(Relaxed);
    assert!((40..100).contains(&sent), "{sent}");
}

/// What the service took of the last batch says nothing about the next one.
#[tokio::test(start_paused = true)]
async fn requests_refused_time_and_again_go_together_in_a_new_batch() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let (_requests, sent) = refuse_always(&budget, 20).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let before = sent.load(Relaxed);
    budget.configure(64, 4096, false);
    tokio::time::sleep(ROUND_TRIP).await;
    let went = sent.load(Relaxed) - before;
    assert!(went >= 15, "{went}");
}

#[tokio::test(start_paused = true)]
async fn others_go_early_while_requests_refused_time_and_again_wait_in_line() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let _others = accept_others(&budget);
    let (_requests, sent) = refuse_always(&budget, 20).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    for _ in 0..10 {
        let start = Instant::now();
        let request = budget.acquire().await;
        answer(&request, 503);
        request.back_off(Duration::from_secs(5)).await;
        assert!(start.elapsed().as_secs() < 1, "{:?}", start.elapsed());
        answer(&request, 200);
    }
    let sent = sent.load(Relaxed);
    assert!(sent < 60, "{sent}");
}

/// The lowest limit while the service refuses eight requests time and again and
/// accepts 64 others, which take two seconds. It takes 20 seconds to tell.
async fn lowest_limit_while_some_are_refused(retries: u32) -> usize {
    let budget = Arc::new(Budget::new(None, None).retries(retries));
    budget.configure(64, 4096, false);
    let (_requests, sent) = refuse_always(&budget, 8).await;
    let mut others = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let budget = budget.clone();
        others.spawn(async move {
            loop {
                let other = budget.acquire().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                answer(&other, 200);
            }
        });
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let (before, mut lowest) = (sent.load(Relaxed), usize::MAX);
    for _ in 20..100 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        lowest = lowest.min(budget.limit());
    }
    let refused = sent.load(Relaxed) - before;
    assert!(refused > 200 || lowest < 64, "{refused}");
    lowest
}
/// If the service refuses some requests time and again and accepts all others, that
/// says nothing about how many it takes. With few retries, requests that are refused
/// by chance may never be accepted, which looks the same.
#[tokio::test(start_paused = true)]
async fn requests_refused_time_and_again_do_not_lower_the_limit() {
    for (retries, lowers) in [(10, false), (4, false), (3, true)] {
        let lowest = lowest_limit_while_some_are_refused(retries).await;
        assert_eq!(lowest < 64, lowers, "{lowest} with {retries} retries");
    }
}

/// Refused requests go first. If none of them is accepted, a new one has a turn
/// after a while, which may show that the service accepts others. It may be out if
/// it refused 32 new ones in a row.
#[tokio::test(start_paused = true)]
async fn a_new_request_has_a_turn_after_a_while_without_progress() {
    for (refused, seconds) in [(20, 3), (32, 30)] {
        let budget = new_budget(None, None);
        let shared = Arc::new(tokio::sync::Semaphore::new(100));
        budget.share(shared.clone());
        budget.configure(64, 4096, false);
        let has_turn = |after| {
            let state = budget.state.lock().unwrap();
            state.starved(Instant::now() + Duration::from_secs(after))
        };
        let has_turn_after = |after| !has_turn(after - 1) && has_turn(after);
        let pass = |seconds| tokio::time::sleep(Duration::from_secs(seconds));
        let (unused, first) = (budget.acquire().await, budget.acquire().await);
        let mut requests = Vec::new();
        for _ in 0..refused {
            requests.push(budget.acquire().await);
        }
        requests.iter().for_each(|request| answer(request, 503));
        // The service still works on one. It is accepted then.
        assert!(!has_turn(seconds));
        pass(1).await;
        answer(&first, 200);
        drop(first);
        unused.unused();
        assert!(has_turn_after(seconds));
        // The next one waits for other budgets, and is refused then.
        let others = shared.acquire_many(100).await.unwrap();
        let waiting = tokio::spawn({
            let budget = budget.clone();
            async move { budget.acquire().await }
        });
        pass(1).await;
        drop(others);
        requests.push(waiting.await.unwrap());
        assert!(!has_turn(seconds));
        answer(requests.last().unwrap(), 503);
        assert!(has_turn_after(seconds));
        // One that is not sent after all leaves its turn to another. One that fails
        // does not.
        pass(1).await;
        budget.acquire().await.unused();
        assert!(has_turn_after(seconds - 1));
        let failed = budget.acquire().await;
        answer(&failed, 500);
        drop(failed);
        assert!(has_turn_after(seconds));
        // Without refused ones, new ones have every turn.
        requests.clear();
        assert!(!has_turn(seconds));
    }
}

/// However few retries there are, one that is accepted shows that the service is
/// back.
#[tokio::test(start_paused = true)]
async fn an_accepted_retry_ends_an_outage() {
    for retries in [1, 10] {
        let budget = Arc::new(Budget::new(None, None).retries(retries));
        budget.configure(64, 4096, false);
        let mut requests = Vec::new();
        for _ in 0..32 {
            requests.push(budget.acquire().await);
        }
        requests.iter().for_each(|request| answer(request, 503));
        assert!(budget.state.lock().unwrap().apart.out());
        let request = back_off(requests.remove(0), Duration::from_secs(1));
        let request = request.await.unwrap();
        answer(&request, 200);
        drop(request);
        assert!(!budget.state.lock().unwrap().apart.out());
    }
}

/// A request that is accepted now may have been sent when the service took more.
#[tokio::test(start_paused = true)]
async fn long_requests_do_not_show_that_others_are_refused_for_what_they_ask() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let mut long = Vec::new();
    for _ in 0..20 {
        long.push(budget.acquire().await);
    }
    let (_requests, sent) = refuse_always(&budget, 20).await;
    for request in long {
        tokio::time::sleep(Duration::from_secs(1)).await;
        answer(&request, 200);
    }
    let sent = sent.load(Relaxed);
    assert!(sent > 40, "{sent}");
    let kind = Default::default();
    assert!(!budget.state.lock().unwrap().apart.selective(kind));
}

/// Nor does a request that is refused for what it asks change the measurements.
#[tokio::test(start_paused = true)]
async fn refusals_by_a_selective_service_leave_the_measurements_alone() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    for _ in 0..20 {
        let (apart, kind) = (&mut budget.state.lock().unwrap().apart, Default::default());
        let again = apart.send(false);
        apart.another_try(kind, true, again);
        let first = apart.send(true);
        apart.first_try(kind, false, first);
    }
    let (_other, request) = (budget.acquire().await, budget.acquire().await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    answer(&request, 503);
    let state = budget.state.lock().unwrap();
    let control = state.control.as_ref().unwrap();
    assert!(state.pressure.is_none() && !control.policy.throttled);
    // Two requests were in flight for a second. The slot of one is free now.
    let window = &control.window;
    assert_eq!((state.limit, window.area, window.covered), (64, 2.0, 1.0));
}

/// Those in flight for long count as accepted, and others can go beside them.
#[tokio::test(start_paused = true)]
async fn requests_refused_time_and_again_do_not_wait_for_long_ones_to_end() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let requests = often_refused(&budget, 10).await;
    accept_another(&budget).await;
    let start = Instant::now();
    let mut waits = tokio::task::JoinSet::new();
    for request in requests {
        waits.spawn(async move {
            for _ in 0..2 {
                tokio::time::sleep(ROUND_TRIP).await;
                answer(&request, 503);
                request.back_off(Duration::from_secs(1)).await;
            }
            // From now on the service takes them all, each for a minute.
            let waited = start.elapsed();
            tokio::time::sleep(Duration::from_secs(60)).await;
            answer(&request, 200);
            waited
        });
    }
    let last = waits.join_all().await.into_iter().max().unwrap();
    assert!(last < Duration::from_secs(20), "{last:?}");
}

/// But they are in flight only once they have a place within a shared ceiling.
#[tokio::test(start_paused = true)]
async fn requests_refused_time_and_again_wait_for_a_shared_ceiling_as_well() {
    let shared = Arc::new(tokio::sync::Semaphore::new(8));
    let (budget, other) = (new_budget(None, Some(8)), new_budget(None, Some(8)));
    budget.share(shared.clone());
    other.share(shared.clone());
    let start = Instant::now();
    let mut requests = tokio::task::JoinSet::new();
    for request in often_refused(&budget, 6).await {
        requests.spawn(async move {
            // Refused together twice, they go one at a time.
            for _ in 0..2 {
                tokio::time::sleep(ROUND_TRIP).await;
                answer(&request, 503);
                request.back_off(Duration::from_secs(1)).await;
            }
            (start.elapsed().as_millis(), request)
        });
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut others = Vec::new();
    for _ in 0..8 {
        others.push(other.acquire().await);
    }
    // The clock looks every second.
    tokio::time::sleep_until(start + Duration::from_millis(4990)).await;
    drop(others);
    let (first, _request) = requests.join_next().await.unwrap().unwrap();
    assert_eq!(first, 4990);
    // Another follows once the first has been in flight for a second.
    let (second, _request) = requests.join_next().await.unwrap().unwrap();
    assert!((5990..7000).contains(&second), "{second}");
}

/// The limit can be back where it was long before a request has rested, and
/// even before it backs off. Nothing else is in flight then.
#[tokio::test(start_paused = true)]
async fn a_request_is_not_forgotten_once_the_service_accepts_all_others() {
    for late in [0, 3] {
        let budget = new_budget(None, None);
        budget.configure(2, 4096, false);
        let unlucky = refused_early(&budget, 4).await;
        answer(&unlucky, 503);
        let backs_off = async {
            tokio::time::sleep(Duration::from_secs(late)).await;
            let start = Instant::now();
            unlucky.back_off(Duration::from_secs(5)).await;
            start.elapsed()
        };
        let accepts_others = async {
            let start = Instant::now();
            while budget.state.lock().unwrap().pressure.is_some() {
                accept_another(&budget).await;
            }
            start.elapsed()
        };
        let (rested, back) = tokio::join!(backs_off, accepts_others);
        assert!(back < Duration::from_secs(1), "{back:?}");
        assert_eq!(rested.as_millis() / 100, 25, "{rested:?}");
    }
}

/// A request can rest behind one that has rested already, but waits for a slot.
#[tokio::test(start_paused = true)]
async fn a_rest_ends_on_time_behind_a_request_without_a_slot() {
    let ms = Duration::from_millis;
    let budget = new_budget(None, None);
    budget.configure(2, 4096, false);
    let (first, second) = (budget.acquire().await, budget.acquire().await);
    for request in [&first, &second] {
        let mut place = request.turn.place.lock().unwrap();
        (place.skipped, place.refusals) = (2, 2);
    }
    let start = Instant::now();
    answer(&first, 503);
    let first = back_off(first, ms(5000));
    tokio::time::sleep(ms(50)).await;
    answer(&second, 503);
    let second = back_off(second, ms(5000));
    tokio::task::yield_now().await;
    // The service refuses no more, and two others take the slots for a while.
    budget.configure(2, 4096, false);
    let others = (budget.acquire().await, budget.acquire().await);
    tokio::time::sleep(ms(60)).await;
    drop(others);
    let _first = first.await.unwrap();
    assert!(start.elapsed() < ms(120), "{:?}", start.elapsed());
    second.await.unwrap();
    assert!(start.elapsed() < ms(160), "{:?}", start.elapsed());
}

/// Until an early try ends, others may have to wait for it. The request can keep
/// its slot for much longer, for the rest of a download or while it backs off.
#[tokio::test(start_paused = true)]
async fn an_early_try_ends_with_its_answer() {
    for status in [Some(200), Some(500), None] {
        let budget = new_budget(None, None);
        budget.configure(2, 4096, false);
        let request = refused_early(&budget, 1).await;
        let early_and_active = || {
            let state = budget.state.lock().unwrap();
            (!state.early.is_idle(), state.active)
        };
        assert_eq!(early_and_active(), (true, 1));
        let answered = async { attempted(status, Duration::ZERO) };
        request.run(answered).await;
        assert_eq!(early_and_active(), (false, 1), "{status:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_long_request_after_a_break_counts_as_accepted_soon() {
    let budget = new_budget(None, None);
    budget.configure(4, 4096, false);
    let (refused, accepted) = (budget.acquire().await, budget.acquire().await);
    answer(&refused, 503);
    answer(&accepted, 200);
    drop((refused, accepted));
    assert_eq!(budget.limit(), 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let long = budget.acquire().await;
    let start = Instant::now();
    // Three quiet rounds show that one is fine, and try another.
    drop(budget.acquire().await);
    let waited = start.elapsed().as_secs_f64();
    assert!((1.0..4.0).contains(&waited), "{waited}");
    drop(long);
}

/// A request that waits for a place within a shared ceiling is not in flight.
#[tokio::test(start_paused = true)]
async fn waiting_for_a_shared_ceiling_does_not_count_as_accepted() {
    let shared = Arc::new(tokio::sync::Semaphore::new(1));
    let (a, b) = (new_budget(None, Some(2)), new_budget(None, Some(2)));
    a.share(shared.clone());
    b.share(shared.clone());
    let refused = a.acquire().await;
    let start = Instant::now();
    answer(&refused, 503);
    let long = b.acquire().await;
    let refused = back_off(refused, Duration::from_secs(1));
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(!refused.is_finished());
    let accepted = |budget: &Budget| {
        let state = budget.state.lock().unwrap();
        let pressure = state.pressure.as_ref();
        pressure.is_none_or(|p| p.accepting(start, 1, Instant::now()))
    };
    assert!(!accepted(&a));
    drop(long);
    let request = refused.await.unwrap();
    answer(&request, 200);
    drop(request);
    assert!(accepted(&a));
}

#[tokio::test(start_paused = true)]
async fn a_service_that_names_the_time_to_wait_is_obeyed() {
    let budget = new_budget(None, None);
    budget.configure(2, 4096, false);
    let (hinted, accepted) = (budget.acquire().await, budget.acquire().await);
    let start = Instant::now();
    let wait = Duration::from_secs(2);
    hinted.run(async { attempted(Some(503), wait) }).await;
    // The caller may not know how long the service asked to wait.
    let hinted = back_off(hinted, Duration::from_millis(50));
    answer(&accepted, 200);
    drop(accepted);
    // New requests go on meanwhile.
    for _ in 0..16 {
        let new = budget.acquire().await;
        answer(&new, 200);
        drop(new);
        settle().await;
    }
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(!hinted.is_finished());
    drop(hinted.await.unwrap());
    assert_eq!(start.elapsed(), wait);
}

#[tokio::test(start_paused = true)]
async fn requests_that_give_up_leave_the_line_and_their_slot() {
    let budget = new_budget(None, None);
    budget.configure(2, 4096, false);
    let (first, second) = (budget.acquire().await, budget.acquire().await);
    let accepted = second;
    answer(&first, 503);
    let refused = back_off(first, Duration::from_secs(9));
    let new: Vec<_> = (0..2)
        .map(|_| {
            let budget = budget.clone();
            tokio::spawn(async move { budget.acquire().await })
        })
        .collect();
    settle().await;
    // The copy of one object ends while its request waits, and that of
    // another while it waits for its first slot.
    refused.abort();
    let mut new = new.into_iter();
    new.next().unwrap().abort();
    settle().await;
    {
        let state = budget.state.lock().unwrap();
        assert_eq!((state.active, state.refused), (1, 0));
        assert!(state.due.is_empty() && state.early.is_idle());
    }
    answer(&accepted, 200);
    drop(accepted);
    drop(new.next().unwrap().await.unwrap());
    // A request that is out of retries does not wait at all.
    let last = budget.acquire().await;
    answer(&last, 503);
    drop(last);
    let state = budget.state.lock().unwrap();
    assert_eq!((state.active, state.refused), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn errors_other_than_refusals_keep_their_slot() {
    let budget = new_budget(None, None);
    budget.configure(4, 4096, false);
    let permit = budget.acquire().await;
    answer(&permit, 500);
    let start = Instant::now();
    permit.back_off(Duration::from_millis(100)).await;
    assert_eq!(start.elapsed(), Duration::from_millis(100));
    assert_eq!(budget.limit(), 4);
    assert_eq!(budget.state.lock().unwrap().active, 1);
}

/// Two services' clients share a ceiling. Refused requests of one would
/// otherwise hold all of it while they wait for a slot that a new request
/// of the same client holds, waiting for the ceiling.
#[tokio::test(start_paused = true)]
async fn refused_requests_leave_a_shared_ceiling_to_others() {
    let shared = Arc::new(tokio::sync::Semaphore::new(2));
    let (a, b) = (new_budget(None, Some(2)), new_budget(None, Some(2)));
    a.share(shared.clone());
    b.share(shared.clone());
    let refused: Vec<_> = [a.acquire().await, a.acquire().await]
        .into_iter()
        .map(|permit| {
            answer(&permit, 503);
            back_off(permit, Duration::from_secs(1))
        })
        .collect();
    settle().await;
    let others = [b.acquire().await, b.acquire().await];
    assert_eq!(shared.available_permits(), 0);
    tokio::time::advance(Duration::from_secs(2)).await;
    drop(others);
    for request in refused {
        let permit = request.await.unwrap();
        answer(&permit, 200);
    }
    assert_eq!(shared.available_permits(), 2);
}

/// Refuses requests by one kind of limit.
#[derive(Clone, Copy)]
enum Limit {
    None,
    AtOnce(usize),
    /// Per second, after a burst.
    Rate(f64, f64),
    /// All while there were more in the last second, refused ones included.
    Counted(f64),
    /// More than so many within so many seconds.
    Quota(usize, u64),
    /// At once, and then others from a time in seconds.
    AtOnceUntil(usize, f64, usize),
    /// One in so many, whatever the client does.
    OneIn(usize),
    /// One in so many, and so many at once.
    OneInAndAtOnce(usize, usize),
    /// One in so many, and one file until a time in seconds.
    OneInAndFile(usize, f64),
    /// So many at once of one file in so many. The others are free.
    Part(usize, usize),
    /// So many per second of one file in so many, after a burst.
    PartRate(usize, f64, f64),
    /// One file in so many until a time in seconds.
    PartUntil(usize, f64),
    /// One file in so many for good, and one in eight of those only after so
    /// many seconds from the fourth attempt on.
    PartNever(usize, u64),
    /// So many percent of the files for good, anywhere.
    ScatteredNever(usize),
    /// One file in so many for good, and everything from a time in seconds until
    /// another.
    PartAndDown(usize, f64, f64),
    /// One file in so many for good, and of the others more than so many per
    /// second, after a burst.
    PartAndRate(usize, f64, f64),
    /// Everything until a time in seconds.
    DownUntil(f64),
    /// Everything from a time in seconds until another, and so many at once.
    DownBetween(f64, f64, usize),
    /// At once, but others wait this many seconds before they are refused.
    Queue(usize, u64),
}
struct Limiter {
    limit: Limit,
    start: Instant,
    busy: usize,
    tokens: f64,
    last: Instant,
    seen: usize,
    recent: VecDeque<Instant>,
}
impl Limiter {
    fn new(limit: Limit) -> Arc<Mutex<Self>> {
        let start = Instant::now();
        Arc::new(Mutex::new(Self {
            limit,
            start,
            busy: 0,
            tokens: match limit {
                Limit::Rate(_, burst)
                | Limit::PartRate(_, _, burst)
                | Limit::PartAndRate(_, _, burst) => burst,
                _ => 0.0,
            },
            last: start,
            seen: 0,
            recent: VecDeque::new(),
        }))
    }
    fn accepts(&mut self, file: usize) -> bool {
        let now = Instant::now();
        self.seen += 1;
        match self.limit {
            Limit::None => true,
            Limit::AtOnce(most) => self.busy < most,
            Limit::PartRate(count, ..) if !file.is_multiple_of(count) => true,
            Limit::PartAndRate(count, ..) if file.is_multiple_of(count) => false,
            Limit::Rate(rate, burst)
            | Limit::PartRate(_, rate, burst)
            | Limit::PartAndRate(_, rate, burst) => {
                let passed = (now - self.last).as_secs_f64();
                self.last = now;
                self.tokens = (self.tokens + passed * rate).min(burst);
                let accepts = self.tokens >= 1.0;
                self.tokens -= f64::from(u8::from(accepts));
                accepts
            }
            Limit::Counted(most) => {
                self.recent.push_back(now);
                while self
                    .recent
                    .front()
                    .is_some_and(|at| *at + Duration::from_secs(1) < now)
                {
                    self.recent.pop_front();
                }
                self.recent.len() as f64 <= most
            }
            Limit::Quota(most, seconds) => {
                let period = Duration::from_secs(seconds);
                self.recent.retain(|at| *at + period > now);
                let accepts = self.recent.len() < most;
                if accepts {
                    self.recent.push_back(now);
                }
                accepts
            }
            Limit::AtOnceUntil(most, seconds, then) => {
                let before = (now - self.start).as_secs_f64() < seconds;
                self.busy < if before { most } else { then }
            }
            Limit::OneIn(count) => !self.seen.is_multiple_of(count),
            Limit::OneInAndAtOnce(count, most) => {
                !self.seen.is_multiple_of(count) && self.busy < most
            }
            Limit::OneInAndFile(count, seconds) => {
                let down = file == 1000 && (now - self.start).as_secs_f64() < seconds;
                !down && !self.seen.is_multiple_of(count)
            }
            Limit::Part(count, most) => !file.is_multiple_of(count) || self.busy < most,
            Limit::PartNever(count, _) => !file.is_multiple_of(count),
            Limit::ScatteredNever(percent) => {
                // Without a pattern, so that some of them follow each other.
                let mix = |x: u64| (x ^ (x >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                mix(mix(file as u64 + 1)) % 100 >= percent as u64
            }
            Limit::PartUntil(count, seconds) => {
                !file.is_multiple_of(count) || (now - self.start).as_secs_f64() >= seconds
            }
            Limit::PartAndDown(count, from, to) => {
                let time = (now - self.start).as_secs_f64();
                !file.is_multiple_of(count) && !(from..to).contains(&time)
            }
            Limit::DownUntil(seconds) => (now - self.start).as_secs_f64() >= seconds,
            Limit::DownBetween(from, to, most) => {
                let time = (now - self.start).as_secs_f64();
                !(from..to).contains(&time) && self.busy < most
            }
            Limit::Queue(most, _) => self.busy < most,
        }
    }
}
#[derive(Debug)]
struct Copied {
    /// When the last file was copied, and all but one in fifty.
    seconds: f64,
    most: f64,
    refused: usize,
    failed: usize,
    most_attempts: u32,
    /// How many files were copied after the time when the copy would have stopped,
    /// as if the service were down.
    lost: usize,
}
/// Copy `files` small files that take `took` each once accepted, starting at
/// `limit` requests, with the SDK's backoffs for up to ten retries.
async fn copy(files: usize, limit: usize, took: Duration, service: Limit) -> Copied {
    copy_varied(files, limit, took, 0.0, service).await
}
/// As `copy`, but each answer takes up to this share of `took` longer.
async fn copy_varied(
    files: usize,
    limit: usize,
    took: Duration,
    varied: f64,
    service: Limit,
) -> Copied {
    copy_from(&Limiter::new(service), files, limit, took, varied).await
}
/// As `copy_varied`, from a service that others may use as well.
async fn copy_from(
    limiter: &Arc<Mutex<Limiter>>,
    files: usize,
    limit: usize,
    took: Duration,
    varied: f64,
) -> Copied {
    copy_retrying(10, limiter, files, limit, took, varied).await
}
/// As `copy_from`, with each request sent again so often at most.
async fn copy_retrying(
    retries: u32,
    limiter: &Arc<Mutex<Limiter>>,
    files: usize,
    limit: usize,
    took: Duration,
    varied: f64,
) -> Copied {
    let budget = Arc::new(Budget::new(None, None).retries(retries));
    budget.configure(limit, 4096, true);
    let start = Instant::now();
    let service = limiter.lock().unwrap().limit;
    let outage = Arc::new(Outage::new(retries));
    let stops = tokio::spawn({
        let outage = outage.clone();
        async move {
            outage.stopped().await;
            start.elapsed().as_secs_f64()
        }
    });
    let mut tasks = tokio::task::JoinSet::new();
    for file in 0..files {
        let (budget, limiter, outage) = (budget.clone(), limiter.clone(), outage.clone());
        tasks.spawn(async move {
            let mut permit = budget.acquire().await;
            for attempt in 0..=retries {
                let counts = match service {
                    Limit::Part(count, _) => file.is_multiple_of(count),
                    _ => true,
                };
                let accepted = {
                    let mut limiter = limiter.lock().unwrap();
                    let accepted = limiter.accepts(file);
                    limiter.busy += usize::from(accepted && counts);
                    accepted
                };
                let refusal = match service {
                    Limit::Queue(_, seconds) => Duration::from_secs(seconds),
                    Limit::PartNever(count, seconds)
                        if attempt >= 3 && file.is_multiple_of(8 * count) =>
                    {
                        Duration::from_secs(seconds)
                    }
                    _ => ROUND_TRIP,
                };
                // As random as it needs to be, and the same in each run.
                let part = ((file * 7919 + attempt as usize * 104_729) % 1000) as f64 / 1000.0;
                let answer_after = if accepted { took } else { refusal };
                tokio::time::sleep(answer_after.mul_f64(1.0 + varied * part)).await;
                if accepted {
                    limiter.lock().unwrap().busy -= usize::from(counts);
                    answer(&permit, 200);
                    permit.completed(4096);
                    outage.responded();
                    return (attempt, true, start.elapsed().as_secs_f64());
                }
                answer(&permit, 503);
                outage.refused();
                if attempt < retries {
                    // As the SDK waits, or as `retry::delay` says.
                    let (first, least) = match service {
                        Limit::Quota(..) => (2, 0.5),
                        _ => (1, 0.0),
                    };
                    let most = f64::from(first << attempt).min(20.0);
                    let delay = most * (least + (1.0 - least) * part);
                    permit.back_off(Duration::from_secs_f64(delay)).await;
                }
            }
            outage.exhausted();
            (retries, false, start.elapsed().as_secs_f64())
        });
    }
    let (mut refused, mut failed, mut most_attempts) = (0, 0, 0);
    let (mut times, mut copies) = (Vec::new(), Vec::new());
    while let Some(result) = tasks.join_next().await {
        let (retries, copied, time) = result.unwrap();
        times.push(time);
        copies.extend(copied.then_some(time));
        refused += retries as usize + usize::from(!copied);
        failed += usize::from(!copied);
        most_attempts = most_attempts.max(retries + 1);
    }
    let seconds = start.elapsed().as_secs_f64();
    tokio::task::yield_now().await;
    let lost = match stops.is_finished() {
        true => {
            let stopped = stops.await.unwrap();
            copies.iter().filter(|time| **time > stopped).count()
        }
        false => 0,
    };
    let state = budget.state.lock().unwrap();
    assert_eq!((state.active, state.refused), (0, 0));
    times.sort_by(f64::total_cmp);
    let copied = Copied {
        seconds,
        most: times[files - 1 - files / 50],
        refused,
        failed,
        most_attempts,
        lost,
    };
    eprintln!("{files} files: {copied:?}");
    copied
}
const ROUND_TRIP: Duration = Duration::from_millis(25);

/// The backoffs of a few unlucky requests used to outlast the rest of the
/// copy several times over.
#[tokio::test(start_paused = true)]
async fn copies_take_about_as_long_as_the_services_limit_allows() {
    for (files, service, best) in [
        (100, Limit::AtOnce(32), 0.1),
        (512, Limit::AtOnce(32), 0.4),
        (4096, Limit::AtOnce(32), 3.2),
        (2048, Limit::AtOnce(8), 6.4),
        (100, Limit::AtOnce(1), 2.5),
        (4096, Limit::Rate(1200.0, 48.0), 3.4),
        (1000, Limit::Rate(100.0, 10.0), 9.9),
    ] {
        let copied = copy(files, 256, ROUND_TRIP, service).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.most < 1.25 * best + 0.3, "{copied:?}, best {best}");
        // An unlucky file may wait out a backoff of its own at the end.
        assert!(copied.seconds < 1.25 * best + 20.0, "{copied:?}");
        // The start sends 256 at once. After it, few are refused.
        assert!(copied.refused < 256 + files / 4, "{copied:?}");
    }
}

/// One request after another is more than this service accepts.
#[tokio::test(start_paused = true)]
async fn a_low_rate_is_met_with_a_pause_after_each_request() {
    let copied = copy(300, 256, ROUND_TRIP, Limit::Rate(10.0, 20.0)).await;
    assert_eq!(copied.failed, 0);
    // The best is 28 s.
    assert!(copied.most < 35.0, "{copied:?}");
    assert!(copied.seconds < 35.0 + 20.0, "{copied:?}");
    // The first 236 are refused at once.
    assert!(copied.refused < 236 + 300, "{copied:?}");
}

/// A limiter that counts refused requests too accepts nothing while too many
/// arrive. Trying to grow past it time and again would fail requests.
#[tokio::test(start_paused = true)]
async fn a_service_that_counts_refused_requests_is_not_pressed() {
    let copied = copy(12_000, 256, ROUND_TRIP, Limit::Counted(750.0)).await;
    assert_eq!(copied.failed, 0);
    // The best is 16 s. Finding the limit costs a second or so each time.
    assert!(copied.seconds < 30.0, "{copied:?}");
    assert!(copied.refused < 2000, "{copied:?}");
}

/// Refusals now and then, whatever the client does, once kept halving the
/// limit down to one request at a time.
#[tokio::test(start_paused = true)]
async fn scattered_refusals_do_not_slow_a_copy_down() {
    let healthy = copy(12_000, 256, ROUND_TRIP, Limit::None).await;
    for count in [100, 50, 20] {
        let copied = copy(12_000, 256, ROUND_TRIP, Limit::OneIn(count)).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.seconds < 3.0 * healthy.seconds, "{copied:?}");
    }
    // So do as many refusals as acceptances, from 32 requests at a time.
    for count in [3, 2] {
        let copied = copy(12_000, 32, ROUND_TRIP, Limit::OneIn(count)).await;
        let best = 12_000.0 / 32.0 * 0.025 * count as f64 / (count - 1) as f64;
        assert!(copied.most < 2.0 * best, "{copied:?}, best {best}");
    }
}

/// Large parts take long to be accepted, while refusals come at once. That made
/// each refusal by chance look as if the service took no more than what was in
/// flight.
#[tokio::test(start_paused = true)]
async fn long_requests_outlast_scattered_refusals() {
    let took = Duration::from_secs(2);
    // The best is 34 s.
    for (count, most) in [(50, 40.0), (20, 42.0), (10, 48.0), (5, 55.0), (3, 70.0)] {
        let copied = copy_varied(1000, 64, took, 0.2, Limit::OneIn(count)).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.seconds < most, "{copied:?}");
    }
    // The first requests show a limit before any of them is accepted.
    for count in [50, 20, 10] {
        let service = Limit::OneInAndAtOnce(count, 100);
        let copied = copy_varied(1500, 256, took, 0.2, service).await;
        assert_eq!(copied.failed, 0);
        // The best is 33 s.
        assert!(copied.seconds < 50.0, "{copied:?}");
        assert!(copied.refused < 156 + 1500 / 4, "{copied:?}");
    }
}

/// While old requests end, the service may refuse all new ones, but these are
/// few beside those still in flight.
#[tokio::test(start_paused = true)]
async fn long_requests_keep_their_retries_when_the_service_takes_fewer() {
    for (took, files, most, then) in [(60, 400, 100, 40), (30, 400, 100, 25), (10, 1000, 200, 60)] {
        let service = Limit::AtOnceUntil(most, took as f64 + 10.0, then);
        let copied = copy_varied(files, 256, Duration::from_secs(took), 0.2, service).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.most_attempts <= 8, "{copied:?}");
    }
}

/// Refusals of the first requests may arrive only after others went again.
/// About half of them do not look like chance for long.
#[tokio::test(start_paused = true)]
async fn long_requests_keep_their_retries_when_the_first_refusals_are_late() {
    let service = Limit::Queue(130, 1);
    let copied = copy_varied(768, 256, Duration::from_secs(60), 0.2, service).await;
    assert_eq!(copied.failed, 0);
    assert!(copied.most_attempts <= 8, "{copied:?}");
}

/// A try of one more request is refused beside many others that are accepted.
/// It has failed nevertheless.
#[tokio::test(start_paused = true)]
async fn long_requests_do_not_press_a_full_service() {
    for (took, files, most, refused) in [
        (5, 2000, 100, 60),
        // A hundred others end each second.
        (2, 8000, 200, 200),
        (10, 1000, 40, 100),
        (20, 60, 2, 100),
        // The next in line is tried again and again while one takes 20 s.
        (20, 60, 1, 450),
    ] {
        let service = Limit::AtOnce(most);
        let copied = copy_varied(files, 64, Duration::from_secs(took), 0.2, service).await;
        assert_eq!(copied.failed, 0);
        // On average, a request takes a tenth longer than `took`.
        let best = 1.1 * (files / most) as f64 * took as f64;
        assert!(copied.seconds < 1.05 * best + 25.0, "{copied:?}, {best}");
        assert!(copied.refused < refused, "{copied:?}");
    }
}

/// Each refusal by chance costs a slot at first, of few there. It was accepted
/// before, unlike those that the tries of more add.
#[tokio::test(start_paused = true)]
async fn few_long_requests_outlast_scattered_refusals() {
    for count in [50, 20, 10] {
        let service = Limit::OneInAndAtOnce(count, 8);
        let copied = copy_varied(320, 64, Duration::from_secs(5), 0.2, service).await;
        assert_eq!(copied.failed, 0);
        // The best is 220 s.
        assert!(copied.seconds < 250.0, "{copied:?}");
    }
}

/// A copy that sends all its requests at once loses no time by waiting for a
/// slot if a few are refused by chance.
#[tokio::test(start_paused = true)]
async fn short_copies_of_long_requests_end_after_the_backoffs_of_a_few() {
    for (count, most) in [(20, 6.5), (5, 7.5)] {
        let took = Duration::from_secs(5);
        let copied = copy_varied(64, 64, took, 0.2, Limit::OneIn(count)).await;
        assert_eq!(copied.failed, 0);
        // The last one may have been refused several times.
        assert!(copied.most < most, "{copied:?}");
    }
}

/// One copy may fill a service that a later one uses as well. If it filled each
/// slot again at once, the later one would never find any.
#[tokio::test(start_paused = true)]
async fn a_later_copy_finds_slots_beside_one_that_fills_the_service() {
    for (files, took, most) in [
        (1500, 0.3, 4),
        (300, 2.0, 16),
        (300, 5.0, 16),
        (300, 10.0, 32),
    ] {
        let service = Limiter::new(Limit::AtOnce(most));
        let copy = |files| copy_from(&service, files, 64, Duration::from_secs_f64(took), 0.2);
        let later = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            copy(files + 10).await
        };
        let (first, later) = tokio::join!(copy(files), later);
        assert_eq!((first.failed, later.failed), (0, 0));
    }
}

/// A service may limit some requests, such as those for some of the keys, while
/// it accepts all others. Those others say nothing about the room for the ones
/// it refused.
#[tokio::test(start_paused = true)]
async fn files_with_a_limit_of_their_own_are_copied_about_as_fast_as_it_allows() {
    for (count, most) in [(8, 6), (4, 8), (2, 16)] {
        let mut late = 0;
        for files in (4000..4200).step_by(20) {
            // In lockstep, the same requests would lose time and again.
            let copied = copy_varied(files, 256, ROUND_TRIP, 0.1, Limit::Part(count, most)).await;
            assert_eq!(copied.failed, 0);
            let best = (files / count / most) as f64 * ROUND_TRIP.as_secs_f64();
            late += usize::from(copied.seconds > best + 4.0);
            assert!(copied.seconds < best + 20.0, "{copied:?}, best {best}");
        }
        // The last file can be refused just as the limit is back where it was,
        // and wait a backoff out.
        assert!(late <= 1, "{late} of 10 copies ended late");
    }
}

/// Such files wait for each other, for much longer than their backoffs last in
/// a large copy.
#[tokio::test(start_paused = true)]
async fn files_with_a_limit_of_their_own_keep_their_retries() {
    for (files, took, count, most) in [
        (960, 2.0, 8, 1),
        (1920, 2.0, 4, 8),
        (24_000, 0.3, 8, 4),
        (24_000, 0.1, 8, 1),
    ] {
        let took = Duration::from_secs_f64(took);
        let copied = copy_varied(files, 64, took, 0.2, Limit::Part(count, most)).await;
        assert_eq!(copied.failed, 0, "{copied:?}");
        let best = (files / count / most) as f64 * 1.1 * took.as_secs_f64();
        assert!(copied.seconds < 1.3 * best, "{copied:?}, best {best}");
    }
}

/// A service may also take so many of them per second.
#[tokio::test(start_paused = true)]
async fn files_that_share_a_rate_keep_their_retries() {
    for (files, took, count, rate, burst) in [
        (8000, 0.05, 8, 4.0, 1.0),
        (4000, 0.2, 8, 4.0, 4.0),
        (4000, 0.05, 4, 10.0, 2.0),
        (24_000, 0.025, 8, 30.0, 30.0),
        (24_000, 0.2, 8, 30.0, 30.0),
    ] {
        let limit = Limit::PartRate(count, rate, burst);
        let took = Duration::from_secs_f64(took);
        let copied = copy_varied(files, 64, took, 0.2, limit).await;
        assert_eq!(copied.failed, 0, "{copied:?}");
        let best = (files / count) as f64 / rate;
        // Where nothing is saved up, time between two of them is lost.
        assert!(copied.seconds < 2.0 * best, "{copied:?}, best {best}");
    }
}

/// A copy that cannot succeed has to end, however late some refusals are.
#[tokio::test(start_paused = true)]
async fn files_refused_for_good_do_not_hold_a_copy_up() {
    for late in [0, 2, 5, 20, 70] {
        let took = Duration::from_millis(500);
        let copied = copy(3200, 64, took, Limit::PartNever(8, late)).await;
        assert_eq!(copied.failed, 400);
        // Eight late refusals each, two minutes, and the backoffs.
        let most = 8.0 * late as f64 + 120.0 + 100.0;
        assert!(copied.seconds < most, "{copied:?}, {late} s late");
    }
}

/// Each of them is refused up to eleven times. If requests take long, few others
/// are accepted in between.
#[tokio::test(start_paused = true)]
async fn files_refused_for_good_do_not_hold_long_requests_up() {
    for (files, limit, count) in [(3200, 64, 8), (400, 8, 8), (800, 16, 16), (1600, 32, 4)] {
        let took = Duration::from_secs(2);
        let copied = copy(files, limit, took, Limit::PartNever(count, 0)).await;
        assert_eq!((copied.failed, copied.lost), (files / count, 0));
        // The others take up to 100 s, and these about as long to give up. If they
        // lowered the limit, the copy would take at least 270 s, or up to an hour.
        assert!(copied.seconds < 240.0, "{copied:?}");
    }
}

/// If a large part of the service is down, the files that it refuses are anywhere,
/// and many of them follow each other.
#[tokio::test(start_paused = true)]
async fn many_files_refused_for_good_do_not_hold_a_copy_up_either() {
    for percent in [33, 50, 67] {
        let took = Duration::from_secs(2);
        let copied = copy(2400, 64, took, Limit::ScatteredNever(percent)).await;
        let refused = copied.failed * 100 / 2400;
        assert!(
            refused.abs_diff(percent) < 3 && copied.lost == 0,
            "{copied:?}"
        );
        assert!(copied.seconds < 400.0, "{copied:?}");
    }
}

/// The limit also falls if the service is down for a moment or takes only so many
/// requests per second. Then new files have a turn although these wait.
#[tokio::test(start_paused = true)]
async fn files_refused_for_good_leave_others_a_turn() {
    for (files, took, service) in [
        (3200, 2.0, Limit::PartAndDown(8, 25.0, 30.0)),
        (3200, 2.0, Limit::PartAndDown(4, 25.0, 30.0)),
        (6000, 0.05, Limit::PartAndRate(8, 100.0, 20.0)),
        (6000, 0.05, Limit::PartAndRate(4, 100.0, 20.0)),
    ] {
        let copied = copy(files, 64, Duration::from_secs_f64(took), service).await;
        let (Limit::PartAndDown(count, ..) | Limit::PartAndRate(count, ..)) = service else {
            unreachable!()
        };
        assert_eq!((copied.failed, copied.lost), (files / count, 0));
    }
}

/// Few requests notice when the service accepts such files again, and the
/// others then follow at once.
#[tokio::test(start_paused = true)]
async fn files_refused_for_a_while_follow_soon_after_that() {
    for count in [8, 100] {
        let copied = copy(800, 256, ROUND_TRIP, Limit::PartUntil(count, 15.0)).await;
        assert_eq!(copied.failed, 0);
        assert!((15.0..19.0).contains(&copied.seconds), "{copied:?}");
    }
}

/// While requests that were refused by chance are accepted when they go early,
/// one that is refused for another reason keeps some of its retries for later.
#[tokio::test(start_paused = true)]
async fn a_file_refused_for_a_while_does_not_run_out_of_retries() {
    for count in [5, 10] {
        let copied = copy(24_000, 256, ROUND_TRIP, Limit::OneInAndFile(count, 10.0)).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.seconds < 45.0, "{copied:?}");
    }
}

/// A service may take most of a small batch at once. The requests it refuses
/// follow together, however long each takes.
#[tokio::test(start_paused = true)]
async fn the_rest_of_a_batch_follows_at_once() {
    for (took, most) in [(0.5, 1.7), (5.0, 14.0)] {
        let copied = copy(250, 256, Duration::from_secs_f64(took), Limit::AtOnce(200)).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.seconds < most, "{copied:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn copies_outlast_an_outage_and_give_up_on_a_lasting_one() {
    for files in [1, 5, 2000] {
        let copied = copy(files, 256, ROUND_TRIP, Limit::DownUntil(0.5)).await;
        assert_eq!(copied.failed, 0);
        assert!(copied.seconds < 3.0, "{copied:?}");
        assert!(copied.most_attempts <= 5, "{copied:?}");
    }
    // Ten retries take 65 s on average on their own.
    let copied = copy(64, 256, ROUND_TRIP, Limit::DownUntil(f64::MAX)).await;
    assert_eq!((copied.failed, copied.most_attempts), (64, 11));
    assert!((60.0..140.0).contains(&copied.seconds), "{copied:?}");
}

/// Requests that wait for a limit of their own do so only while the service
/// accepts some of them.
#[tokio::test(start_paused = true)]
async fn slow_requests_give_up_on_a_lasting_outage_as_soon() {
    // The outage begins while the first 64 are being accepted.
    for (took, down, end) in [(5, 5.5, 145.5), (60, 66.0, 300.0)] {
        let service = Limit::AtOnceUntil(usize::MAX, down, 0);
        let copied = copy_varied(128, 64, Duration::from_secs(took), 0.2, service).await;
        assert!((10..64).contains(&copied.failed), "{copied:?}");
        assert!(copied.seconds < end, "{copied:?}");
    }
}

/// Answers to requests that take long say nothing for a long time. After an
/// outage, requests not refused soon count as accepted.
#[tokio::test(start_paused = true)]
async fn long_requests_do_not_hold_the_limit_down_after_an_outage() {
    let long = Duration::from_secs(60);
    let copied = copy(64, 64, long, Limit::DownUntil(0.5)).await;
    assert_eq!(copied.failed, 0);
    // One after another, or doubling once per minute, would take far longer.
    assert!(copied.seconds < 60.0 + 20.0, "{copied:?}");
}

/// A service may refuse everything for a moment, from the start or later. Then
/// the copy is soon as fast as it was.
#[tokio::test(start_paused = true)]
async fn a_short_outage_costs_little_more_than_its_own_time() {
    const ALL: usize = usize::MAX;
    for (files, limit, took, (from, to, most), end) in [
        (4096, 4096, 0.34, (0.0, 0.7, ALL), 5.0),
        (4096, 4096, 2.0, (0.0, 0.7, ALL), 10.0),
        (4096, 512, 0.34, (0.0, 3.0, ALL), 14.0),
        (12_000, 512, 0.34, (1.5, 4.5, ALL), 21.0),
        (12_000, 512, 0.34, (1.5, 9.5, ALL), 28.0),
        // It takes no more than that at once anyway.
        (12_000, 512, 0.34, (3.0, 6.0, 300), 35.0),
        (3000, 64, 0.34, (1.5, 4.5, ALL), 28.0),
    ] {
        let took = Duration::from_secs_f64(took);
        let service = Limit::DownBetween(from, to, most);
        let copied = copy_varied(files, limit, took, 1.0, service).await;
        assert_eq!(copied.failed, 0, "{copied:?}");
        // On average, a request takes half as long again as `took`.
        assert!(copied.most < end, "{copied:?}, {end}");
    }
}

/// If it was a quota that was used up, many requests are refused again when the
/// limit goes back soon. With few retries, a copy cannot afford that.
#[tokio::test(start_paused = true)]
async fn with_few_retries_the_limit_does_not_go_back_soon() {
    for (retries, soon) in [(3, false), (4, true)] {
        let service = Limiter::new(Limit::DownUntil(0.7));
        let took = Duration::from_millis(340);
        let copied = copy_retrying(retries, &service, 4096, 4096, took, 1.0).await;
        assert_eq!(copied.failed, 0, "{copied:?}");
        assert_eq!(copied.most < 5.0, soon, "{retries} {copied:?}");
    }
}

/// A service that takes a few requests per second refuses most of them, too, and
/// is not out. Its answers may take longer than a refusal.
#[tokio::test(start_paused = true)]
async fn a_low_rate_costs_no_file_its_retries() {
    for (rate, took) in [(1.0, 0.34), (2.0, 0.34), (2.0, 0.7), (1.0, 2.0)] {
        let files = (100.0 * rate) as usize;
        let took = Duration::from_secs_f64(took);
        let copied = copy_varied(files, 512, took, 0.2, Limit::Rate(rate, 1.0)).await;
        assert_eq!(copied.failed, 0, "{rate} {took:?} {copied:?}");
        assert!(
            copied.refused < 4 * files + 100,
            "{rate} {took:?} {copied:?}"
        );
    }
}

/// A quota for each minute looks like an outage once it is used up. Requests
/// that wait for its end have few retries left then. If others came first, they
/// would run out of them in the next minute.
#[tokio::test(start_paused = true)]
async fn a_quota_for_each_minute_costs_no_file_its_retries() {
    for (files, limit, quota) in [(3000, 256, 1000), (1500, 64, 300)] {
        let took = Duration::from_millis(340);
        let copied = copy_varied(files, limit, took, 1.0, Limit::Quota(quota, 60)).await;
        assert_eq!(copied.failed, 0, "{quota} {copied:?}");
    }
}

/// Nor must they flood a service that keeps requests in a queue and refuses
/// them only after a while.
#[tokio::test(start_paused = true)]
async fn long_requests_are_not_lost_to_late_refusals() {
    let copied = copy(100, 32, Duration::from_secs(5), Limit::Queue(4, 10)).await;
    assert_eq!(copied.failed, 0);
    // The best is 125 s.
    assert!(copied.seconds < 150.0, "{copied:?}");
    assert!(copied.refused < 100, "{copied:?}");
}

/// A second refusal ends such a request, so it does not go early even after
/// others were accepted.
#[tokio::test(start_paused = true)]
async fn a_last_attempt_waits_out_its_backoff() {
    for (retries, before) in [
        (1, &[503][..]),
        (2, &[500, 503]),
        (2, &[503, 503]),
        // An answer that broke off.
        (2, &[200, 503]),
    ] {
        let budget = Arc::new(Budget::new(None, None).retries(retries));
        budget.configure(4, 64, false);
        let request = budget.acquire().await;
        for status in before {
            if request.turn.place.lock().unwrap().accepted {
                request.back_off(Duration::ZERO).await;
            }
            answer(&request, *status);
        }
        let start = Instant::now();
        let request = back_off(request, Duration::from_secs(1));
        for _ in 0..8 {
            let other = budget.acquire().await;
            answer(&other, 200);
            drop(other);
            settle().await;
        }
        assert!(!request.is_finished());
        drop(request.await.unwrap());
        assert!(start.elapsed() >= Duration::from_secs(1));
    }
}

/// Nor does the time it waited, once it has a place there.
#[tokio::test(start_paused = true)]
async fn time_spent_waiting_for_a_shared_ceiling_does_not_count_as_accepted() {
    let shared = Arc::new(tokio::sync::Semaphore::new(2));
    let (a, b) = (new_budget(None, Some(2)), new_budget(None, Some(2)));
    a.share(shared.clone());
    b.share(shared.clone());
    let request = a.acquire().await;
    let start = Instant::now();
    answer(&request, 503);
    let others = [b.acquire().await, b.acquire().await];
    let request = back_off(request, Duration::from_secs(1));
    // The clock looks every second, so just before that both places are free.
    tokio::time::sleep(Duration::from_millis(3990)).await;
    drop(others);
    let request = request.await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(4));
    tokio::time::sleep(Duration::from_millis(30)).await;
    answer(&request, 503);
    // Nothing was accepted, so its own backoff counts.
    let start = Instant::now();
    drop(back_off(request, Duration::from_secs(3)).await.unwrap());
    assert_eq!(start.elapsed(), Duration::from_secs(3));
}

/// A free place there takes no time. Short requests that come and go do not
/// keep the long ones beside them from counting as accepted.
#[tokio::test(start_paused = true)]
async fn a_free_place_in_a_shared_ceiling_does_not_restart_the_quiet_time() {
    let budget = new_budget(None, Some(8));
    budget.share(Arc::new(tokio::sync::Semaphore::new(8)));
    let mut long = Vec::new();
    for _ in 0..8 {
        long.push(budget.acquire().await);
    }
    answer(&long[0], 503);
    long.drain(..2);
    assert_eq!(budget.limit(), 7);
    for _ in 0..6 {
        let short = budget.acquire().await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        answer(&short, 200);
    }
    assert_eq!(budget.limit(), 8);
}

/// A slot that was given back unused does not count as accepted.
#[tokio::test(start_paused = true)]
async fn an_unused_slot_does_not_count_as_accepted() {
    let budget = new_budget(None, None);
    let (request, other) = (budget.acquire().await, budget.acquire().await);
    answer(&request, 503);
    let start = Instant::now();
    let request = back_off(request, Duration::from_secs(3));
    settle().await;
    other.unused();
    drop(request.await.unwrap());
    assert_eq!(start.elapsed(), Duration::from_secs(3));
}

/// However early a request went again, and whatever fails it last, it gives up
/// no sooner than it would have alone.
#[tokio::test(start_paused = true)]
async fn a_last_attempt_makes_up_for_the_time_saved() {
    let seconds = Duration::from_secs;
    for (last, asked, expected) in [(503, 0, 20.0), (503, 8, 23.0), (500, 0, 20.0)] {
        let budget = Arc::new(Budget::new(None, None).retries(4));
        budget.configure(8, 4096, false);
        let mut request = budget.acquire().await;
        let _others = accept_others(&budget);
        let start = Instant::now();
        for _ in 0..3 {
            tokio::time::sleep(ROUND_TRIP).await;
            answer(&request, 503);
            request = back_off(request, seconds(5)).await.unwrap();
        }
        assert!(start.elapsed() < seconds(1));
        // As the SDK does it.
        let failure = async {
            attempted(Some(last), seconds(asked));
            super::back_off(seconds(5)).await;
        };
        request.run(failure).await;
        let waited = start.elapsed().as_secs_f64();
        assert!((expected..expected + 1.0).contains(&waited), "{waited}");
    }
}

/// From several threads at once, requests are refused, fail, succeed or give
/// up at any time, and new batches begin. No slot is lost or used twice, and
/// nobody waits forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slots_survive_whatever_happens_to_their_requests() {
    let ms = Duration::from_millis;
    for seed in 0..8 {
        let mut random = crate::dst::SplitMix64(seed);
        let ceiling = 1 + random.below(10) as usize;
        let places = 1 + random.below(ceiling as u64) as usize;
        let shared = Arc::new(tokio::sync::Semaphore::new(places));
        let budget = new_budget(None, Some(ceiling));
        let mut most = ceiling;
        if seed % 2 == 0 {
            budget.share(shared.clone());
            most = places;
        }
        budget.configure(ceiling, ceiling, false);
        let in_use = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for task in 0..24 {
            let (budget, in_use) = (budget.clone(), in_use.clone());
            let mut random = crate::dst::SplitMix64(seed << 32 | task);
            tasks.spawn(async move {
                for _ in 0..16 {
                    if random.below(100) == 0 {
                        budget.configure(ceiling, ceiling, random.below(2) == 0);
                    }
                    let patience = ms(random.below(20));
                    let Ok(mut permit) = tokio::time::timeout(patience, budget.acquire()).await
                    else {
                        continue;
                    };
                    loop {
                        assert!(in_use.fetch_add(1, Relaxed) < most);
                        tokio::time::sleep(ms(random.below(2))).await;
                        in_use.fetch_sub(1, Relaxed);
                        match random.below(8) {
                            0..=3 => answer(&permit, 503),
                            4 => answer(&permit, 500),
                            // It timed out, or the connection broke.
                            5 => permit.run(async { attempted(None, ms(0)) }).await,
                            _ => {
                                answer(&permit, 200);
                                permit.completed(4096);
                                break;
                            }
                        }
                        let turn = permit.back_off(ms(random.below(5)));
                        let patience = ms(random.below(15));
                        if tokio::time::timeout(patience, turn).await.is_err() {
                            // As when a cancelled copy cleans up.
                            permit.run(tokio::task::yield_now()).await;
                            break;
                        }
                    }
                }
            });
        }
        let all = async {
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(60), all)
            .await
            .expect("a request waits forever");
        let state = budget.state.lock().unwrap();
        assert_eq!((state.active, state.refused), (0, 0));
        assert!(state.due.is_empty() && state.early.is_idle());
        assert_eq!(shared.available_permits(), places);
    }
}

/// While the service refuses requests, new ones wake each other, even if that
/// ends before all of them have.
#[tokio::test(start_paused = true)]
async fn new_requests_wake_each_other_once_there_is_room() {
    let budget = new_budget(None, None);
    budget.configure(8, 8, false);
    let refused = budget.acquire().await;
    answer(&refused, 503);
    drop(refused);
    // One after another is refused, so there is a pause.
    let mut new: Vec<_> = (0..8)
        .map(|_| {
            let budget = budget.clone();
            tokio::spawn(async move { budget.acquire().await })
        })
        .collect();
    settle().await;
    assert!(new.iter().all(|request| !request.is_finished()));
    // Someone gives up while waiting for its slot.
    new.pop().unwrap().abort();
    budget.configure(4, 8, false);
    settle().await;
    budget.configure(8, 8, false);
    for request in new {
        drop(request.await.unwrap());
    }
    let state = budget.state.lock().unwrap();
    assert_eq!((state.active, state.refused), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn growth_wakes_every_waiting_request_it_admits() {
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    let admitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut held: Vec<_> = (0..32).map(|_| poll_permit(&budget, &mut cx)).collect();
    let (release, released) = tokio::sync::watch::channel(false);
    let waiters: Vec<_> = (0..64)
        .map(|_| {
            let (budget, admitted) = (budget.clone(), admitted.clone());
            let mut released = released.clone();
            tokio::spawn(async move {
                let _permit = budget.acquire().await;
                admitted.fetch_add(1, Relaxed);
                let _ = released.wait_for(|released| *released).await;
            })
        })
        .collect();
    tokio::task::yield_now().await;
    assert_eq!(admitted.load(Relaxed), 0);
    tokio::time::advance(Duration::from_millis(300)).await;
    // Without yielding, so that only growth can wake the waiters beyond
    // the 32 freed slots.
    held.clear();
    assert_eq!(budget.limit(), 64);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(admitted.load(Relaxed), 64);
    assert_eq!(budget.state.lock().unwrap().active, 64);
    release.send_replace(true);
    for waiter in waiters {
        waiter.await.unwrap();
    }
    drop(held);
    assert_eq!(budget.state.lock().unwrap().active, 0);
}

#[test]
fn releasing_one_slot_wakes_only_one_queued_request() {
    struct Wakes(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }
    let wakes = Arc::new(Wakes(std::sync::atomic::AtomicUsize::new(0)));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let budget = new_budget(Some(1), None);
    let held = poll_permit(&budget, &mut cx);
    let mut waiting: Vec<_> = (0..64).map(|_| Box::pin(budget.acquire())).collect();
    for request in &mut waiting {
        assert!(request.as_mut().poll(&mut cx).is_pending());
    }
    drop(held);
    assert_eq!(wakes.0.load(Relaxed), 1);
}

#[test]
fn cancelled_notified_request_passes_the_free_slot_to_another_waiter() {
    let budget = new_budget(Some(1), None);
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let held = poll_permit(&budget, &mut cx);
    let mut cancelled = Box::pin(budget.acquire());
    let mut next = Box::pin(budget.acquire());
    assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    assert!(next.as_mut().poll(&mut cx).is_pending());
    drop(held);
    drop(cancelled);
    let std::task::Poll::Ready(held) = next.as_mut().poll(&mut cx) else {
        panic!("cancelled waiter stranded the free slot");
    };
    assert_eq!(budget.state.lock().unwrap().active, 1);
    drop(held);
    assert_eq!(budget.state.lock().unwrap().active, 0);
}

/// A simulated storage service for closed-loop runs under paused time.
#[derive(Clone, Copy)]
struct Service {
    /// The time to a response when nothing queues.
    rtt: Duration,
    bytes: u64,
    /// Bytes per second one request moves, and the path in total, shared
    /// by the requests in flight.
    per_request: Option<f64>,
    bandwidth: Option<f64>,
    /// More requests in flight than this are asked to slow down, and are
    /// answered after a retry.
    throttle_above: Option<usize>,
}
impl Service {
    fn far_small_objects() -> Self {
        Self {
            rtt: Duration::from_millis(100),
            bytes: 4096,
            per_request: None,
            bandwidth: None,
            throttle_above: None,
        }
    }
    /// Answer `permit`'s request while `active()` requests are in flight, in
    /// slices so that the path's bandwidth is shared as their number changes.
    async fn respond(&self, permit: &Permit, active: impl Fn() -> usize) {
        while self.throttle_above.is_some_and(|above| active() > above) {
            answer(permit, 503);
            permit.back_off(2 * self.rtt).await;
        }
        tokio::time::sleep(self.rtt).await;
        answer(permit, 200);
        const SLICES: u32 = 8;
        for _ in 0..SLICES {
            let rate = match (self.per_request, self.bandwidth) {
                (Some(each), Some(total)) => each.min(total / active() as f64),
                (Some(each), None) => each,
                (None, Some(total)) => total / active() as f64,
                (None, None) => return,
            };
            let slice = self.bytes as f64 / f64::from(SLICES);
            tokio::time::sleep(Duration::from_secs_f64(slice / rate)).await;
        }
    }
}

struct Run {
    /// The limit every 10 ms.
    limits: Vec<usize>,
    /// Bytes completed every 10 ms.
    bytes: Vec<u64>,
    /// The most requests in flight seen.
    peak: usize,
}
impl Run {
    fn at(&self, seconds: f64) -> usize {
        self.limits[(seconds * 100.0) as usize]
    }
    fn between(&self, from: f64, to: f64) -> &[usize] {
        &self.limits[(from * 100.0) as usize..(to * 100.0) as usize]
    }
    fn rate(&self, from: f64, to: f64) -> f64 {
        let bytes: u64 = self.bytes[(from * 100.0) as usize..(to * 100.0) as usize]
            .iter()
            .sum();
        bytes as f64 / (to - from)
    }
}

/// Run `demand` requests at once against `service` for `seconds`, each
/// sending its next request when the last one finishes. `change` replaces
/// the service at the given time.
async fn simulate(
    budget: &Arc<Budget>,
    service: Service,
    demand: usize,
    seconds: u64,
    change: Option<(f64, Service)>,
) -> Run {
    let service = Arc::new(Mutex::new(service));
    let done = Arc::new(AtomicU64::new(0));
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..demand {
        let (budget, service, done) = (budget.clone(), service.clone(), done.clone());
        tasks.spawn(async move {
            while Instant::now() < end {
                let mut permit = budget.acquire().await;
                let service = *service.lock().unwrap();
                service
                    .respond(&permit, || budget.state.lock().unwrap().active)
                    .await;
                permit.completed(service.bytes);
                done.fetch_add(service.bytes, Relaxed);
                drop(permit);
            }
        });
    }
    let start = Instant::now();
    let mut run = Run {
        limits: Vec::new(),
        bytes: Vec::new(),
        peak: 0,
    };
    let mut last = 0;
    let mut ticks = tokio::time::interval(Duration::from_millis(10));
    while Instant::now() < end {
        ticks.tick().await;
        if let Some((at, next)) = change {
            if start.elapsed().as_secs_f64() >= at {
                *service.lock().unwrap() = next;
            }
        }
        let state = budget.state.lock().unwrap();
        run.peak = run.peak.max(state.active);
        run.limits.push(state.limit);
        drop(state);
        let total = done.load(Relaxed);
        run.bytes.push(total - last);
        last = total;
    }
    while tasks.join_next().await.is_some() {}
    let mut changes = Vec::new();
    for (tick, pair) in run.limits.windows(2).enumerate() {
        if pair[0] != pair[1] {
            changes.push(format!("{:.2}s:{}", (tick + 1) as f64 / 100.0, pair[1]));
        }
    }
    eprintln!("TRACE {}", changes.join(" "));
    run
}

#[tokio::test(start_paused = true)]
async fn far_small_objects_ramp_up_smoothly_from_a_small_start() {
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    let run = simulate(&budget, Service::far_small_objects(), 8192, 6, None).await;
    // No jump of more than a doubling, and never past the ceiling.
    for pair in run.limits.windows(2) {
        assert!(pair[1] <= pair[0] * 2, "{pair:?}");
    }
    assert!(run.peak <= 4096);
    // It starts small rather than with thousands of requests in flight
    assert_eq!(run.at(0.0), INITIAL_REQUESTS);
    assert!(run.at(0.5) <= 128, "{}", run.at(0.5));
    // and still reaches the ceiling within a few seconds at 100 ms.
    assert_eq!(run.at(4.0), 4096);
}

#[tokio::test(start_paused = true)]
async fn many_callbacks_grow_quickly_then_probe_above_a_thousand_requests() {
    let budget = new_budget(None, None);
    budget.configure_callbacks(4096, None);
    let run = simulate(&budget, Service::far_small_objects(), 8192, 12, None).await;
    assert_eq!(run.at(0.0), OBJECT_PARTS);
    assert!(run.limits.windows(2).any(|p| p == [512, 1024]));
    for pair in run.limits.windows(2).filter(|p| p[0] >= 1024) {
        assert!(pair[1] <= pair[0] + pair[0] / 8, "{pair:?}");
    }
    assert_eq!(run.at(11.9), 4096);
    let capped = new_budget(None, Some(40));
    capped.configure_callbacks(4096, None);
    assert_eq!((capped.limit(), capped.capacity()), (40, 40));
    let fixed = new_budget(Some(3), None);
    fixed.configure_callbacks(4096, None);
    assert_eq!((fixed.limit(), fixed.capacity()), (3, 3));
}

async fn opening_callbacks(
    budget: &Arc<Budget>,
    round: u64,
    elapsed: u64,
    small: usize,
    retry: bool,
) {
    let ms = Duration::from_millis;
    let mut batch = Vec::new();
    for _ in 0..budget.limit() {
        batch.push(budget.acquire().await);
    }
    tokio::time::advance(ms(elapsed)).await;
    for (i, mut request) in batch.into_iter().enumerate() {
        request
            .run(async {
                sends("PUT");
                assert!(!callback_retry());
                if i < small {
                    short_callback(None);
                    if retry {
                        sends("PUT");
                        assert!(callback_retry());
                    }
                    // Even a transport reporting another HTTP/2 connection
                    // on a retry cannot give the batch a fast start.
                    if i < 8 {
                        short_callback(Some(ms(round)));
                    }
                }
            })
            .await;
        answer(&request, 200);
        request.completed(if i < small { 4096 } else { 15 * 1024 });
        drop(request);
        if i == 0 {
            assert!(budget.limit() <= OBJECT_PARTS);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_busy_batch_of_short_callbacks_to_a_distant_http2_service_can_jump() {
    for (round, elapsed, small, retry, ceiling, helper, expected) in [
        (150, 450, 64, false, 4096, None, 1024),
        (150, 450, 64, false, 300, None, 300),
        (150, 450, 64, false, 17, None, 17),
        (150, 450, 64, false, 4096, Some(500), 128),
        (1, 3, 64, false, 4096, None, 64),
        (150, 800, 64, false, 4096, None, 128),
        (150, 450, 9, false, 4096, None, 128),
        (150, 450, 64, true, 4096, None, 128),
    ] {
        let budget = new_budget(None, Some(ceiling));
        budget.configure_callbacks(4096, helper);
        opening_callbacks(&budget, round, elapsed, small, retry).await;
        assert_eq!(
            budget.limit(),
            expected,
            "{round} {elapsed} {small} {retry} {ceiling} {helper:?}"
        );
        assert_eq!(budget.room(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_callback_jump_to_the_ceiling_is_undone_when_the_service_just_queues() {
    let budget = new_budget(None, Some(300));
    budget.configure_callbacks(4096, None);
    opening_callbacks(&budget, 150, 450, 64, false).await;
    assert_eq!(budget.limit(), 300);
    // 300 requests take as long as five batches of 64. No 429 or 503.
    for _ in 0..2 {
        callback_wave(&budget, Duration::from_millis(2250)).await;
    }
    assert_eq!(budget.limit(), OBJECT_PARTS);
}

async fn callback_wave(budget: &Arc<Budget>, elapsed: Duration) {
    let mut reads = Vec::new();
    for _ in 0..budget.limit() {
        reads.push(budget.acquire().await);
    }
    tokio::time::advance(elapsed).await;
    for mut read in reads {
        answer(&read, 200);
        read.completed(4096);
    }
}

#[tokio::test(start_paused = true)]
async fn prompt_replies_do_not_overrun_a_helper_when_the_service_slows() {
    // At 150 ms to the helper, the first downloads can finish before
    // its independent controller admits more than 64 at once. Skipping
    // straight to 256 on the client then times out the last requests.
    let client = new_budget(None, None);
    let helper = new_budget(None, Some(493));
    client.configure_callbacks(320, Some(493));
    let (initial, gradual) = small_object_requests(false);
    helper.configure(initial, 493, gradual);
    let one_way = Duration::from_millis(75);
    futures_util::future::join_all((0..320).map(|id| {
        let client = &client;
        let helper = &helper;
        async move {
            let mut request = client.acquire().await;
            let start = Instant::now();
            tokio::time::sleep(one_way).await;
            let mut slot = helper.acquire().await;
            if id >= 64 {
                tokio::time::sleep(Duration::from_secs(22)).await;
            }
            answer(&slot, 200);
            slot.completed(4096);
            drop(slot);
            tokio::time::sleep(one_way).await;
            assert!(start.elapsed() < crate::s3::client::HEADER_TIMEOUT);
            answer(&request, 200);
            request.completed(4096);
        }
    }))
    .await;
}

#[tokio::test(start_paused = true)]
async fn slow_helper_queues_hold_growth_only_until_responses_speed_up() {
    let fast = Duration::from_millis(150);
    let slow = Duration::from_secs(8);
    // The helper initially admits at most 64 provider requests even
    // with hundreds of free sockets. Start with the same ordinary batch
    // everywhere. Slow replies can still fill spare connections.
    for (helper, after_slow) in [
        (Some(4), 64),
        (Some(17), 64),
        (Some(93), 93),
        (Some(237), 128),
        (None, 128),
    ] {
        let budget = new_budget(None, None);
        budget.configure_callbacks(4096, helper);
        assert_eq!((budget.limit(), budget.capacity()), (64, 4096));
        callback_wave(&budget, slow).await;
        assert_eq!(budget.limit(), after_slow, "{helper:?}");
        callback_wave(&budget, fast).await;
        assert_eq!(budget.limit(), after_slow * 2, "{helper:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_gradual_start_grows_by_eighths_and_still_reaches_the_ceiling() {
    let budget = new_budget(None, None);
    budget.configure(256, 4096, true);
    let run = simulate(&budget, Service::far_small_objects(), 8192, 12, None).await;
    assert_eq!(run.at(0.0), 256);
    for pair in run.limits.windows(2) {
        assert!(pair[1] <= pair[0] + pair[0] / 8, "{pair:?}");
    }
    assert_eq!(run.at(11.9), 4096);
}

#[tokio::test(start_paused = true)]
async fn requests_stop_growing_where_the_path_saturates() {
    // Each request moves 50 MiB/s, the path 2 GiB/s: about 41 requests
    // fill it, and more only queue.
    let mib = 1024.0 * 1024.0;
    let service = Service {
        rtt: Duration::from_millis(2),
        bytes: 8 << 20,
        per_request: Some(50.0 * mib),
        bandwidth: Some(2048.0 * mib),
        throttle_above: None,
    };
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 256, false);
    let run = simulate(&budget, service, 512, 20, None).await;
    // The limit overshoots by at most one doubling, then keeps within a
    // few steps of what the path needs, as it probes for changes,
    assert!(run.peak <= 64, "{}", run.peak);
    let settled = run.between(5.0, 20.0);
    assert!(
        settled.iter().all(|limit| (32..=56).contains(limit)),
        "{settled:?}"
    );
    // without giving up throughput.
    assert!(
        run.rate(5.0, 20.0) >= 0.95 * 2048.0 * mib,
        "{}",
        run.rate(5.0, 20.0) / mib
    );
}

#[tokio::test(start_paused = true)]
async fn gradual_steps_follow_more_bandwidth_on_a_long_round_trip() {
    let mib = (1 << 20) as f64;
    let service = Service {
        rtt: Duration::from_millis(80),
        bytes: 2 << 20,
        bandwidth: Some(128.0 * mib),
        ..Service::far_small_objects()
    };
    let faster = Service {
        bandwidth: Some(512.0 * mib),
        ..service
    };
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 256, false);
    let run = simulate(&budget, service, 256, 60, Some((20.0, faster))).await;
    // Each extra request saves only a little waiting once the path is busy.
    // Keep enough in flight to use most of the path, even as it speeds up.
    for (from, to, capacity) in [(10.0, 20.0, 128.0), (40.0, 60.0, 512.0)] {
        let rate = run.rate(from, to) / mib;
        assert!(rate >= 0.75 * capacity, "{from}..{to}: {rate} MiB/s");
    }
}

#[tokio::test(start_paused = true)]
async fn throttling_backs_off_and_growth_resumes_once_it_stops() {
    let unthrottled = Service {
        rtt: Duration::from_millis(50),
        ..Service::far_small_objects()
    };
    let throttled = Service {
        throttle_above: Some(100),
        ..unthrottled
    };
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    let run = simulate(&budget, throttled, 8192, 14, Some((7.0, unthrottled))).await;
    // The service lets 100 requests through. The limit settles there and
    // tries for more now and then.
    let throttling = run.between(1.0, 7.0);
    assert!(
        throttling.iter().all(|limit| *limit <= 101 + 101 / 8),
        "{throttling:?}"
    );
    let average = throttling.iter().sum::<usize>() / throttling.len();
    assert!((95..=110).contains(&average), "{average}");
    // Without throttling, growth resumes: by an eighth at a time, no
    // longer doubling.
    let after = run.between(7.0, 14.0);
    for pair in after.windows(2) {
        assert!(pair[1] <= pair[0] + pair[0] / 8 + 1, "{pair:?}");
    }
    assert!(run.at(13.9) >= 400, "{}", run.at(13.9));
}

#[tokio::test(start_paused = true)]
async fn a_slower_service_does_not_starve_the_copy() {
    // Responses take four times as long from 5 s: nothing this copy did.
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 1024, false);
    let fast = Service {
        rtt: Duration::from_millis(20),
        ..Service::far_small_objects()
    };
    let slow = Service {
        rtt: Duration::from_millis(80),
        ..fast
    };
    let run = simulate(&budget, fast, 2048, 10, Some((5.0, slow))).await;
    assert_eq!(run.at(4.9), 1024);
    // At most one halving before the next window shows that fewer requests
    // do not shorten the time,
    assert!(run.between(5.0, 10.0).iter().all(|limit| *limit >= 512));
    // and the limit returns to the ceiling.
    assert_eq!(run.at(9.9), 1024);
}

fn new_tuning(tigris: bool, upload: bool) -> Tuning {
    Tuning {
        control: Arc::default(),
        tigris,
        upload,
        requests: new_budget(None, None),
        completions: Peers::new(0),
        reads: crate::s3::read_recovery::Recovery::default(),
        retained_upload_files: Default::default(),
        upload_buffer_bytes: 1,
        relay_room: false,
        upload_buffers: Arc::new(tokio::sync::Semaphore::new(1)),
        object_parts: AtomicUsize::new(OBJECT_PARTS),
        upload_part: AtomicU64::new(UPLOAD_PART),
        download_part: AtomicU64::new(DOWNLOAD_PART),
    }
}

#[test]
fn a_few_objects_share_the_request_ceiling_and_their_room() {
    let tuning = new_tuning(false, true);
    let parts = |objects, room| {
        tuning.usual_parts();
        tuning.share(objects, || room);
        tuning.object_parts()
    };
    tuning.configure(OBJECT_PARTS, 256, false);
    assert_eq!(parts(1, usize::MAX), 256);
    assert_eq!(parts(2, usize::MAX), 128);
    assert_eq!(parts(3, usize::MAX), 85);
    // The room is for all of them together, but little memory or few open
    // files never leave an object less than the usual parts.
    assert_eq!(parts(1, 170), 170);
    assert_eq!(parts(2, 170), 85);
    assert_eq!(parts(3, 170), OBJECT_PARTS);
    assert_eq!(parts(1, 0), OBJECT_PARTS);
    // Enough objects fill the limit by themselves, without looking at room.
    for objects in [4, 32] {
        tuning.usual_parts();
        tuning.share(objects, || unreachable!());
        assert_eq!(tuning.object_parts(), OBJECT_PARTS);
    }
    assert!(part_room() <= 256);
}

#[test]
fn parts_divide_a_batch_evenly_among_the_requests_it_starts_with() {
    const MIB: u64 = 1 << 20;
    let tuning = new_tuning(false, true);
    let parts = |objects, bytes, slots| {
        tuning.divide(objects, bytes, slots);
        (tuning.upload_part() / MIB, tuning.download_part() / MIB)
    };
    tuning.configure(OBJECT_PARTS, 256, false);
    for (mib, expected) in [
        (0, (5, 4)),
        (100, (5, 4)),
        (320, (5, 5)),
        (400, (7, 7)),
        (512, (8, 8)),
        // 65 parts of the usual size would take as long as 128.
        (520, (9, 5)),
        (1024, (16, 8)),
        (1040, (9, 8)),
        (2048, (16, 8)),
        // The limit has moved before a third round.
        (2064, (16, 8)),
        (1 << 20, (16, 8)),
    ] {
        assert_eq!(parts(1, mib * MIB, 256), expected, "{mib} MiB");
    }
    assert_eq!(parts(1, u64::MAX, 256), (16, 8));
    // Several objects fill one round, but not a second.
    assert_eq!(parts(3, 300 * MIB, 192), (5, 5));
    assert_eq!(parts(3, 520 * MIB, 192), (9, 8));
    assert_eq!(parts(3, 1040 * MIB, 192), (16, 8));
    // Fewer parts at once, or a lower request limit, make larger ones, and
    // more requests smaller ones.
    assert_eq!(parts(1, 100 * MIB, 4), (13, 8));
    assert_eq!(parts(1, 100 * MIB, 0), (16, 8));
    tuning.configure(OBJECT_PARTS, 4, false);
    assert_eq!(parts(1, 100 * MIB, 256), (13, 8));
    tuning.configure(128, 256, false);
    assert_eq!(parts(1, 1024 * MIB, 256), (8, 8));

    // A record's size is taken only if an automatic upload may use it, and
    // it leaves more than one part: a single request has no upload to resume.
    for (part, size, usable) in [
        (4, 100, false),
        (5, 100, true),
        (16, 100, true),
        (17, 100, false),
        (16, 17, true),
        (16, 16, false),
        (5, 50_000, true),
        (5, 50_001, false),
    ] {
        assert_eq!(automatic_upload_part(part * MIB, size * MIB), usable);
    }
}

#[tokio::test(start_paused = true)]
async fn a_window_starts_again_after_a_time_without_requests() {
    let budget = new_budget(None, None);
    budget.configure(32, 4096, false);
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    // One request checks a destination, and then a file is hashed.
    let check = poll_permit(&budget, &mut cx);
    tokio::time::advance(Duration::from_millis(10)).await;
    drop(check);
    tokio::time::advance(Duration::from_secs(10)).await;
    // The first requests for its parts fill the limit, and are enough to
    // show it: ten idle seconds in their window would hide them.
    let mut held: Vec<_> = (0..32).map(|_| poll_permit(&budget, &mut cx)).collect();
    tokio::time::advance(Duration::from_millis(100)).await;
    held.drain(..31);
    assert_eq!(budget.limit(), 32);
    held.clear();
    assert_eq!(budget.limit(), 64);

    // One request at a time leaves an instant between them. Only a real
    // pause starts the window again, or the limit could never leave one.
    budget.configure(1, 4096, false);
    for _ in 0..MIN_COMPLETIONS {
        assert_eq!(budget.limit(), 1);
        let request = poll_permit(&budget, &mut cx);
        tokio::time::advance(Duration::from_millis(10)).await;
        drop(request);
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    assert_eq!(budget.limit(), 2);

    // Even with a real pause after each, a low limit adds up its requests.
    for limit in [1, 2, 4] {
        budget.configure(limit, 4096, false);
        for _ in 0..MIN_COMPLETIONS.div_ceil(limit) {
            assert_eq!(budget.limit(), limit);
            let wave: Vec<_> = (0..limit).map(|_| poll_permit(&budget, &mut cx)).collect();
            tokio::time::advance(Duration::from_millis(500)).await;
            drop(wave);
            tokio::time::advance(SAMPLE).await;
        }
        assert_eq!(budget.limit(), 2 * limit);
    }
}

#[test]
fn a_lone_cold_response_keeps_the_wide_start_until_a_warm_one_arrives() {
    let tuning = new_tuning(false, true);
    assert!(!tuning.far() && !tuning.local());
    // One listing page on a 90 ms endpoint: only the cold response exists.
    tuning.control.observe_first(Duration::from_millis(270));
    assert_eq!(tuning.control_latency(), Some(Duration::from_millis(270)));
    assert!(tuning.far());
    // A 10 ms endpoint whose cold response crossed the threshold starts
    // as a near one once a warm response shows the real distance.
    tuning.control.observe(Duration::from_millis(10));
    assert_eq!(tuning.control_latency(), Some(Duration::from_millis(10)));
    assert!(!tuning.far() && !tuning.local());
    tuning.control.observe(Duration::from_micros(500));
    assert!(tuning.local());
    // Tigris uploads keep the usual start however far the endpoint is.
    let tigris = new_tuning(true, true);
    tigris.control.observe(Duration::from_millis(90));
    assert!(!tigris.far());
    let download = new_tuning(true, false);
    download.control.observe(Duration::from_millis(90));
    assert!(download.far());
}

#[tokio::test(start_paused = true)]
async fn a_fixed_request_count_ignores_refusals() {
    let budget = new_budget(Some(6), None);
    let permit = budget.acquire().await;
    answer(&permit, 503);
    assert_eq!(budget.limit(), 6);
    // Its requests keep their slots while they back off.
    let backing_off = back_off(permit, Duration::from_secs(1));
    settle().await;
    assert_eq!(budget.state.lock().unwrap().active, 1);
    let start = Instant::now();
    drop(backing_off.await.unwrap());
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

#[test]
fn small_object_budget_leaves_room_for_existing_descriptors() {
    assert_eq!(small_capacity(1024, 900, 1024), 15);
    assert_eq!(small_capacity(64, 10, 1024), 0);
    assert_eq!(small_capacity(8192, 8, 1024), 2030);
    assert_eq!(small_capacity(524288, 8, 1024), 4096);
}
#[test]
fn small_object_budget_bounds_payload_memory_and_empty_objects() {
    assert_eq!(small_capacity(524288, 8, 1024 * 1024), 256);
    assert_eq!(small_capacity(524288, 8, 0), 4096);
    assert_eq!(small_capacity(524288, 8, 64 * 1024), 4096);
    assert_eq!(small_capacity(524288, 8, 512 * 1024), 512);
}

#[tokio::test(start_paused = true)]
async fn a_few_slow_requests_cannot_hold_back_the_next_decision() {
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut old: Vec<_> = (0..32).map(|_| poll_permit(&budget, &mut cx)).collect();
    budget.set_limit(64);
    // All but eight of the requests admitted before the change finish, and
    // the new ones keep finishing every 10 ms.
    tokio::time::advance(Duration::from_millis(10)).await;
    old.truncate(8);
    let mut new: Vec<_> = (0..56).map(|_| poll_permit(&budget, &mut cx)).collect();
    let cycle = |new: &mut Vec<Permit>, cx: &mut Context<'_>| {
        new.drain(..);
        new.extend((0..56).map(|_| poll_permit(&budget, cx)));
    };
    // The stragglers might yet finish, so no window starts,
    for _ in 0..15 {
        tokio::time::advance(Duration::from_millis(10)).await;
        cycle(&mut new, &mut cx);
    }
    assert_eq!(budget.limit(), 64);
    assert!(budget
        .state
        .lock()
        .unwrap()
        .control
        .as_ref()
        .unwrap()
        .window
        .start
        .is_none());
    // but after several windows' time they no longer hold it back.
    for _ in 0..20 {
        tokio::time::advance(Duration::from_millis(10)).await;
        cycle(&mut new, &mut cx);
    }
    assert_eq!(budget.limit(), 128);
    drop((old, new));
}

/// Half the request slots hang, while requests in the other half keep
/// finishing. A request may take hours, so the hung ones are never known
/// to have stalled, but they must not hold every later decision back.
#[tokio::test(start_paused = true)]
async fn hung_requests_cannot_freeze_the_limit() {
    hung_requests_after(None).await;
}

/// However slow the batch's responses have been, a window waits at most
/// `UNCOVERED_WAIT` for the requests in flight to account for its time.
#[tokio::test(start_paused = true)]
async fn slow_responses_do_not_lengthen_the_wait_for_hung_requests() {
    hung_requests_after(Some(Duration::from_secs(115))).await;
}

/// `hung_requests_cannot_freeze_the_limit`, after one request of the batch
/// took `slow` to finish.
async fn hung_requests_after(slow: Option<Duration>) {
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 4096, false);
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    if let Some(slow) = slow {
        let permit = poll_permit(&budget, &mut cx);
        tokio::time::advance(slow).await;
        drop(permit);
        // The next windows start afresh, within the same batch.
        budget.set_limit(INITIAL_REQUESTS);
    }
    let hung: Vec<_> = (0..16).map(|_| poll_permit(&budget, &mut cx)).collect();
    let mut running: Vec<_> = (0..16).map(|_| poll_permit(&budget, &mut cx)).collect();
    let mut limits = vec![];
    for _ in 0..400 {
        tokio::time::advance(Duration::from_millis(100)).await;
        let n = running.len();
        for permit in &mut running {
            permit.completed(64 << 10);
        }
        running.clear();
        running.extend((0..n).map(|_| poll_permit(&budget, &mut cx)));
        // New requests take what growth frees, and finish as the others do.
        loop {
            let state = budget.state.lock().unwrap();
            let free = state.active < state.limit;
            drop(state);
            if !free {
                break;
            }
            running.push(poll_permit(&budget, &mut cx));
        }
        limits.push(budget.limit());
    }
    // The finished requests' times never account for 70% of the time in
    // flight while the hung half still counts: they might be long transfers.
    assert_eq!(limits[250], INITIAL_REQUESTS);
    // After `UNCOVERED_WAIT` the window ends anyway, at the rate the others
    // carry, and the limit grows.
    assert!(limits[350] > INITIAL_REQUESTS, "{limits:?}");
    drop(hung);
}

/// A long transfer admitted before a change finishes just after the next
/// window opens, beside quick checks, while the other transfers admitted
/// with it are still in flight. Its ten seconds alone exceed the window's
/// request-seconds, but only its last moments were spent in the window, so
/// the window still does not describe the transfers.
#[tokio::test(start_paused = true)]
async fn a_transfer_from_before_a_window_covers_only_its_time_within_it() {
    let budget = new_budget(None, None);
    budget.configure(64, 4096, false);
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut carried = poll_permit(&budget, &mut cx);
    let transfers: Vec<_> = (0..63).map(|_| poll_permit(&budget, &mut cx)).collect();
    // A measured step up, judged by the window after these drain or have
    // taken a few windows' time.
    budget.set_limit(72);
    tokio::time::advance(Duration::from_millis(9950)).await;
    let mut checks: Vec<_> = (0..4).map(|_| poll_permit(&budget, &mut cx)).collect();
    let cycle = |checks: &mut Vec<Permit>, cx: &mut Context<'_>| {
        checks.clear();
        checks.extend((0..4).map(|_| poll_permit(&budget, cx)));
    };
    for _ in 0..50 {
        tokio::time::advance(Duration::from_millis(1)).await;
        cycle(&mut checks, &mut cx);
    }
    carried.completed(256 << 20);
    drop(carried);
    for _ in 0..10 {
        tokio::time::advance(Duration::from_millis(1)).await;
        cycle(&mut checks, &mut cx);
    }
    // Had the transfer's whole response time counted, the window would
    // have ended with nearly the whole limit in flight, and doubled it.
    assert_eq!(budget.limit(), 72);
    let state = budget.state.lock().unwrap();
    let window = &state.control.as_ref().unwrap().window;
    assert!(window.completed > 200, "{}", window.completed);
    assert!(window.covered < COVERED * window.area);
    drop(state);
    drop((transfers, checks));
}

#[test]
fn limit_changes_reach_admission_in_order() {
    let budget = new_budget(None, None);
    let limits = budget.subscribe();
    let done = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (budget, done) = (&budget, &done);
            scope.spawn(move || {
                for step in 0..20_000 {
                    budget.set_limit(1 + (thread * 7 + step) % 5);
                }
                done.fetch_add(1, Relaxed);
            });
        }
        // Whenever the limit can be read, admission already follows it: a
        // change published after the lock is released could be overtaken
        // by a later one and leave its stale value behind.
        while done.load(Relaxed) < 4 {
            let state = budget.state.lock().unwrap();
            assert_eq!(*limits.borrow(), state.limit);
        }
    });
}

/// Quick checks of objects that need no transfer, beside transfers that
/// each take seconds, all within the one limit. Most windows end before
/// any transfer finishes; the checks' short response times must not stand
/// for the transfers still in flight.
#[tokio::test(start_paused = true)]
async fn quick_checks_beside_long_transfers_do_not_drive_growth() {
    let mib = 1024.0 * 1024.0;
    // Each transfer moves 50 MiB/s, the path 2 GiB/s: about 41 transfers
    // fill it.
    let transfer = Service {
        rtt: Duration::from_millis(2),
        bytes: 256 << 20,
        per_request: Some(50.0 * mib),
        bandwidth: Some(2048.0 * mib),
        throttle_above: None,
    };
    let check = Service {
        rtt: Duration::from_millis(2),
        bytes: 0,
        per_request: None,
        bandwidth: None,
        throttle_above: None,
    };
    let budget = new_budget(None, None);
    budget.configure(INITIAL_REQUESTS, 256, false);
    let transfers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let done = Arc::new(AtomicU64::new(0));
    let end = Instant::now() + Duration::from_secs(60);
    let mut tasks = tokio::task::JoinSet::new();
    for task in 0..512 {
        let (budget, transfers, done) = (budget.clone(), transfers.clone(), done.clone());
        // A few tasks check objects one after another.
        let service = if task < 4 { check } else { transfer };
        tasks.spawn(async move {
            while Instant::now() < end {
                let mut permit = budget.acquire().await;
                if service.bytes > 0 {
                    transfers.fetch_add(1, Relaxed);
                }
                service.respond(&permit, || transfers.load(Relaxed)).await;
                if service.bytes > 0 {
                    transfers.fetch_sub(1, Relaxed);
                }
                permit.completed(service.bytes);
                done.fetch_add(service.bytes, Relaxed);
                drop(permit);
            }
        });
    }
    let mut limits = Vec::new();
    let mut peak = 0;
    let mut ticks = tokio::time::interval(Duration::from_millis(10));
    let mut bytes_after_20s = 0;
    while Instant::now() < end {
        ticks.tick().await;
        let state = budget.state.lock().unwrap();
        peak = peak.max(state.limit);
        limits.push(state.limit);
        drop(state);
        if limits.len() == 2000 {
            bytes_after_20s = done.load(Relaxed);
        }
    }
    let rate = (done.load(Relaxed) - bytes_after_20s) as f64 / 40.0;
    while tasks.join_next().await.is_some() {}
    let mut changes = Vec::new();
    for (tick, pair) in limits.windows(2).enumerate() {
        if pair[0] != pair[1] {
            changes.push(format!("{:.2}s:{}", (tick + 1) as f64 / 100.0, pair[1]));
        }
    }
    eprintln!("TRACE {} rate {:.0} MiB/s", changes.join(" "), rate / mib);
    // More transfers than the path needs only queue on it.
    let settled = &limits[2000..];
    assert!(settled.iter().all(|limit| *limit <= 128), "{settled:?}");
    assert!(peak < 256, "{peak}");
    assert!(rate >= 0.8 * 2048.0 * mib, "{}", rate / mib);
}

/// Budgets that share a ceiling admit no more requests together than it
/// allows, each still within its own limit.
#[tokio::test]
async fn budgets_sharing_a_ceiling_stay_within_it_together() {
    let shared = Arc::new(tokio::sync::Semaphore::new(3));
    let (a, b) = (
        Arc::new(Budget::new(Some(2), None)),
        Arc::new(Budget::new(Some(2), None)),
    );
    a.share(shared.clone());
    b.share(shared.clone());
    let first = [a.acquire().await, a.acquire().await, b.acquire().await];
    assert_eq!(shared.available_permits(), 0);
    let waiting = tokio::spawn({
        let b = b.clone();
        async move { b.acquire().await }
    });
    tokio::task::yield_now().await;
    assert!(
        !waiting.is_finished(),
        "a fourth request waits for the shared ceiling"
    );
    drop(first);
    let fourth = waiting.await.unwrap();
    assert_eq!(shared.available_permits(), 2);
    drop(fourth);
    assert_eq!(shared.available_permits(), 3);
}
