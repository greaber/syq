use super::*;
use futures_util::FutureExt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

const MIB: u64 = 1 << 20;

/// A copy with `left` bytes to move, 20 ms from the service.
struct Fixture {
    budget: Arc<Budget>,
    left: Arc<AtomicU64>,
    files: Arc<AtomicU64>,
    requests: Vec<Request>,
}
struct Request {
    permit: Permit,
    attempt: Attempt,
    /// Bytes per second.
    speed: u64,
}
impl Fixture {
    fn new(limit: usize, left: u64) -> Self {
        Self::with(Budget::new(None, None), limit, left)
    }
    fn with(budget: Budget, limit: usize, left: u64) -> Self {
        let budget = Arc::new(budget);
        budget.configure(limit, 256, false);
        let control = ControlSamples::default();
        control.observe(Duration::from_millis(20));
        let left = Arc::new(AtomicU64::new(left));
        let files = Arc::new(AtomicU64::new(1));
        let count = (left.clone(), files.clone());
        budget.follow(Arc::new(control), move || {
            (count.0.load(Relaxed), count.1.load(Relaxed))
        });
        Self {
            budget,
            left,
            files,
            requests: Vec::new(),
        }
    }
    async fn send(&mut self, upload: bool, size: u64, speed: u64) {
        let permit = self.budget.acquire().await;
        let attempt = permit.attempt(upload, size, 0);
        self.requests.push(Request {
            permit,
            attempt,
            speed,
        });
    }
    /// Let the requests move for `seconds`. They never finish.
    async fn run(&self, seconds: f64) {
        for _ in 0..(seconds * 100.0) as usize {
            for request in &self.requests {
                if request.speed > 0 {
                    request.attempt.moved((request.speed / 100) as usize);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    fn overdue(&self) -> Vec<usize> {
        let overdue = |(i, request): (usize, &Request)| request.attempt.is_overdue().then_some(i);
        self.requests
            .iter()
            .enumerate()
            .filter_map(overdue)
            .collect()
    }
    /// The uploads that have a second try.
    fn late(&self) -> Vec<usize> {
        let late = |(i, request): (usize, &Request)| request.attempt.is_late().then_some(i);
        self.requests.iter().enumerate().filter_map(late).collect()
    }
    /// Those that hold the copy up at its end.
    fn last(&self, upload: bool) -> Vec<usize> {
        let (overdue, late) = (self.overdue(), self.late());
        assert!(overdue.is_empty() || late.is_empty());
        if upload {
            late
        } else {
            overdue
        }
    }
}
impl Attempt {
    fn is_late(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|followed| followed.moving.progress().second_try)
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_request_goes_again_only_if_the_copy_would_wait_for_it() {
    for upload in [false, true] {
        let mut copy = Fixture::new(16, 200_000 * MIB);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for i in 0..16 {
            let speed = if i == 5 { 2 * MIB } else { 100 * MIB };
            copy.send(upload, 256 * MIB, speed).await;
        }
        // It needs about two minutes. So does the rest of the copy.
        copy.run(1.5).await;
        assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
        // Now it would hold the copy up.
        copy.left.store(10_000 * MIB, Relaxed);
        copy.run(0.5).await;
        assert_eq!(copy.overdue(), [5]);
        assert!(copy.requests[5].attempt.overdue().now_or_never().is_some());
        assert!(copy.requests[4].attempt.overdue().now_or_never().is_none());
    }
}

/// A new connection would be no faster. Even at the very end, when the copy
/// does wait for the last few.
#[tokio::test(start_paused = true)]
async fn evenly_slow_requests_stay() {
    let mut copy = Fixture::new(16, 16 * 64 * MIB);
    for i in 0..16 {
        // Within a fifth of each other.
        copy.send(false, 64 * MIB, MIB + i * MIB / 80).await;
    }
    copy.run(20.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
    copy.requests.truncate(3);
    copy.left.store(3 * 64 * MIB, Relaxed);
    copy.run(20.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
}

/// The last requests are slower than the copy was. That is no sign of a slow
/// path, even if files that will be skipped still count as left.
#[tokio::test(start_paused = true)]
async fn the_last_slow_requests_go_again() {
    let mut copy = Fixture::new(16, 1 << 40);
    for i in 0..16 {
        let speed = if i < 3 { MIB / 2 } else { 20 * MIB };
        copy.send(false, 64 * MIB, speed).await;
    }
    copy.run(2.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
    copy.requests.truncate(3);
    copy.left.store(1000 * MIB, Relaxed);
    copy.run(6.0).await;
    assert_eq!(copy.overdue(), [0, 1, 2]);
}

/// On a busy machine, all others may be done before anything looks at them, also after a
/// while without any.
#[tokio::test(start_paused = true)]
async fn what_moves_before_the_first_look_counts() {
    for (upload, pause) in [(false, 0), (true, 0), (false, 60), (true, 60)] {
        let mut copy = Fixture::new(16, 12 * 8 * MIB);
        if pause > 0 {
            copy.send(upload, 8 * MIB, 0).await;
            copy.requests[0].attempt.moved(8 << 20);
            copy.requests.pop().unwrap().attempt.succeeded();
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }
        for i in 0..12 {
            copy.send(upload, 8 * MIB, 0).await;
            let size = if i == 0 { MIB } else { 8 * MIB };
            copy.requests[i].attempt.moved(size as usize);
        }
        for Request { attempt, .. } in copy.requests.drain(1..) {
            attempt.succeeded();
        }
        copy.left.store(8 * MIB, Relaxed);
        copy.run(1.0).await;
        assert_eq!(copy.last(upload), [0], "{upload} {pause}");
    }
}

/// How many were in flight before a pause says nothing about how fast one is after it.
#[tokio::test(start_paused = true)]
async fn one_that_is_stuck_after_a_pause_has_a_second_try() {
    let mut copy = Fixture::new(16, 17 * 8 * MIB);
    for i in 0..16 {
        copy.send(true, 8 * MIB, 0).await;
        copy.requests[i].attempt.moved(8 << 20);
    }
    tokio::time::sleep(Duration::from_millis(125)).await;
    for Request { attempt, .. } in copy.requests.drain(..) {
        attempt.succeeded();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    copy.send(true, 8 * MIB, 0).await;
    copy.requests[0].attempt.moved(1 << 20);
    copy.left.store(8 * MIB, Relaxed);
    copy.run(2.0).await;
    assert_eq!(copy.last(true), [0]);
}

/// What the others moved is no measure for one alone.
#[tokio::test(start_paused = true)]
async fn the_last_request_stays_if_it_is_as_fast_as_each_of_the_others() {
    let mut copy = Fixture::new(16, 4 * 64 * MIB);
    for i in 0..4 {
        copy.send(false, 64 * MIB, 30 * MIB).await;
        let size = if i == 0 { MIB } else { 8 * MIB };
        copy.requests[i].attempt.moved(size as usize);
    }
    copy.requests.truncate(1);
    copy.left.store(64 * MIB, Relaxed);
    copy.run(1.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
}

/// A new batch may start while requests of the last one are still in flight, or before
/// anything has noticed that they are done. The others may be done at once then.
#[tokio::test(start_paused = true)]
async fn what_moves_since_a_new_batch_counts() {
    for (upload, left) in [(false, 12), (true, 12), (false, 0), (true, 0)] {
        let mut copy = Fixture::new(16, 1 << 40);
        for i in 0..12 {
            let speed = if i == 0 { 0 } else { 64 * MIB };
            copy.send(upload, 64 * MIB, speed).await;
        }
        copy.run(0.1).await;
        copy.requests.truncate(left);
        copy.budget.configure(16, 256, false);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for _ in left..12 {
            copy.send(upload, 64 * MIB, 0).await;
        }
        for request in &copy.requests[1..] {
            request.attempt.moved(32 << 20);
        }
        copy.requests.truncate(1);
        copy.requests[0].speed = MIB;
        copy.left.store(64 * MIB, Relaxed);
        copy.run(2.0).await;
        assert_eq!(copy.last(upload), [0], "{upload} {left}");
    }
}

/// What requests moved before a new batch does not count as if they had since.
#[tokio::test(start_paused = true)]
async fn what_moved_before_a_new_batch_does_not_count() {
    let mut copy = Fixture::new(16, 1 << 40);
    for _ in 0..12 {
        copy.send(false, 256 * MIB, 64 * MIB).await;
    }
    copy.run(2.0).await;
    copy.budget.configure(16, 256, false);
    copy.left.store(12 * 128 * MIB, Relaxed);
    copy.requests[0].speed = 0;
    copy.run(1.2).await;
    assert_eq!(copy.overdue(), [0]);
}

/// Neither a request that the service has not answered yet, nor one that has
/// only just come up to speed, shows how fast its connection is.
#[tokio::test(start_paused = true)]
async fn requests_that_have_just_begun_are_not_judged() {
    let mut copy = Fixture::new(16, 16 * 64 * MIB);
    for i in 0..16 {
        let speed = if i == 0 { 0 } else { 20 * MIB };
        copy.send(false, 64 * MIB, speed).await;
    }
    copy.run(2.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
    // Its first bytes come slowly. Another attempt would take over 3 seconds,
    // so a moment of that proves nothing.
    copy.requests[0].speed = MIB / 10;
    copy.run(0.8).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
    copy.run(0.5).await;
    assert_eq!(copy.overdue(), [0]);
}

#[tokio::test(start_paused = true)]
async fn nothing_goes_again_while_the_whole_path_is_down() {
    for upload in [false, true] {
        let mut copy = Fixture::new(17, 4096 * MIB);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for _ in 0..16 {
            copy.send(upload, 256 * MIB, 20 * MIB).await;
        }
        copy.run(1.0).await;
        for request in &mut copy.requests {
            request.speed = 0;
        }
        copy.run(20.0).await;
        assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
        assert!(copy.late().is_empty(), "{:?}", copy.late());
        // All but one recover.
        for request in &mut copy.requests[1..] {
            request.speed = 20 * MIB;
        }
        copy.run(3.0).await;
        assert_eq!(copy.overdue(), [0]);
    }
}

/// The connection is not to blame if the disk is slow.
#[tokio::test(start_paused = true)]
async fn time_spent_on_the_disk_does_not_count() {
    let mut copy = Fixture::new(16, 16 * 64 * MIB);
    for i in 0..16 {
        let speed = if i == 0 { 0 } else { 20 * MIB };
        copy.send(false, 64 * MIB, speed).await;
    }
    let slow = &copy.requests[0].attempt;
    let writing = async {
        loop {
            // A tenth of what the others move, but in a tenth of the time.
            tokio::time::sleep(Duration::from_millis(10)).await;
            slow.moved((20 * MIB / 100) as usize);
            let write = tokio::time::sleep(Duration::from_millis(90));
            slow.aside(write).await;
        }
    };
    tokio::select! {
        () = copy.run(3.0) => {}
        () = writing => {}
    }
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
}

#[tokio::test(start_paused = true)]
async fn uploads_send_little_in_vain_and_never_a_whole_body() {
    let mut copy = Fixture::new(16, 1000 * MIB);
    for i in 0..16 {
        let speed = if i < 2 { 2 * MIB } else { 20 * MIB };
        copy.send(true, 64 * MIB, speed).await;
    }
    // Nothing is finished, so nothing may be sent twice yet.
    copy.run(2.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
    // The two have sent 4 MiB each. The copy has room for one of them.
    copy.budget.state.lock().unwrap().overdue.done = 8 * 5 * MIB;
    copy.run(0.5).await;
    assert_eq!(copy.overdue().len(), 1);

    // One that has sent too much does not keep the next from going.
    let mut copy = Fixture::new(6, 1000 * MIB);
    for i in 0..6 {
        let speed = if i < 2 { 0 } else { 20 * MIB };
        copy.send(true, if i == 0 { 128 * MIB } else { 64 * MIB }, speed)
            .await;
    }
    copy.requests[0].attempt.moved(10 << 20);
    copy.requests[1].attempt.moved(1 << 20);
    copy.budget.state.lock().unwrap().overdue.done = 8 * 2 * MIB;
    copy.run(2.0).await;
    assert_eq!(copy.overdue(), [1]);

    // The connection has taken the whole body and still waits to send it.
    let mut copy = Fixture::new(16, 1000 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
    for _ in 0..16 {
        copy.send(true, 64 * MIB, 20 * MIB).await;
    }
    copy.requests[0].speed = 0;
    copy.requests[0].attempt.moved(64 << 20);
    copy.run(2.0).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
}

/// Copies inside the service or comparisons move many bytes as well. They do
/// not let uploads send more in vain.
#[tokio::test(start_paused = true)]
async fn only_what_is_followed_counts() {
    let copy = Fixture::new(16, 1000 * MIB);
    let finished = || copy.budget.state.lock().unwrap().overdue.done;
    let mut other = copy.budget.acquire().await;
    other.completed(1 << 40);
    drop(other);
    assert_eq!(finished(), 0);
    let permit = copy.budget.acquire().await;
    drop(permit.attempt(true, 8 * MIB, 0));
    assert_eq!(finished(), 0);
    permit.attempt(true, 8 * MIB, 0).succeeded();
    assert_eq!(finished(), 8 * MIB);
    assert!(copy.budget.state.lock().unwrap().overdue.moving.is_empty());
}

/// Once a request is to go again, its connection cannot get the rest of the
/// body, so the service never has two whole ones.
#[tokio::test(start_paused = true)]
async fn an_overdue_upload_cannot_finish_after_all() {
    let copy = Fixture::new(1, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    let attempt = permit.attempt(true, 8 * MIB, 0);
    let mut body = attempt.report().on(vec![0; 8 << 20].into()).into_inner();
    {
        let mut state = copy.budget.state.lock().unwrap();
        state.overdue.done = 1 << 40;
        let moving = state.overdue.moving[0].clone();
        assert!(state.overdue.send_again(&moving, 1.0));
    }
    let mut frame = || {
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        http_body::Body::poll_frame(Pin::new(&mut body), &mut cx)
    };
    assert!(matches!(frame(), Poll::Ready(Some(Err(_)))));

    // And one whose body is taken is not to go again.
    let attempt = permit.attempt(true, 8 * MIB, 0);
    let mut body = attempt.report().on(vec![0; 8 << 20].into()).into_inner();
    let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
    while let Poll::Ready(Some(frame)) = http_body::Body::poll_frame(Pin::new(&mut body), &mut cx) {
        frame.unwrap();
    }
    let mut state = copy.budget.state.lock().unwrap();
    let moving = state.overdue.moving.last().unwrap().clone();
    assert!(!state.overdue.send_again(&moving, 1.0));
}

/// What an overdue download lacks may still arrive before it goes again.
#[tokio::test(start_paused = true)]
async fn a_download_that_has_all_its_bytes_does_not_go_again() {
    let copy = Fixture::new(1, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    let attempt = permit.attempt(false, 8 * MIB, 3 * MIB);
    attempt.moved(4 << 20);
    {
        let mut state = copy.budget.state.lock().unwrap();
        let moving = state.overdue.moving[0].clone();
        assert!(state.overdue.send_again(&moving, 1.0));
    }
    assert!(attempt.is_overdue());
    // A piece that is there comes first.
    let ready = std::future::ready(());
    assert_eq!(attempt.read(ready).now_or_never(), Some(Some(())));
    let pending = std::future::pending::<()>;
    assert_eq!(attempt.read(pending()).now_or_never(), Some(None));
    attempt.moved(1 << 20);
    assert!(!attempt.is_overdue());
    assert_eq!(attempt.read(pending()).now_or_never(), None);
    // Or just before that is decided.
    let mut state = copy.budget.state.lock().unwrap();
    let moving = state.overdue.moving[0].clone();
    assert!(!state.overdue.send_again(&moving, 1.0));
    drop(state);
    assert!(!attempt.is_overdue());
}

/// Requests that finished before the path got slower say nothing about how fast
/// another attempt would be now.
#[tokio::test(start_paused = true)]
async fn requests_stay_when_the_path_slows_down_for_all() {
    for upload in [false, true] {
        let mut copy = Fixture::new(16, 100_000 * MIB);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for i in 0..16 {
            let size = [20, 40, 100][usize::from(i >= 6) + usize::from(i >= 13)];
            copy.send(upload, size * MIB, 20 * MIB).await;
        }
        copy.run(1.0).await;
        for request in copy.requests.drain(..6) {
            request.attempt.succeeded();
        }
        copy.run(0.5).await;
        // Three have much more left than the others.
        copy.left.store((7 * 40 + 3 * 100) * MIB, Relaxed);
        for (i, request) in copy.requests.iter_mut().enumerate() {
            request.speed = (5 + i as u64 % 2) * MIB;
        }
        copy.run(1.5).await;
        assert!(copy.overdue().is_empty(), "{upload}: {:?}", copy.overdue());
        assert!(copy.late().is_empty(), "{upload}: {:?}", copy.late());
    }
}

/// The last uploads do not start over because the path got slower for them.
/// Those that are too large for a second try can.
#[tokio::test(start_paused = true)]
async fn the_last_uploads_go_again_only_if_they_were_always_slow() {
    let mut copy = Fixture::new(16, 100_000 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 8 * 63 * MIB;
    for i in 0..16 {
        let speed = if i == 0 { 2 * MIB } else { 20 * MIB };
        copy.send(true, 64 * MIB, speed).await;
    }
    copy.run(1.5).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
    copy.requests.truncate(2);
    copy.left.store(2 * 64 * MIB, Relaxed);
    copy.requests[1].speed = 2 * MIB;
    copy.run(4.0).await;
    assert_eq!(copy.overdue(), [0]);
}

/// Once nothing is left to begin, the slowest uploads have a second try, if there is room
/// for it and time.
#[tokio::test(start_paused = true)]
async fn the_last_slow_uploads_have_a_second_try() {
    let copy = |slow: u64| async move {
        let mut copy = Fixture::new(16, 100_000 * MIB);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for i in 0..16 {
            // All in steps, as a connection takes them.
            let speed = if i < 5 { slow + i * MIB / 10 } else { 20 * MIB };
            copy.send(true, 64 * MIB, speed).await;
        }
        copy.run(1.5).await;
        assert!(copy.last(true).is_empty(), "{:?}", copy.late());
        copy
    };
    // While the others fill the path, one that is slow goes again.
    let last = copy(2 * MIB).await;
    last.left.store(16 * 64 * MIB, Relaxed);
    last.run(1.0).await;
    assert!(last.late().is_empty(), "{:?}", last.late());
    // Now they leave room, for a few at a time.
    let mut last = copy(2 * MIB).await;
    last.requests.truncate(5);
    last.left.store(5 * 64 * MIB, Relaxed);
    last.run(1.0).await;
    assert_eq!(last.last(true), [0, 1, 2]);
    // One is done, and the next has its turn.
    last.requests.remove(1);
    last.left.store(4 * 64 * MIB, Relaxed);
    last.run(1.0).await;
    assert_eq!(last.last(true), [0, 1, 2]);

    // These need only two more seconds. A second try would not be much faster.
    let mut last = copy(18 * MIB).await;
    last.requests.truncate(1);
    last.requests[0].attempt.moved(28 << 20);
    last.left.store(64 * MIB, Relaxed);
    last.run(0.4).await;
    assert!(last.last(true).is_empty(), "{:?}", last.late());
}

/// A connection that comes up to speed, or gets faster once the others are done, needs no
/// second try. One that stays slow does.
#[tokio::test(start_paused = true)]
async fn an_upload_that_gains_speed_has_no_second_try() {
    for (speeds, late) in [([1, 200], vec![]), ([1, 1], vec![0])] {
        let mut copy = Fixture::new(16, 100_000 * MIB);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for i in 0..16 {
            let speed = if i == 0 { speeds[0] } else { 20 };
            copy.send(true, 64 * MIB, speed * MIB).await;
        }
        copy.run(3.0).await;
        copy.requests.truncate(1);
        copy.left.store(64 * MIB, Relaxed);
        copy.requests[0].speed = speeds[1] * MIB;
        // At its speed until now, the rest would take a minute.
        copy.run(0.25).await;
        assert_eq!(copy.last(true), late, "{speeds:?}");
    }
    let mut copy = Fixture::new(16, 100_000 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
    for _ in 0..16 {
        copy.send(true, 64 * MIB, 20 * MIB).await;
    }
    copy.run(3.0).await;
    copy.requests.truncate(1);
    copy.left.store(2 * 64 * MIB, Relaxed);
    // A new one doubles its speed in each round trip.
    copy.send(true, 64 * MIB, MIB / 4).await;
    copy.requests.remove(0);
    copy.left.store(64 * MIB, Relaxed);
    for _ in 0..8 {
        copy.run(0.02).await;
        copy.requests[0].speed *= 2;
        assert!(copy.last(true).is_empty(), "{:?}", copy.late());
    }
}

/// An upload that is too large for a second try is not kept from going again by looking
/// for one, nor does it keep a smaller one from having it.
#[tokio::test(start_paused = true)]
async fn one_that_is_too_large_for_a_second_try_stands_in_nobodys_way() {
    let mut copy = Fixture::new(16, 100_000 * MIB);
    for i in 0..16 {
        let (size, speed) = match i {
            0 => (64, 5),
            1 => (16, 2),
            _ => (64, 40),
        };
        copy.send(true, size * MIB, speed * MIB).await;
    }
    copy.run(0.4).await;
    copy.requests.truncate(2);
    copy.left.store(80 * MIB, Relaxed);
    copy.budget.state.lock().unwrap().overdue.done = 8 * 40 * MIB;
    copy.run(3.0).await;
    assert_eq!((copy.late(), copy.overdue()), (vec![1], vec![0]));
}

/// Uploads that only wait for their answers leave the path to the others. Once one of them
/// has its answer and leaves its slot, a second try starts at once.
#[tokio::test(start_paused = true)]
async fn the_last_slow_upload_does_not_wait_until_the_others_are_answered() {
    for limit in [17, 16] {
        let mut copy = Fixture::new(limit, 100_000 * MIB);
        copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
        for _ in 0..15 {
            copy.send(true, 64 * MIB, 25 * MIB).await;
        }
        copy.run(2.3).await;
        copy.send(true, 64 * MIB, MIB).await;
        copy.run(0.1).await;
        assert!(copy.last(true).is_empty(), "{:?}", copy.late());
        for request in &mut copy.requests[..15] {
            let moved = request.attempt.0.as_ref().unwrap().moving.progress().bytes;
            request.attempt.moved((64 * MIB - moved) as usize);
            request.speed = 0;
        }
        copy.left.store(16 * 64 * MIB, Relaxed);
        copy.run(0.6).await;
        let late = if limit > 16 { vec![15] } else { vec![] };
        assert_eq!(copy.last(true), late);
        copy.requests.remove(0);
        copy.left.store(15 * 64 * MIB, Relaxed);
        copy.run(0.05).await;
        assert_eq!(copy.last(true), [14]);
    }
}

/// One of both tries of an upload is in vain.
#[tokio::test(start_paused = true)]
async fn second_tries_count_as_sent_in_vain() {
    for (done, expected) in [(8 * 64 * MIB - 1, &[][..]), (8 * 64 * MIB, &[0])] {
        let mut copy = Fixture::new(16, 16 * 64 * MIB);
        for i in 0..16 {
            let speed = if i < 2 { (i + 1) * MIB } else { 20 * MIB };
            copy.send(true, 64 * MIB, speed).await;
        }
        copy.run(2.0).await;
        copy.requests.truncate(2);
        copy.left.store(2 * 64 * MIB, Relaxed);
        copy.budget.state.lock().unwrap().overdue.done = done;
        copy.run(2.0).await;
        assert_eq!(copy.last(true), expected);
    }
}

/// The service gets the whole body of an upload from one of its two tries. That is the one
/// that sends its last piece first.
#[tokio::test(start_paused = true)]
async fn one_of_two_tries_sends_all() {
    use http_body::Body;
    type Bodies = Vec<Pin<Box<SdkBody>>>;
    let copy = Fixture::new(4, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    // Four pieces for each.
    let body = |report: Report| {
        let pieces = futures_util::stream::iter((0..4).map(|_| {
            let piece = bytes::Bytes::from(vec![0; 2 << 20]);
            Ok::<_, std::io::Error>(http_body::Frame::data(piece))
        }));
        let body = SdkBody::from_body_1_x(http_body_util::StreamBody::new(pieces));
        Box::pin(report.on(ByteStream::new(body)).into_inner())
    };
    let sends = |bodies: &mut Bodies, which: usize| {
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        matches!(
            bodies[which].as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        )
    };
    for winner in [0, 1] {
        let attempt = permit.attempt(true, 8 * MIB, 0);
        let moving = attempt.0.as_ref().unwrap().moving.clone();
        moving.progress().second_try = true;
        let mut bodies = vec![body(attempt.report()), body(attempt.report_second())];
        for _ in 0..3 {
            assert!(sends(&mut bodies, 0) && sends(&mut bodies, 1));
        }
        assert!(sends(&mut bodies, winner));
        assert!(!sends(&mut bodies, 1 - winner));
        assert_eq!(attempt.is_overdue(), winner == 1);
        assert_eq!(attempt.goes_alone(), winner == 0);
        assert!(!attempt.is_cut());
    }
    // A connection can still send what is left of a try that has ended.
    let attempt = permit.attempt(true, 8 * MIB, 0);
    let mut bodies = vec![body(attempt.report()), body(attempt.report_second())];
    for _ in 0..3 {
        assert!(sends(&mut bodies, 1));
    }
    assert!(attempt.goes_alone());
    assert!(!sends(&mut bodies, 1) && sends(&mut bodies, 0));
}

/// How the first try of an upload ends counts, unless the second one has sent all.
#[tokio::test(start_paused = true)]
async fn the_second_try_counts_once_it_has_sent_all() {
    type Sent = Result<&'static str, SdkError<(), &'static str>>;
    fn fails(answer: &'static str) -> Sent {
        Err(SdkError::service_error((), answer))
    }
    // Each ends after so many seconds, and the second one may have sent all before.
    let upload = |first: (u64, Sent), second: (u64, Sent), all: bool| async move {
        let copy = Fixture::new(4, 1000 * MIB);
        let permit = copy.budget.acquire().await;
        let tries = std::cell::RefCell::new(VecDeque::from([first, second]));
        let active = || {
            let state = copy.budget.state.lock().unwrap();
            state.active + state.refused
        };
        let result = permit.upload(8 * MIB, None, |report| {
            let (seconds, result) = tries.borrow_mut().pop_front().unwrap();
            let tries = &tries;
            async move {
                let moving = report.moving.clone().unwrap();
                assert_eq!(is_second_try(), tries.borrow().is_empty());
                if !is_second_try() {
                    moving.late.notify_one();
                } else if all {
                    moving.progress().again = true;
                    moving.overdue.notify_one();
                }
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                if is_second_try() {
                    // It has a slot, and what the service answers is its own.
                    let refused = result.is_err().then_some(503);
                    assert_eq!(active(), 2);
                    super::super::attempted(refused.or(Some(200)), Duration::ZERO);
                }
                Ok(result)
            }
        });
        let result = result.await.unwrap();
        assert_eq!(active(), 1);
        assert!(!permit.turn.refused());
        result.map_err(|error| *error.raw_response().unwrap())
    };
    assert_eq!(
        upload((1, Ok("first")), (2, Ok("second")), false).await,
        Ok("first")
    );
    assert_eq!(
        upload((1, fails("first")), (2, Ok("second")), false).await,
        Err("first")
    );
    assert_eq!(
        upload((2, Ok("first")), (1, fails("second")), false).await,
        Ok("first")
    );
    // The first one is cut.
    assert_eq!(
        upload((1, fails("cut")), (2, Ok("second")), true).await,
        Ok("second")
    );
    assert_eq!(
        upload((2, fails("cut")), (1, Ok("second")), true).await,
        Ok("second")
    );
    assert_eq!(
        upload((2, fails("cut")), (1, fails("second")), true).await,
        Err("second")
    );
}

/// Small files that take most slots are not followed. How fast they are done
/// says nothing about the few long requests beside them.
#[tokio::test(start_paused = true)]
async fn long_requests_among_short_ones_stay() {
    for upload in [false, true] {
        let mut copy = Fixture::new(16, 2000 * MIB);
        for _ in 0..2 {
            copy.send(upload, 64 * MIB, 5 * MIB).await;
        }
        for _ in 0..100 {
            for _ in 0..14 {
                let mut short = copy.budget.acquire().await;
                drop(short.attempt(upload, MIB, 0));
                short.completed(MIB);
            }
            copy.left.fetch_sub(14 * MIB, Relaxed);
            copy.run(0.05).await;
        }
        copy.left.store(2 * 64 * MIB, Relaxed);
        copy.run(5.0).await;
        assert!(copy.overdue().is_empty(), "{upload}: {:?}", copy.overdue());
    }
}

/// The connection can meet the end of an overdue body before the request does.
/// What the service answered at that moment, or a file that changed, still
/// counts.
#[tokio::test(start_paused = true)]
async fn only_the_end_of_an_overdue_body_makes_an_upload_go_again() {
    type Sent = anyhow::Result<Result<u32, SdkError<(), ()>>>;
    let copy = Fixture::new(4, 1000 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
    let permit = copy.budget.acquire().await;
    let calls = std::cell::Cell::new(0);
    let overdue = || {
        let mut state = copy.budget.state.lock().unwrap();
        let moving = state.overdue.moving[0].clone();
        assert!(state.overdue.send_again(&moving, 1.0));
    };
    let upload = |first: fn() -> Sent| {
        calls.set(0);
        let (overdue, calls) = (&overdue, &calls);
        permit.upload(8 * MIB, None, move |report| async move {
            calls.set(calls.get() + 1);
            if calls.get() > 1 {
                return Ok(Ok(calls.get()));
            }
            overdue();
            let mut body = report.on(vec![0; 8 << 20].into()).into_inner();
            let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
            let frame = http_body::Body::poll_frame(Pin::new(&mut body), &mut cx);
            assert!(matches!(frame, Poll::Ready(Some(Err(_)))));
            first()
        })
    };
    let result = upload(|| Ok(Err(SdkError::timeout_error("the body ended"))));
    assert_eq!(result.await.unwrap().unwrap(), 2);
    let result = upload(|| Ok(Err(SdkError::service_error((), ()))));
    assert!(result.await.unwrap().unwrap_err().raw_response().is_some());
    assert_eq!(calls.get(), 1);
    let result = upload(|| anyhow::bail!("the file changed"));
    assert!(result.await.is_err() && calls.get() == 1);
    // Or while the request waited, which is then woken for both at once.
    calls.set(0);
    let (answer, answered) = tokio::sync::oneshot::channel();
    let answered = std::cell::RefCell::new(Some(answered));
    let result = permit.upload(8 * MIB, None, |_report| async {
        calls.set(calls.get() + 1);
        let Some(answered) = answered.take() else {
            return Ok(Ok(calls.get()));
        };
        answered.await.unwrap();
        Sent::Ok(Err(SdkError::service_error((), ())))
    });
    let (result, ()) = futures_util::join!(result, async {
        overdue();
        answer.send(()).unwrap();
    });
    assert!(result.unwrap().is_err() && calls.get() == 1);
}

/// A service that refuses a request may say how long to wait. That holds even if
/// the request is found overdue before it is known.
#[tokio::test(start_paused = true)]
async fn one_that_was_refused_waits_as_the_service_asked() {
    let copy = Fixture::new(4, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    let refused = async { super::super::attempted(Some(503), Duration::from_secs(5)) };
    permit.run(refused).await;
    let started = Instant::now();
    permit.go_again().await;
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

/// The service takes one part slowly on any connection. An upload that starts
/// over then only loses time, so it must not do so too often.
#[tokio::test(start_paused = true)]
async fn a_slow_part_does_not_start_over_again_and_again() {
    let mut copy = Fixture::new(16, 100_000 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
    for i in 0..16 {
        let speed = if i == 0 { 3 * MIB } else { 20 * MIB };
        copy.send(true, 64 * MIB, speed).await;
    }
    let started = Instant::now();
    copy.run(0.5).await;
    copy.left.store(17 * 64 * MIB, Relaxed);
    let last = copy.requests.swap_remove(0);
    let (mut attempt, mut moved, mut again) = (last.attempt, 3 * MIB / 2, 0);
    while moved < 64 * MIB {
        copy.run(0.01).await;
        attempt.moved((3 * MIB / 100) as usize);
        moved += 3 * MIB / 100;
        if attempt.is_overdue() {
            (again, moved) = (again + 1, 0);
            drop(attempt);
            // It waits for one of the others.
            copy.requests.pop();
            last.permit.go_again().await;
            attempt = last.permit.attempt(true, 64 * MIB, 0);
        }
    }
    // It takes 21 seconds without that.
    let took = started.elapsed().as_secs_f64();
    assert!(again >= 1 && took < 27.0, "{again} {took}");
}

/// The path slows down for the last request. Other connections are no faster,
/// so it soon stays where it is.
#[tokio::test(start_paused = true)]
async fn a_request_on_a_slow_path_does_not_go_again_and_again() {
    // Those that finished may have left connections that are up to speed.
    for idle in [false, true] {
        let mut copy = Fixture::new(16, 16 * 64 * MIB);
        for _ in 0..16 {
            copy.send(false, 64 * MIB, 32 * MIB).await;
        }
        copy.run(1.75).await;
        for request in copy.requests.drain(1..) {
            if idle {
                request.attempt.succeeded();
            }
        }
        copy.left.store(64 * MIB, Relaxed);
        let last = copy.requests.pop().unwrap();
        let (mut attempt, mut done, mut again) = (last.attempt, 56 * MIB, 0);
        while done < 64 * MIB {
            tokio::time::sleep(Duration::from_millis(10)).await;
            attempt.moved((MIB / 100) as usize);
            done += MIB / 100;
            if attempt.is_overdue() {
                again += 1;
                drop(attempt);
                last.permit.go_again().await;
                attempt = last.permit.attempt(false, 64 * MIB, done);
            }
        }
        // In 8 seconds. It waits twice as long before each time.
        let most = if idle { 6 } else { 5 };
        assert!((1..=most).contains(&again), "{idle}: {again}");
    }
}

#[tokio::test(start_paused = true)]
async fn one_that_goes_again_leaves_its_slot_and_is_first_in_line() {
    let mut copy = Fixture::new(16, 1000 * MIB);
    for _ in 0..16 {
        copy.send(false, 64 * MIB, MIB).await;
    }
    let budget = copy.budget.clone();
    let slow = copy.requests.remove(3);
    drop(slow.attempt);
    let new = tokio::spawn({
        let budget = budget.clone();
        async move { budget.acquire().await }
    });
    let again = tokio::spawn(async move {
        slow.permit.go_again().await;
        slow.permit
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    // The others carry on, with one request fewer.
    assert_eq!((budget.limit(), budget.room()), (15, 16));
    assert!(!again.is_finished() && !new.is_finished());
    drop(copy.requests.pop());
    let again = again.await.unwrap();
    assert_eq!((budget.limit(), budget.room()), (15, 15));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!new.is_finished());
    drop(again);
    new.await.unwrap();
}

/// Requests on a crowded path take longer, those that go again included. That
/// must not look like room for more.
#[tokio::test(start_paused = true)]
async fn the_time_of_one_that_goes_again_counts() {
    let mut copy = Fixture::new(16, 1000 * MIB);
    for _ in 0..16 {
        copy.send(false, 8 * MIB, MIB).await;
    }
    copy.run(2.0).await;
    let mut slow = copy.requests.remove(3);
    let again = slow.permit.go_again();
    let next = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        copy.requests.pop();
    };
    futures_util::join!(again, next);
    tokio::time::sleep(Duration::from_secs(1)).await;
    slow.permit.completed(8 * MIB);
    drop(slow);
    let (responses, completed, work) = {
        let state = copy.budget.state.lock().unwrap();
        let window = &state.control.as_ref().unwrap().window;
        (window.responses, window.completed, window.work)
    };
    // Two seconds and one for its attempts, and three for the other request.
    assert!((responses - 6.0).abs() < 0.1, "{responses}");
    let credit = super::super::REQUEST_CREDIT;
    assert_eq!((completed, work), (2, 8 * MIB + 2 * credit));
}

/// One that was sent long before a measurement does not count if it goes again
/// just as that starts.
#[tokio::test(start_paused = true)]
async fn one_from_before_a_measurement_does_not_count() {
    let mut copy = Fixture::new(16, 1000 * MIB);
    for _ in 0..16 {
        copy.send(false, 8 * MIB, MIB / 8).await;
    }
    copy.budget.set_limit(15);
    copy.run(20.0).await;
    assert!(copy.requests[3].permit.go_again().now_or_never().is_none());
    let state = copy.budget.state.lock().unwrap();
    let window = &state.control.as_ref().unwrap().window;
    let counted = (window.start.is_some(), window.responses);
    drop(state);
    assert_eq!(counted, (true, 0.0));
}

/// It may be the one that a measurement waits for, but it says nothing about how
/// many requests pay.
#[tokio::test(start_paused = true)]
async fn one_that_goes_again_does_not_make_the_limit_grow() {
    let mut copy = Fixture::new(16, 1000 * MIB);
    for _ in 0..16 {
        copy.send(false, 8 * MIB, 8 * MIB).await;
    }
    copy.run(1.0).await;
    let slow = copy.requests.pop().unwrap();
    for mut request in copy.requests.drain(..) {
        request.permit.completed(8 * MIB);
    }
    slow.permit.go_again().await;
    assert_eq!(copy.budget.limit(), 15);
}

/// A new connection would come up to speed after 14 round trips of 20 ms. By then
/// five of these make room for others, as requests take half a second.
#[tokio::test(start_paused = true)]
async fn the_limit_does_not_grow_if_the_last_requests_soon_have_a_slot() {
    let mut copy = Fixture::new(16, 0);
    for _ in 0..16 {
        copy.send(false, 8 * MIB, 0).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let too_late = |unsent: u64, slots| {
        copy.left.store((16 + unsent) * 8 * MIB, Relaxed);
        let state = copy.budget.state.lock().unwrap();
        let response = Duration::from_millis(500);
        let budget = &copy.budget;
        budget.too_late(&state.overdue, slots, response, Instant::now())
    };
    assert!(too_late(0, (16, 16)) && too_late(5, (16, 16)));
    assert!(!too_late(6, (16, 16)) && !too_late(100, (16, 16)));
    assert!(too_late(6, (16, 17)));
    // Small files share the last bytes, and take a request each.
    copy.files.store(16 + 5, Relaxed);
    assert!(too_late(1, (16, 16)));
    copy.files.store(16 + 6, Relaxed);
    assert!(!too_late(1, (16, 16)));
    // While a listing goes on, nobody knows how many there will be.
    copy.files.store(u64::MAX, Relaxed);
    assert!(!too_late(0, (16, 16)));
    copy.files.store(1, Relaxed);
    // How long requests take says little about the long ones if most are short.
    assert!(!too_late(0, (100, 100)));

    for (unsent, limit) in [(0, 16), (16, 32)] {
        let mut copy = Fixture::new(16, (32 + unsent) * 8 * MIB);
        for _ in 0..16 {
            copy.send(false, 8 * MIB, 8 * MIB).await;
        }
        copy.run(1.0).await;
        for _ in 0..16 {
            let mut request = copy.requests.remove(0);
            drop(request.attempt);
            copy.left.fetch_sub(8 * MIB, Relaxed);
            request.permit.completed(8 * MIB);
            drop(request.permit);
            copy.send(false, 8 * MIB, 8 * MIB).await;
        }
        assert_eq!(copy.budget.limit(), limit, "{unsent}");
    }
}

/// A copy whose last request has not moved anything yet, when the others have
/// ended at 40 MiB per second. All were answered after `answer` seconds.
async fn last(upload: bool, answer: f64) -> Fixture {
    let mut copy = Fixture::new(16, 16 * 8 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
    let mut permits = Vec::new();
    for _ in 0..16 {
        permits.push(copy.budget.acquire().await);
    }
    tokio::time::sleep(Duration::from_secs_f64(answer)).await;
    for (i, permit) in permits.into_iter().enumerate() {
        let attempt = permit.attempt(upload, 8 * MIB, 0);
        copy.requests.push(Request {
            permit,
            attempt,
            speed: if i < 15 { 40 * MIB } else { 0 },
        });
    }
    copy.run(0.2).await;
    for request in copy.requests.drain(..15) {
        request.attempt.succeeded();
    }
    copy.left.store(8 * MIB, Relaxed);
    copy
}

/// The last request of a copy crawls, while the connections of the others have
/// nothing to do. It does not take long to see that it had better go on there,
/// unless no slot is free or the copy has more to do. An upload would have to
/// start over, and has a second try instead.
#[tokio::test(start_paused = true)]
async fn the_last_slow_download_moves_to_an_idle_connection() {
    for (upload, limit, left, overdue) in [
        (false, 2, 8, vec![0]),
        (false, 1, 8, vec![]),
        (false, 2, 100_000, vec![]),
        (true, 2, 8, vec![]),
    ] {
        let mut copy = last(upload, 0.0).await;
        copy.budget.state.lock().unwrap().limit = limit;
        copy.left.store(left * MIB, Relaxed);
        copy.requests[0].speed = 4 * MIB;
        copy.run(0.15).await;
        assert_eq!(copy.overdue(), overdue, "{upload} {limit} {left}");
    }
}

/// It would have to wait for the answer again. The first request for a file has
/// been answered before anything follows it.
#[tokio::test(start_paused = true)]
async fn the_last_download_stays_if_the_service_answers_slowly() {
    for (answer, overdue) in [(0.0, vec![0]), (0.4, vec![])] {
        let mut copy = last(false, answer).await;
        copy.requests[0].speed = 12 * MIB;
        copy.run(0.5).await;
        assert_eq!(copy.overdue(), overdue, "{answer}");
    }
}

/// A new connection doubles what it moves in each round trip until it is up to
/// speed. A service may close each one after a request, so that all are new.
#[tokio::test(start_paused = true)]
async fn the_last_download_stays_while_it_gains_speed() {
    let copy = last(false, 0.0).await;
    let (mut left, mut piece) = (8 << 20, 16 << 10);
    while left > 0 {
        copy.requests[0].attempt.moved(piece.min(left));
        left -= piece.min(left);
        piece = (2 * piece).min(800 << 10);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(copy.overdue().is_empty(), "{left}");
    }
}

/// The others left it hardly any of the path. That says little about the time
/// after them.
#[tokio::test(start_paused = true)]
async fn the_last_download_stays_if_it_gains_speed_once_the_others_are_done() {
    let mut copy = Fixture::new(16, 100_000 * MIB);
    for i in 0..16 {
        let speed = if i == 0 { 8 * MIB } else { 40 * MIB };
        copy.send(false, 64 * MIB, speed).await;
    }
    copy.run(1.45).await;
    for request in copy.requests.drain(1..) {
        request.attempt.succeeded();
    }
    copy.left.store(64 * MIB, Relaxed);
    copy.requests[0].speed = 40 * MIB;
    copy.run(0.5).await;
    assert!(copy.overdue().is_empty());
}

/// The downloads that finished before the path got slower for all were faster than
/// any could be now.
#[tokio::test(start_paused = true)]
async fn the_last_downloads_stay_when_the_path_has_got_slower() {
    let mut copy = Fixture::new(16, 32 * 8 * MIB);
    for (speed, seconds, done) in [(20, 0.4, 16), (6, 0.7, 9)] {
        for _ in 0..16 {
            copy.send(false, 8 * MIB, speed * MIB).await;
        }
        copy.run(seconds).await;
        for request in copy.requests.drain(..done) {
            request.attempt.succeeded();
            copy.left.fetch_sub(8 * MIB, Relaxed);
        }
    }
    copy.run(0.5).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
}

/// While half of all are in flight, it may be the path that has just got slower,
/// even if there are slots for more.
#[tokio::test(start_paused = true)]
async fn many_last_downloads_stay_when_the_path_gets_slower() {
    let mut copy = Fixture::new(64, 16 * 32 * MIB);
    for _ in 0..16 {
        copy.send(false, 32 * MIB, 40 * MIB).await;
    }
    copy.run(0.4).await;
    for request in copy.requests.drain(..6) {
        request.attempt.succeeded();
    }
    copy.left.store(10 * 32 * MIB, Relaxed);
    for request in &mut copy.requests {
        request.speed = 12 * MIB;
    }
    copy.run(0.5).await;
    assert!(copy.overdue().is_empty(), "{:?}", copy.overdue());
}

/// That rule may no longer apply, as when no slot is free any more. Then what a
/// connection moved before it was up to speed does not count.
#[tokio::test(start_paused = true)]
async fn a_download_from_the_end_of_a_copy_is_judged_as_any_other_afterwards() {
    let mut copy = last(false, 0.0).await;
    copy.requests[0].speed = MIB;
    copy.run(0.05).await;
    copy.budget.state.lock().unwrap().limit = 1;
    copy.run(0.11).await;
    copy.requests[0].speed = 25 * MIB;
    copy.run(0.15).await;
    assert!(copy.overdue().is_empty());
}

/// A wait that is given up, as when the copy fails, leaves the count right.
#[tokio::test(start_paused = true)]
async fn a_wait_to_go_again_can_be_given_up() {
    let copy = Fixture::new(1, 1000 * MIB);
    let [first, second] = {
        let first = copy.budget.acquire().await;
        copy.budget.set_limit(2);
        [first, copy.budget.acquire().await]
    };
    copy.budget.set_limit(1);
    assert!(first.go_again().now_or_never().is_none());
    drop(first);
    drop(second);
    let state = copy.budget.state.lock().unwrap();
    assert_eq!((state.active, state.refused, state.due.len()), (0, 0, 0));
}

/// Requests of other files may take long to free a slot. A part of a file that
/// has failed meanwhile does not wait for that.
#[tokio::test(start_paused = true)]
async fn a_part_does_not_wait_to_go_again_once_another_has_failed() {
    let copy = Fixture::new(FEW + 1, 1000 * MIB);
    copy.budget.state.lock().unwrap().overdue.done = 1 << 40;
    let permit = copy.budget.acquire().await;
    let others = futures_util::future::join_all((0..FEW).map(|_| copy.budget.acquire())).await;
    let failed = watch::Sender::new(false);
    let calls = std::cell::Cell::new(0);
    let upload = permit.upload(8 * MIB, Some(&failed), |_report| async {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            std::future::pending::<()>().await;
        }
        anyhow::bail!("another part failed") as anyhow::Result<Result<(), SdkError<(), ()>>>
    });
    let count = || {
        let state = copy.budget.state.lock().unwrap();
        (state.active, state.refused, state.due.len())
    };
    let fail = async {
        {
            let mut state = copy.budget.state.lock().unwrap();
            let moving = state.overdue.moving[0].clone();
            assert!(state.overdue.send_again(&moving, 1.0));
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!((calls.get(), count()), (1, (FEW, 1, 1)));
        failed.send_replace(true);
    };
    let both = async { futures_util::join!(upload, fail) };
    let ended = tokio::time::timeout(Duration::from_secs(120), both).await;
    let (result, ()) = ended.expect("the part still waits");
    assert_eq!(result.unwrap_err().to_string(), "another part failed");
    drop(permit);
    assert_eq!((calls.get(), count()), (2, (FEW, 0, 0)));
    drop(others);
    assert_eq!(count(), (0, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn few_requests_are_not_made_fewer() {
    let copy = Fixture::new(FEW, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    permit.go_again().await;
    assert_eq!(copy.budget.limit(), FEW);
}

#[tokio::test(start_paused = true)]
async fn requests_are_followed_only_if_they_may_go_again() {
    // A count the user fixed.
    let copy = Fixture::with(Budget::new(Some(4), None), 4, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    assert!(permit.attempt(false, 64 * MIB, 0).0.is_none());
    // A copy without retries, or with a bandwidth limit, is not followed.
    let budget = Arc::new(Budget::new(None, None));
    let permit = budget.acquire().await;
    assert!(permit.attempt(false, 64 * MIB, 0).0.is_none());
    // Short requests end soon.
    let copy = Fixture::new(4, 1000 * MIB);
    let permit = copy.budget.acquire().await;
    assert!(permit.attempt(false, LONG - 1, 0).0.is_none());
    assert!(permit.attempt(false, LONG, 0).0.is_some());
}

/// Copy `parts` of 8 MiB over a path of 1 GiB/s, 20 ms away. One in eight new
/// connections gets 1 MiB/s, and the others share the rest. Returns the seconds
/// and the requests that took.
async fn copy(parts: usize, upload: bool, follow: bool) -> (f64, usize) {
    const PART: u64 = 8 * MIB;
    let budget = Arc::new(Budget::new(None, None));
    budget.configure(64, 256, false);
    let left = Arc::new(AtomicU64::new(parts as u64 * PART));
    if follow {
        let control = ControlSamples::default();
        control.observe(Duration::from_millis(20));
        let left = left.clone();
        budget.follow(Arc::new(control), move || (left.load(Relaxed), 1));
    }
    let (sent, sharing) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let seed = std::cell::Cell::new(1u32);
    let started = Instant::now();
    let copies = (0..parts).map(|_| async {
        let mut permit = budget.acquire().await;
        let mut done = 0;
        loop {
            let attempt = permit.attempt(upload, PART, done);
            sent.fetch_add(1, Relaxed);
            // As good as random, but the same each time.
            seed.set(
                seed.get()
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223),
            );
            let starved = (seed.get() >> 24).is_multiple_of(8);
            tokio::time::sleep(Duration::from_millis(40)).await;
            sharing.fetch_add(usize::from(!starved), Relaxed);
            let (mut moved, mut second) = (0, None);
            while done + moved < PART && !attempt.is_overdue() {
                tokio::time::sleep(Duration::from_millis(5)).await;
                if attempt.is_late() {
                    // Its second try connects, and then has the path nearly to itself.
                    let late = second.get_or_insert_with(|| {
                        sent.fetch_add(1, Relaxed);
                        Instant::now()
                    });
                    if late.elapsed() > Duration::from_millis(60) {
                        break;
                    }
                }
                let speed = if starved {
                    MIB
                } else {
                    1024 * MIB / sharing.load(Relaxed) as u64
                };
                attempt.moved((speed / 200) as usize);
                moved += speed / 200;
            }
            sharing.fetch_sub(usize::from(!starved), Relaxed);
            if !attempt.is_overdue() {
                attempt.succeeded();
                break;
            }
            if !upload {
                done += moved;
            }
            drop(attempt);
            permit.go_again().await;
        }
        permit.completed(PART);
        left.fetch_sub(PART, Relaxed);
    });
    futures_util::future::join_all(copies).await;
    (started.elapsed().as_secs_f64(), sent.into_inner())
}

#[tokio::test(start_paused = true)]
async fn a_copy_does_not_wait_for_starved_connections() {
    for upload in [false, true] {
        // The path could carry it in 2 seconds.
        let (alone, requests) = copy(256, upload, false).await;
        assert!(alone > 8.0 && requests == 256, "{alone} {requests}");
        let (followed, requests) = copy(256, upload, true).await;
        assert!(followed < 3.0, "{upload}: {followed} {requests}");
        assert!(requests < 256 + 64, "{upload}: {followed} {requests}");
    }
}
