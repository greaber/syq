use super::*;
use crate::s3::tuning::{ControlSamples, Policy};
use futures_util::FutureExt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

const MIB: u64 = 1 << 20;
/// The service is 20 ms away, and takes as long to find an object.
const ROUND: Duration = Duration::from_millis(20);
const ANSWER: Duration = Duration::from_millis(40);

/// A download that has `left` bytes to go, with up to `limit` requests in flight.
struct Copy {
    budget: Arc<Budget>,
    left: Arc<AtomicU64>,
    requests: Vec<Request>,
}
struct Request {
    flight: Flight,
    permit: Permit,
    /// Bytes per second once it is answered, and how many have come.
    speed: u64,
    bytes: u64,
    answered: Instant,
    /// What it has given away, and when the one that got the last piece begins.
    given: Vec<Piece>,
    helped: Option<Instant>,
}
impl Copy {
    fn new(limit: usize, left: u64) -> Self {
        Self::with(Budget::new(None, None), limit, left)
    }
    fn with(budget: Budget, limit: usize, left: u64) -> Self {
        let budget = Arc::new(budget);
        budget.configure(limit, 256, false);
        let control = ControlSamples::default();
        control.observe(ROUND);
        let left = Arc::new(AtomicU64::new(left));
        let count = left.clone();
        budget.follow(Arc::new(control), move || (count.load(Relaxed), 1));
        Self {
            budget,
            left,
            requests: Vec::new(),
        }
    }
    async fn ask(&mut self, size: u64, speed: u64) {
        let permit = self.budget.acquire().await;
        let flight = permit.flight(size, size, false, false).unwrap();
        self.requests.push(Request::new(flight, permit, speed));
    }
    /// Let the requests move for `seconds`. Those that have brought all they are to bring wait.
    async fn run(&mut self, seconds: f64) {
        for _ in 0..(seconds * 100.0) as usize {
            for request in &mut self.requests {
                request.moves(request.speed / 100);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    /// `others` requests of 8 MiB at 40 MiB/s end, and leave their connections to others.
    async fn with_idle(&mut self, others: usize) {
        for _ in 0..others {
            self.ask(8 * MIB, 40 * MIB).await;
        }
        self.run(0.25).await;
        for mut request in self.requests.split_off(self.requests.len() - others) {
            assert_eq!(request.bytes, 8 * MIB);
            request.permit.completed(8 * MIB);
            self.left.fetch_sub(8 * MIB, Relaxed);
        }
    }
    fn active(&self) -> usize {
        self.budget.state.lock().unwrap().active
    }
    fn policy(&self, change: impl FnOnce(&mut Policy)) {
        let mut state = self.budget.state.lock().unwrap();
        change(&mut state.control.as_mut().unwrap().policy);
    }
}
impl Request {
    /// One for a piece that another one gave away.
    fn takes(mut piece: Piece, speed: u64) -> Self {
        let slot = piece.slot.take().unwrap();
        let size = piece.range.end - piece.range.start;
        Self::new(piece.flight(&slot, size), slot, speed)
    }
    fn new(flight: Flight, permit: Permit, speed: u64) -> Self {
        Self {
            flight,
            permit,
            speed,
            bytes: 0,
            answered: Instant::now() + ANSWER,
            given: Vec::new(),
            helped: None,
        }
    }
    /// What it has given away since is asked for at once.
    fn gives(&mut self) {
        let cx = Context::from_waker(futures_util::task::noop_waker_ref());
        if let Some(piece) = self.flight.reads(&cx).1 {
            self.given.push(piece);
            self.helped = Some(Instant::now() + ANSWER);
        }
        if self.helped.is_some_and(|helped| helped <= Instant::now()) {
            self.flight.has_help();
        }
    }
    fn moves(&mut self, bytes: u64) {
        let bytes = if Instant::now() < self.answered {
            0
        } else {
            bytes
        };
        self.gives();
        // Others have begun by the time that it has brought all that it was to bring.
        let bytes = bytes.min(self.flight.left());
        if bytes > 0 {
            self.bytes += bytes;
            self.flight.arrived(bytes as usize);
            self.gives();
            if self.flight.left() == 0 {
                self.flight.ends();
            }
        }
    }
}

/// It goes on until the other one has begun, and that has a slot already.
#[tokio::test(start_paused = true)]
async fn a_free_slot_takes_over_from_a_request_that_crawls() {
    let mut copy = Copy::new(16, 16 * 8 * MIB);
    copy.ask(8 * MIB, MIB).await;
    copy.with_idle(15).await;
    copy.run(0.02).await;
    let [slow] = &copy.requests[..] else {
        unreachable!()
    };
    let [piece] = &slow.given[..] else {
        panic!("{}", slow.given.len());
    };
    // It moves 1 MiB in a second, and an answer takes 40 ms.
    assert_eq!(piece.range.end, 8 * MIB);
    let keeps = piece.range.start - slow.bytes;
    assert!((MIB / 50..MIB / 20).contains(&keeps), "{keeps}");
    assert!(piece.ahead.is_none());
    assert_eq!(copy.active(), 2);
}

/// Then both are done at the same time, with half of the rest each. No more than 8 MiB
/// wait in memory for what is before them.
#[tokio::test(start_paused = true)]
async fn a_request_of_the_usual_speed_shares_what_is_left() {
    for (size, least, most) in [(24, 6, 8), (200, 8, 8)] {
        let mut copy = Copy::new(16, (size + 15 * 8) * MIB);
        copy.ask(size * MIB, 40 * MIB).await;
        copy.with_idle(15).await;
        copy.run(0.02).await;
        let piece = &copy.requests[0].given[0];
        let length = piece.range.end - piece.range.start;
        assert!(piece.ahead.is_some());
        assert!((least * MIB..=most * MIB).contains(&length), "{length}");
    }
}

/// What is usual tells how fast a request will be that is not much larger. Another one only gets
/// help once its own speed shows.
#[tokio::test(start_paused = true)]
async fn what_is_usual_says_nothing_about_a_larger_request() {
    for (size, at_once) in [(16, true), (17, false)] {
        let mut copy = Copy::new(16, (size + 15 * 8) * MIB);
        copy.with_idle(15).await;
        copy.ask(size * MIB, MIB).await;
        copy.run(ANSWER.as_secs_f64() + 0.05).await;
        assert_eq!(!copy.requests[0].given.is_empty(), at_once, "{size}");
        copy.run(0.1).await;
        assert!(!copy.requests[0].given.is_empty(), "{size}");
    }
}

/// Others still get help meanwhile, also from new connections if all are slow.
#[tokio::test(start_paused = true)]
async fn a_larger_request_does_not_keep_help_from_others() {
    let mut copy = Copy::new(8, (8 * 8 + 40) * MIB);
    copy.with_idle(4).await;
    for _ in 0..4 {
        copy.ask(8 * MIB, MIB).await;
    }
    copy.run(0.3).await;
    copy.ask(40 * MIB, MIB).await;
    copy.run(ANSWER.as_secs_f64() + 0.05).await;
    let given = copy.requests.iter().map(|r| !r.given.is_empty());
    let given = Vec::from_iter(given);
    assert_eq!(given.iter().filter(|given| **given).count(), 3);
    assert!(!given[4]);
}

/// Small objects are there before their connections are up to speed, so what is usual says little
/// about a large one that moves twice as much in each round trip. Nor does what it has moved so
/// far say that it is slow, if others were fast before. Once it no longer gets faster, others
/// help.
#[tokio::test(start_paused = true)]
async fn a_request_that_still_gets_faster_needs_no_help() {
    for small in [4, 0] {
        let mut copy = Copy::new(16, 32 * MIB);
        if small == 0 {
            copy.left.fetch_add(4 * 8 * MIB, Relaxed);
            copy.with_idle(4).await;
        }
        copy.ask(32 * MIB, 0).await;
        for _ in 0..small {
            copy.ask(125_000, 1_250_000).await;
        }
        copy.run(ANSWER.as_secs_f64()).await;
        copy.requests[0].moves(10 * 1448);
        for round in 0..9 {
            for _ in 0..2 {
                let more = copy.requests[0].bytes / 2;
                copy.requests[0].moves(more);
                copy.run(0.01).await;
            }
            if round == 4 {
                for mut small in copy.requests.split_off(1) {
                    assert_eq!(small.bytes, 125_000);
                    small.permit.completed(125_000);
                }
            }
            assert!(copy.requests[0].given.is_empty(), "{small} {round}");
        }
        copy.requests[0].speed = MIB;
        copy.run(0.3).await;
        assert!(!copy.requests[0].given.is_empty(), "{small}");
    }
}

/// A service that refuses requests gets no more than it takes, either.
#[tokio::test(start_paused = true)]
async fn nothing_is_given_away_unless_a_slot_has_nothing_else_to_do() {
    for case in ["", "more to ask for", "no slot", "refused"] {
        let mut copy = Copy::new(16, (8 + 12 + 14 * 8) * MIB);
        copy.ask(8 * MIB, MIB).await;
        // This one is done soon after the others.
        copy.ask(12 * MIB, 40 * MIB).await;
        copy.with_idle(14).await;
        match case {
            "more to ask for" => copy.left.store(20_000 * MIB, Relaxed),
            "no slot" => copy.budget.state.lock().unwrap().limit = 2,
            "refused" => {
                // It has no room for a second one, and says to wait.
                let permit = copy.budget.acquire().await;
                let wait = Duration::from_secs(1);
                let refused = async { crate::s3::tuning::attempted(Some(503), wait) };
                permit.run(refused).await;
                assert!(!copy.budget.state.lock().unwrap().admits(Instant::now()));
            }
            _ => {}
        }
        copy.run(0.08).await;
        assert_eq!(
            copy.requests[0].given.is_empty(),
            !case.is_empty(),
            "{case}"
        );
    }
}

/// Long before the end, a slot that is free will soon be needed, and usually none is. Otherwise,
/// there could be ever more requests that would last longer than the copy. So such a request
/// has to do with its own slot. But a new connection would often not get more, so it has some
/// time to come back.
#[tokio::test(start_paused = true)]
async fn a_request_that_crawls_is_replaced_long_before_the_end() {
    for (speed, seconds, replaced) in [
        (MIB / 10, 0.4, false),
        (MIB / 10, 0.9, true),
        (MIB, 0.9, false),
    ] {
        for free in [0, 1] {
            let mut copy = Copy::new(4 + free, 4000 * MIB);
            copy.with_idle(4).await;
            copy.ask(8 * MIB, speed).await;
            for _ in 0..3 {
                copy.ask(800 * MIB, 40 * MIB).await;
            }
            copy.run(seconds).await;
            let given: Vec<_> = copy.requests.iter().map(|r| r.given.len()).collect();
            assert_eq!(
                given,
                [usize::from(replaced), 0, 0, 0],
                "{speed} {seconds} {free}"
            );
            for piece in &copy.requests[0].given {
                assert_eq!(piece.slot.is_some(), free > 0);
                assert_eq!(piece.range.end, 8 * MIB);
            }
        }
    }
}

/// A path or a service may be so uneven that some request is always slow. One for each range
/// helps at most, and a few more.
#[tokio::test(start_paused = true)]
async fn only_so_many_requests_help() {
    let mut copy = Copy::new(16, 16 * 8 * MIB);
    copy.ask(8 * MIB, MIB / 10).await;
    copy.with_idle(15).await;
    let helps = |copy: &Copy| copy.budget.state.lock().unwrap().relief.helps;
    assert_eq!(helps(&copy), HELPS + 16);
    for left in [1, 0, 1] {
        copy.budget.state.lock().unwrap().relief.helps = left;
        copy.run(0.3).await;
        let slow = copy.requests.last_mut().unwrap();
        assert_eq!(slow.given.len(), left);
        let given = std::mem::take(&mut slow.given);
        let slow = given
            .into_iter()
            .map(|piece| Request::takes(piece, MIB / 10));
        copy.requests.extend(slow);
        assert_eq!(helps(&copy), 0);
    }
}

/// An object may have fewer requests in flight than the copy, so that slots are free all the
/// time. That is not the end, and nobody needs help.
#[tokio::test(start_paused = true)]
async fn free_slots_are_not_the_end() {
    let mut copy = Copy::new(64, 4000 * MIB);
    for i in 0..4 {
        copy.ask(8 * MIB, (40 - i) * MIB).await;
    }
    for _ in 0..50 {
        copy.run(0.05).await;
        for i in 0..4 {
            assert!(copy.requests[i].given.is_empty());
            if copy.requests[i].bytes == 8 * MIB {
                let mut request = copy.requests.remove(i);
                request.permit.completed(8 * MIB);
                copy.left.fetch_sub(8 * MIB, Relaxed);
                drop(request);
                copy.ask(8 * MIB, 39 * MIB).await;
            }
        }
    }
}

/// A request may have to wait for others that bring what it gave away. That is not its speed.
#[tokio::test(start_paused = true)]
async fn waiting_for_others_does_not_count() {
    let mut copy = Copy::new(16, 8 * MIB);
    copy.ask(8 * MIB, 40 * MIB).await;
    copy.run(0.1).await;
    copy.requests[0].flight.gives_away(MIB);
    copy.run(3.0).await;
    let brought = copy.requests[0].flight.brought();
    copy.requests.clear();
    let state = copy.budget.state.lock().unwrap();
    let (bytes, speed) = state.relief.speeds[0];
    assert!(brought < 4 * MIB && bytes == brought as f64);
    assert!(speed > 20.0 * MIB as f64, "{speed}");
}

/// One that is nearly done is faster than an answer, and one that has brought all that it
/// is to bring has nothing to give.
#[tokio::test(start_paused = true)]
async fn what_ends_soon_stays() {
    for (size, stays) in [(1024, true), (1300, true), (3000, false)] {
        let mut copy = Copy::new(16, 15 * 8 * MIB + (size << 10));
        copy.ask(size << 10, 5 * MIB).await;
        copy.with_idle(15).await;
        copy.run(0.2).await;
        assert_eq!(copy.requests[0].given.is_empty(), stays, "{size}");
    }
}

/// All of a small one is there soon once it is answered.
#[tokio::test(start_paused = true)]
async fn a_small_request_gives_nothing_away() {
    let mut copy = Copy::new(16, 15 * 8 * MIB + 1000);
    copy.with_idle(15).await;
    copy.ask(1000, 100).await;
    assert!(!copy.requests[0].flight.answered(false));
    copy.run(3.0).await;
    assert!(copy.requests[0].given.is_empty());
}

/// The first request for an object has often been answered before anything follows it. That
/// was no quick answer.
#[tokio::test(start_paused = true)]
async fn an_answer_that_is_there_took_as_long_as_others() {
    let copy = Copy::new(16, 8 * MIB);
    let permit = copy.budget.acquire().await;
    tokio::time::sleep(ANSWER).await;
    let flight = permit.flight(8 * MIB, 8 * MIB, true, false).unwrap();
    flight.arrived(8 << 20);
    drop(flight);
    let state = copy.budget.state.lock().unwrap();
    let waited = median(&state.relief.waits).unwrap();
    assert!((waited - ANSWER.as_secs_f64()).abs() < 0.001, "{waited}");
}

/// The connection is not to blame if the disk is slow.
#[tokio::test(start_paused = true)]
async fn time_spent_on_the_disk_does_not_count() {
    for disk in [true, false] {
        let mut copy = Copy::new(16, 15 * 8 * MIB + 3 * MIB);
        copy.with_idle(15).await;
        copy.ask(3 * MIB, 0).await;
        let flight = &copy.requests[0].flight;
        let cx = Context::from_waker(futures_util::task::noop_waker_ref());
        let mut given = false;
        // It moves a tenth of what the others did. One of both takes most of the time.
        for _ in 0..6 {
            if !disk {
                given |= flight.reads(&cx).1.is_some();
            }
            tokio::time::sleep(Duration::from_millis(90)).await;
            given |= flight.reads(&cx).1.is_some();
            tokio::time::sleep(Duration::from_millis(10)).await;
            flight.arrived((40 * MIB / 100) as usize);
        }
        assert_eq!(given, !disk);
    }
}

/// The one that took over may turn out to be slow as well.
#[tokio::test(start_paused = true)]
async fn a_piece_can_be_given_away_in_turn() {
    let mut copy = Copy::new(16, 16 * 8 * MIB);
    copy.ask(8 * MIB, MIB).await;
    copy.with_idle(15).await;
    copy.run(0.02).await;
    let piece = copy.requests[0].given.pop().unwrap();
    let size = piece.range.end - piece.range.start;
    copy.requests.push(Request::takes(piece, MIB / 2));
    copy.run(0.3).await;
    assert_eq!(copy.requests[1].given[0].range.end, size);
    // The first one has brought all of its part by now.
    assert!(copy.requests[0].given.is_empty());
}

/// What failed counts as left for good. A slot that stays free shows that nobody needs it.
#[tokio::test(start_paused = true)]
async fn a_failed_file_does_not_keep_others_from_giving_anything_away() {
    let mut copy = Copy::new(16, 100_000 * MIB);
    copy.ask(8 * MIB, MIB).await;
    copy.with_idle(15).await;
    copy.run(0.05).await;
    assert!(copy.requests[0].given.is_empty());
    copy.run(0.15).await;
    assert_eq!(copy.requests[0].given.len(), 1);
}

/// What comes ahead of its turn takes memory, so only so much is given away for that. Without
/// room, another one can take over a slow request. It would not save anything with others.
#[tokio::test(start_paused = true)]
async fn only_so_much_waits_in_memory() {
    let mut copy = Copy::new(32, 12 * 200 * MIB + 2 * 64 * MIB + 18 * 8 * MIB);
    for _ in 0..12 {
        copy.ask(200 * MIB, 40 * MIB).await;
    }
    for speed in [8, 16] {
        copy.ask(64 * MIB, speed * MIB).await;
    }
    copy.with_idle(18).await;
    copy.run(0.02).await;
    let given = |requests: &[Request]| -> Vec<bool> {
        let given = requests.iter().flat_map(|request| &request.given);
        given.map(|piece| piece.ahead.is_some()).collect()
    };
    assert_eq!(given(&copy.requests[..12]), [true; 8]);
    assert_eq!(given(&copy.requests[12..]), [false; 2]);
    assert_eq!(copy.active(), 14 + 10);
}

/// It need not be sooner than the others.
#[tokio::test(start_paused = true)]
async fn a_slow_request_stays_if_it_is_done_before_the_copy_can_be() {
    for (rest, gives) in [(8, false), (64, true)] {
        let mut copy = Copy::new(32, 14 * 200 * MIB + rest * MIB + 17 * 8 * MIB);
        for _ in 0..14 {
            copy.ask(200 * MIB, 40 * MIB).await;
        }
        copy.ask(rest * MIB, 8 * MIB).await;
        copy.with_idle(17).await;
        copy.run(0.1).await;
        assert_eq!(!copy.requests[14].given.is_empty(), gives, "{rest}");
    }
}

/// While all of them share a path that is full, more requests only make each slower. A slow
/// one gets more of it once others are done. If it does not, it gets help.
#[tokio::test(start_paused = true)]
async fn nobody_helps_on_a_full_path_until_others_are_done() {
    let mut copy = Copy::new(16, 16 * 8 * MIB);
    for _ in 0..14 {
        copy.ask(8 * MIB, 2 * MIB).await;
    }
    copy.ask(4 * MIB, MIB / 4).await;
    // This one is done first, and shows what is usual.
    copy.ask(MIB, 2 * MIB).await;
    copy.run(0.6).await;
    let mut first = copy.requests.pop().unwrap();
    first.permit.completed(MIB);
    copy.left.store(14 * 8 * MIB + 4 * MIB, Relaxed);
    drop(first);
    copy.run(2.0).await;
    assert!(copy.requests.iter().all(|request| request.given.is_empty()));
    let slow = copy.requests.pop().unwrap();
    copy.requests.clear();
    copy.left.store(4 * MIB, Relaxed);
    copy.requests.push(slow);
    copy.run(0.5).await;
    assert!(!copy.requests[0].given.is_empty());
}

/// A new connection would not get more of a full path than a slow one does, so slots stay free.
/// One that has nothing more to do is up to speed, but helps only once.
#[tokio::test(start_paused = true)]
async fn only_an_idle_connection_helps_at_the_end() {
    for ends in [true, false] {
        let mut copy = Copy::new(16, (14 * 8 + 2 * 8 + 12 + 12 * 40) * MIB);
        copy.with_idle(14).await;
        for _ in 0..2 {
            copy.ask(8 * MIB, MIB).await;
        }
        for size in [12].into_iter().chain([40; 12]) {
            copy.ask(size * MIB, 40 * MIB).await;
        }
        copy.budget.state.lock().unwrap().limit = 15;
        copy.run(0.4).await;
        assert_eq!(copy.requests[2].bytes, 12 * MIB);
        copy.budget.state.lock().unwrap().limit = 18;
        if ends {
            copy.left.fetch_sub(12 * MIB, Relaxed);
            drop(copy.requests.remove(2));
        }
        copy.run(0.4).await;
        let given = |copy: &Copy| [0, 1].map(|i| copy.requests[i].given.len());
        assert_eq!(given(&copy).iter().sum::<usize>(), usize::from(ends));
        copy.requests.truncate(2);
        copy.left.store(2 * 8 * MIB, Relaxed);
        copy.run(0.05).await;
        assert_eq!(given(&copy), [1, 1]);
    }
}

/// Nobody is about to leave a connection that is up to speed then.
#[tokio::test(start_paused = true)]
async fn new_connections_help_if_all_are_slow() {
    let mut copy = Copy::new(8, 9 * 8 * MIB);
    copy.with_idle(4).await;
    for _ in 0..5 {
        copy.ask(8 * MIB, MIB).await;
    }
    assert_eq!(copy.budget.state.lock().unwrap().relief.idle, 0);
    copy.run(0.3).await;
    let given = copy.requests.iter().filter(|r| !r.given.is_empty()).count();
    assert_eq!(given, 3);
}

/// They would be done sooner than one that has yet to come up to speed.
#[tokio::test(start_paused = true)]
async fn new_connections_do_not_help_for_a_moment() {
    for (size, helped) in [(4 * MIB, false), (8 * MIB, true)] {
        let mut copy = Copy::new(8, 4 * 8 * MIB + 5 * size);
        copy.with_idle(4).await;
        for _ in 0..5 {
            copy.ask(size, 10 * MIB).await;
        }
        copy.run(0.5).await;
        let given = copy
            .requests
            .iter()
            .any(|request| !request.given.is_empty());
        assert_eq!(given, helped, "{size}");
    }
}

/// If all that took over are slow, the path is. Then each keeps half. But if another one was as
/// fast as usual meanwhile, those just get little of the path, and keep next to nothing.
#[tokio::test(start_paused = true)]
async fn the_path_is_not_slow_if_another_request_is_fast() {
    for case in ["none is", "one was before", "one is"] {
        let mut copy = Copy::new(17, 17 * 8 * MIB);
        for _ in 0..3 {
            copy.ask(8 * MIB, MIB / 10).await;
        }
        // It waits for others to bring the rest of its range, and ends long after it is done.
        copy.ask(8 * MIB, 40 * MIB).await;
        copy.with_idle(13).await;
        let mut before = copy.requests.pop();
        copy.run(0.05).await;
        let slow = copy.requests.iter_mut();
        let given: Vec<_> = slow.flat_map(|slow| slow.given.drain(..)).collect();
        assert_eq!(given.len(), 3);
        let slow = given.into_iter().map(|piece| Request::takes(piece, MIB));
        copy.requests.extend(slow);
        if case == "one is" {
            copy.left.fetch_add(2 * MIB, Relaxed);
            copy.ask(2 * MIB, 40 * MIB).await;
        }
        copy.run(0.1).await;
        for mut fast in copy.requests.drain(6..) {
            assert_eq!(fast.bytes, 2 * MIB);
            fast.permit.completed(2 * MIB);
            copy.left.fetch_sub(2 * MIB, Relaxed);
        }
        if let Some(before) = before.take_if(|_| case == "one was before") {
            assert_eq!(before.bytes, 8 * MIB);
            copy.left.fetch_sub(8 * MIB, Relaxed);
        }
        copy.run(0.4).await;
        for slow in &copy.requests[3..] {
            let ahead = slow.given.last().unwrap().ahead.is_some();
            assert_eq!(ahead, case != "one is", "{case}");
        }
    }
}

/// The user may limit the requests for one object. Then another one replaces a request that
/// crawls, and others stay.
#[tokio::test(start_paused = true)]
async fn a_request_can_be_replaced_if_its_object_may_have_no_more() {
    for (speed, replaced) in [(1, true), (40, false)] {
        let mut copy = Copy::new(16, 16 * 8 * MIB);
        let permit = copy.budget.acquire().await;
        let flight = permit.flight(64 * MIB, 8 * MIB, false, true).unwrap();
        copy.requests
            .push(Request::new(flight, permit, speed * MIB));
        copy.with_idle(15).await;
        copy.run(0.05).await;
        let request = &copy.requests[0];
        assert_eq!(request.given.len(), usize::from(replaced));
        for piece in &request.given {
            assert_eq!(piece.range.start, request.bytes);
        }
    }
}

/// A request goes on beyond what it was to bring until others have begun. If those fail, it
/// brings that as well.
#[tokio::test(start_paused = true)]
async fn a_request_goes_on_until_others_begin() {
    let mut copy = Copy::new(16, 8 * MIB);
    copy.ask(8 * MIB, 0).await;
    let flight = &copy.requests[0].flight;
    let cx = Context::from_waker(futures_util::task::noop_waker_ref());
    assert_eq!(flight.reads(&cx).0, None);
    flight.gives_away(1000);
    flight.arrived(5000);
    let (beyond, piece) = flight.reads(&cx);
    assert_eq!((beyond, piece.unwrap().range), (Some(4000), 1000..8 * MIB));
    flight.takes_back(8 * MIB - 1000, true);
    assert_eq!((flight.reads(&cx).0, flight.shares()), (None, false));
    flight.gives_away(1000);
    flight.arrived(1000);
    flight.arrived(500);
    assert_eq!(flight.reads(&cx).0, Some(500));
    assert_eq!((flight.ends(), flight.brought()), (500, 6500));
}

/// Another thread may give away more just when the reader finds that the last one has begun.
#[tokio::test(start_paused = true)]
async fn nothing_is_given_away_before_the_last_one_has_begun() {
    let mut copy = Copy::new(16, 8 * MIB);
    copy.ask(8 * MIB, 0).await;
    let flight = &copy.requests[0].flight;
    let cx = Context::from_waker(futures_util::task::noop_waker_ref());
    let reads = || flight.reads(&cx).1.map(|piece| piece.range);
    flight.gives_away(5 * MIB);
    assert!(!flight.may_give(MIB, false));
    assert_eq!(reads(), Some(5 * MIB..8 * MIB));
    assert!(!flight.may_give(MIB, false));
    flight.has_help();
    flight.gives_away(3 * MIB);
    // That is still about the first one.
    flight.has_help();
    assert!(!flight.may_give(MIB, false));
    assert_eq!(reads(), Some(3 * MIB..5 * MIB));
    flight.has_help();
    flight.gives_away(MIB);
}

/// Nobody else is about to leave a slot, so a request that crawls has to do with its own.
#[tokio::test(start_paused = true)]
async fn the_last_request_is_replaced_if_there_is_no_slot() {
    for (speed, replaced) in [(1, true), (40, false)] {
        let mut copy = Copy::new(1, 3 * 8 * MIB);
        for _ in 0..2 {
            copy.with_idle(1).await;
        }
        copy.ask(8 * MIB, speed * MIB).await;
        copy.run(0.18).await;
        let request = &copy.requests[0];
        assert_eq!(request.given.len(), usize::from(replaced), "{speed}");
        for piece in &request.given {
            assert!(piece.slot.is_none() && piece.range == (request.bytes..8 * MIB));
        }
        assert_eq!(copy.active(), 1);
    }
}

/// The range may fail before anybody asks for what it gave away.
#[tokio::test(start_paused = true)]
async fn the_slot_for_a_piece_that_nobody_asks_for_is_free_again() {
    let mut copy = Copy::new(16, 16 * 8 * MIB);
    copy.ask(8 * MIB, MIB).await;
    copy.with_idle(15).await;
    // Nobody reads from it any more.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(copy.active(), 2);
    copy.requests.clear();
    assert_eq!(copy.active(), 0);
}

/// Counts that the user fixed stay as they are, and so does a copy with a bandwidth limit.
#[tokio::test(start_paused = true)]
async fn what_is_followed() {
    for (fixed, limited) in [(None, false), (Some(16), false), (None, true)] {
        let budget = Arc::new(Budget::new(fixed, None));
        if !limited {
            budget.follow(Arc::default(), || (8 * MIB, 1));
        }
        let permit = budget.acquire().await;
        let flight = permit.flight(8 * MIB, 8 * MIB, false, false);
        assert_eq!(flight.is_some(), fixed.is_none() && !limited);
    }
}

/// A copy whose limit can grow, with much left.
fn growing(limit: usize) -> Copy {
    Copy::with(Budget::new(None, None), limit, 100_000 * MIB)
}
impl Copy {
    fn limit(&self) -> usize {
        self.budget.limit()
    }
    /// Ask for `size` bytes with each free slot. Each moves what `speed` gives for its place.
    async fn fill(&mut self, size: u64, speed: impl Fn(usize) -> u64) {
        while self.active() < self.limit() {
            self.ask(size, speed(self.requests.len())).await;
        }
    }
    /// Go on for `seconds` with requests for `size` bytes. All that have been answered share
    /// `path` bytes per second.
    async fn share(&mut self, seconds: f64, size: u64, path: u64) {
        for _ in 0..(seconds * 100.0) as usize {
            self.fill(size, |_| 0).await;
            let answered = |request: &&Request| request.answered <= Instant::now();
            let sharing = self.requests.iter().filter(answered).count().max(1);
            let all = self.requests.iter_mut();
            all.for_each(|request| request.speed = path / sharing as u64);
            self.run(0.01).await;
            self.requests.retain_mut(|request| {
                let done = request.bytes == size;
                if done {
                    request.permit.completed(size);
                }
                !done
            });
        }
    }
}

/// The first requests take 6 seconds here. It need not take that long to find that out.
#[tokio::test(start_paused = true)]
async fn twice_as_many_if_each_connection_is_limited_by_itself() {
    let mut copy = growing(16);
    copy.fill(64 * MIB, |_| 10 * MIB).await;
    copy.run(0.25).await;
    assert_eq!(copy.limit(), 32);
    // That holds, but it only shows once the new ones move something.
    copy.fill(64 * MIB, |_| 10 * MIB).await;
    copy.run(0.1).await;
    assert_eq!(copy.limit(), 32);
    copy.run(0.15).await;
    assert_eq!(copy.limit(), 64);
    // Now they share a path that is full.
    copy.fill(64 * MIB, |_| 5 * MIB).await;
    let all = copy.requests.iter_mut();
    all.for_each(|request| request.speed = 5 * MIB);
    copy.run(2.0).await;
    assert_eq!(copy.limit(), 64);
    // Whether that paid is not judged by those that were sent before.
    copy.requests.pop();
    let judged = {
        let state = copy.budget.state.lock().unwrap();
        state.control.as_ref().unwrap().window.start
    };
    assert!(judged.is_none());
    // The ceiling holds, and nothing doubles beyond one that was raised since.
    for (limit, most, raised, after) in [(16, 24, 24, 24), (256, 256, 512, 256)] {
        let mut copy = growing(limit);
        copy.budget.configure(limit, most, false);
        copy.budget.fit(raised, 1);
        copy.fill(64 * MIB, |_| 10 * MIB).await;
        copy.run(0.25).await;
        assert_eq!(copy.limit(), after);
    }
}

/// Connections that share a full path differ, and new ones may all be about to be faster.
#[tokio::test(start_paused = true)]
async fn the_limit_stays_as_long_as_that_is_not_sure() {
    for case in [
        "differ",
        "rise",
        "few",
        "free slots",
        "nearly done",
        "ending",
        "crawl beside others",
        "others show nothing",
        "others wait",
        "gradual",
        "refused",
    ] {
        let limit = if case == "few" { 7 } else { 16 };
        let mut copy = growing(limit);
        let (mut size, mut seconds) = (64 * MIB, 3.0);
        match case {
            // By plan, or as a change has been undone.
            "gradual" => copy.policy(|policy| policy.settled = true),
            "refused" => copy.policy(Policy::refused),
            "nearly done" => {
                (size, seconds) = (2 * MIB, 0.23);
                copy.left.store(40 * MIB, Relaxed);
            }
            "ending" => copy.left.store(16 * size, Relaxed),
            "rise" => seconds = 0.3,
            _ => {}
        }
        let speed = |place| match case {
            "differ" => (2 + place as u64 % 8) * MIB,
            "rise" => 100 << 10,
            _ => 10 * MIB,
        };
        copy.fill(size, speed).await;
        match case {
            "free slots" => copy.requests.truncate(12),
            // The service may only work on so many.
            "others wait" => {
                let later = Instant::now() + Duration::from_secs(60);
                let others = copy.requests[10..].iter_mut();
                others.for_each(|request| request.answered = later);
            }
            _ => {}
        }
        for _ in 0..(seconds / 0.02) as usize {
            copy.run(0.02).await;
            // They come and go too fast to tell. The rest crawls, or moves as much.
            let others = match case {
                "crawl beside others" => 20 * MIB,
                "others show nothing" => MIB / 5,
                _ => 0,
            };
            if others > 0 {
                copy.requests.truncate(if others > MIB { 12 } else { 8 });
                let rest = copy.requests.len();
                copy.fill(others, |_| 0).await;
                for other in &mut copy.requests[rest..] {
                    other.flight.arrived(others as usize);
                }
            }
            if case == "rise" {
                let all = copy.requests.iter_mut();
                all.for_each(|request| request.speed = request.speed * 4 / 3);
            }
        }
        assert_eq!(copy.limit(), limit, "{case}");
    }
}

/// Those that came last may not have been answered yet, or others that are not followed may
/// have their slots, as comparisons do.
#[tokio::test(start_paused = true)]
async fn the_same_requests_do_not_double_the_limit_twice() {
    let mut copy = growing(16);
    copy.fill(64 * MIB, |_| 10 * MIB).await;
    copy.run(0.25).await;
    assert_eq!(copy.limit(), 32);
    let mut others = Vec::new();
    while copy.active() < 32 {
        others.push(copy.budget.acquire().await);
    }
    copy.run(2.0).await;
    assert_eq!(copy.limit(), 32);
}

/// The service may take long to find an object. The requests know that before any has ended.
#[tokio::test(start_paused = true)]
async fn a_long_wait_for_answers_does_not_make_doubling_look_useless() {
    let mut copy = growing(16);
    let mut limits = vec![16];
    for _ in 0..400 {
        while copy.active() < copy.limit() {
            copy.ask(4 * MIB, 20 * MIB).await;
            let request = copy.requests.last_mut().unwrap();
            request.answered = Instant::now() + Duration::from_millis(300);
        }
        copy.run(0.01).await;
        copy.requests.retain_mut(|request| {
            let done = request.bytes == 4 * MIB;
            if done {
                request.permit.completed(4 * MIB);
            }
            !done
        });
        limits.extend(Some(copy.limit()).filter(|limit| limits.last() != Some(limit)));
    }
    assert_eq!(limits, [16, 32, 64, 128, 256]);
}

/// Connections can also be alike on a full path. Then a whole round of requests shows that
/// twice as many moved no more, as after any other step.
#[tokio::test(start_paused = true)]
async fn doubling_early_is_undone_if_it_does_not_pay() {
    for size in [MIB, 2 * MIB, 8 * MIB] {
        let mut copy = growing(16);
        let started = Instant::now();
        let mut limits = Vec::new();
        for limit in [16, 32] {
            while copy.limit() == limit {
                copy.share(0.05, size, 100 * MIB).await;
            }
            limits.push((copy.limit(), started.elapsed().as_secs_f64()));
        }
        let [(doubled, early), (undone, _)] = limits[..] else {
            unreachable!()
        };
        assert!(doubled == 32 && early < 0.5, "{size} {limits:?}");
        assert!(undone <= 24, "{size} {limits:?}");
    }
}

/// Copy 256 parts of 8 MiB over a path of 1 GiB/s, 20 ms away, with 64 slots. One in eight
/// connections gets 1 MiB/s, and the others share the rest, which is a tenth after
/// `slower` seconds. Returns the seconds and the requests that took.
async fn copy(follow: bool, slower: f64) -> (f64, usize) {
    const PART: u64 = 8 * MIB;
    struct Path {
        sharing: AtomicUsize,
        asked: AtomicUsize,
        started: Instant,
        slower: f64,
    }
    impl Path {
        /// Bring a whole part, or a piece of one, and what others bring of that.
        fn bring(
            self: Arc<Self>,
            work: Result<Permit, Piece>,
        ) -> futures_util::future::BoxFuture<'static, ()> {
            async move {
                let (slot, size, flight) = match work {
                    Ok(slot) => {
                        let flight = slot.flight(PART, PART, false, false);
                        (slot, PART, flight)
                    }
                    Err(mut piece) => {
                        let slot = piece.slot.take().unwrap();
                        let size = piece.range.end - piece.range.start;
                        let flight = piece.flight(&slot, size);
                        (slot, size, Some(flight))
                    }
                };
                // As good as random, but the same each time.
                let nth = self.asked.fetch_add(1, Relaxed);
                let starved = ((nth * 2_654_435_761) >> 7).is_multiple_of(8);
                tokio::time::sleep(ANSWER).await;
                self.sharing.fetch_add(usize::from(!starved), Relaxed);
                let mut slot = Some(slot);
                let (mut bytes, mut left, mut others) = (0, size, Vec::new());
                let mut helped = None;
                while left > 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let slower = self.started.elapsed().as_secs_f64() > self.slower;
                    let path = if slower { 102 } else { 1024 } * MIB;
                    let speed = match starved {
                        true => MIB,
                        false => path / self.sharing.load(Relaxed) as u64,
                    };
                    let moved = (speed / 200).min(left);
                    (bytes, left) = (bytes + moved, left - moved);
                    let Some(flight) = &flight else { continue };
                    flight.arrived(moved as usize);
                    let cx = Context::from_waker(futures_util::task::noop_waker_ref());
                    let (_, given) = flight.reads(&cx);
                    left = flight.left();
                    others.extend(given.map(|mut piece| {
                        piece.slot = piece.slot.take().or_else(|| slot.take());
                        helped = Some(Instant::now() + ANSWER);
                        tokio::spawn(self.clone().bring(Err(piece)))
                    }));
                    if helped.is_some_and(|helped| helped <= Instant::now()) {
                        flight.has_help();
                    }
                }
                self.sharing.fetch_sub(usize::from(!starved), Relaxed);
                slot.iter_mut().for_each(|slot| slot.completed(bytes));
                drop(slot);
                for other in others {
                    other.await.unwrap();
                }
            }
            .boxed()
        }
    }
    let budget = Arc::new(Budget::new(None, None));
    budget.configure(64, 64, false);
    let left = Arc::new(AtomicU64::new(256 * PART));
    if follow {
        let control = ControlSamples::default();
        control.observe(ROUND);
        let left = left.clone();
        budget.follow(Arc::new(control), move || (left.load(Relaxed), 1));
    }
    let path = Arc::new(Path {
        sharing: AtomicUsize::new(0),
        asked: AtomicUsize::new(0),
        started: Instant::now(),
        slower,
    });
    let parts = (0..256).map(|_| async {
        let slot = budget.acquire().await;
        path.clone().bring(Ok(slot)).await;
        left.fetch_sub(PART, Relaxed);
    });
    futures_util::future::join_all(parts).await;
    let took = path.started.elapsed().as_secs_f64();
    (took, path.asked.load(Relaxed))
}

#[tokio::test(start_paused = true)]
async fn a_copy_does_not_wait_for_starved_connections() {
    // The path could carry it in 2 seconds.
    let (alone, requests) = copy(false, f64::INFINITY).await;
    assert!(alone > 8.0 && requests == 256, "{alone} {requests}");
    let (shared, requests) = copy(true, f64::INFINITY).await;
    assert!(shared < 2.8, "{shared} {requests}");
    assert!(requests < 256 + 128, "{shared} {requests}");
}

/// Nobody can tell at once that it is the path, and not some connections.
#[tokio::test(start_paused = true)]
async fn a_copy_loses_nothing_if_the_path_slows_down_for_all() {
    let (alone, _) = copy(false, 1.9).await;
    let (shared, requests) = copy(true, 1.9).await;
    assert!(shared <= alone, "{alone} {shared} {requests}");
    assert!(requests < 256 + 192, "{alone} {shared} {requests}");
}
