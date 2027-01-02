use super::*;

/// What a line and a service do with the first connections.
struct Path {
    /// Bytes a second, and the round trip.
    speed: f64,
    round: f64,
    /// Each packet can take up to so much longer.
    varies: f64,
    /// How far apart this machine starts them, and how long the service computes for each.
    apart: f64,
    computes: f64,
    /// So many go on to TLS.
    on: usize,
}
const FAR: Path = Path {
    speed: 1e9,
    round: 0.15,
    varies: 0.0002,
    apart: 2e-6,
    computes: 0.0,
    on: TOGETHER,
};

impl Path {
    /// When each of these arrives that leaves `at` such a time, with so many `bytes`.
    fn carries(&self, at: &[f64], bytes: f64, computes: f64, seed: &mut u64) -> Vec<f64> {
        let (mut line, mut service) = (0f64, 0f64);
        let mut random = || {
            *seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (*seed >> 33) as f64 / (1u64 << 31) as f64
        };
        let arrive = at.iter().map(|at| {
            service = service.max(at + self.round / 2.0) + computes;
            line = line.max(service) + bytes / self.speed;
            line + self.round / 2.0 + self.varies * random()
        });
        arrive.collect()
    }

    /// The first ones as the lanes see them, by then or once some are ready.
    fn first(&self, seed: u64) -> Line {
        let (line, now) = (Line::new(), Instant::now());
        let mut seed = seed;
        let started: Vec<_> = (0..TOGETHER).map(|n| n as f64 * self.apart).collect();
        let there = self.carries(&started, ANSWER, 0.0, &mut seed);
        // They go on as they are accepted, and the line carries them in that order.
        let mut order: Vec<_> = (0..self.on).collect();
        order.sort_by(|a, b| there[*a].total_cmp(&there[*b]));
        let on: Vec<_> = order.iter().map(|n| there[*n]).collect();
        let carried = self.carries(&on, HANDSHAKE, self.computes, &mut seed);
        let mut ready = vec![0.0; self.on];
        for (n, at) in order.iter().zip(carried) {
            ready[*n] = at;
        }
        // All of them together, in the order in which their last packets come.
        let mut done = ready.clone();
        done.sort_unstable_by(f64::total_cmp);
        let bytes = |at: f64| {
            let whole = done.iter().filter(|done| **done <= at).count();
            (whole as f64 * HANDSHAKE) as u64
        };
        let at = |seconds: f64| now + Duration::from_secs_f64(seconds);
        let first = (0..TOGETHER).map(|n| Times {
            started: Some(now + Duration::from_secs_f64(started[n])),
            answer: Some(there[n] - started[n]),
            began: (n < self.on).then(|| at(there[n])),
            handshake: ready.get(n).map(|ready| ready - there[n]),
            ready: ready.get(n).map(|ready| (at(*ready), bytes(*ready))),
            failed: false,
        });
        line.state.lock().unwrap().first = first.collect();
        line
    }
}

/// How many connections it is worth to open after the answers, once a few are ready, and after all of
/// the first ones. The second is nothing if the few do not tell.
fn rooms(path: &Path, serves: f64) -> Vec<(usize, Option<usize>, usize)> {
    let serves = Duration::from_secs_f64(serves);
    let each = (1..=20).map(|seed| {
        let line = path.first(seed * 7_919);
        let by = |cost: Cost| {
            line.state.lock().unwrap().cost = cost;
            line.room(Some(serves))
        };
        let costs = {
            let state = line.state.lock().unwrap();
            (
                state.by_answers(),
                state.by_handshakes(FEW).unwrap(),
                state.by_handshakes(TOGETHER).unwrap(),
            )
        };
        let few = matches!(costs.1, Cost::Speed(_)).then(|| by(costs.1));
        (by(costs.0), few, by(costs.2))
    });
    each.collect()
}

#[test]
fn a_fast_line_has_room_for_any_number() {
    for (round, varies) in [
        (0.15, 0.0002),
        (0.15, 0.005),
        (0.02, 0.0002),
        (0.0005, 0.00002),
    ] {
        let path = Path {
            round,
            varies,
            ..FAR
        };
        for found in rooms(&path, 0.022) {
            let any = (usize::MAX, None, usize::MAX);
            assert_eq!(found, any, "{round} s away, +- {varies} s");
        }
    }
}

#[test]
fn a_slow_line_has_room_for_as_many_as_keep_it_busy() {
    // Megabits a second, and about how many were best there when the service took 22 ms.
    for (speed, best) in [(20.0, 16.0..=32.0), (100.0, 60.0..=128.0)] {
        for (round, varies) in [(0.02, 0.0002), (0.15, 0.0002)] {
            let speed = speed * 1e6 / 8.0;
            let path = Path {
                speed,
                round,
                varies,
                ..FAR
            };
            for (early, few, late) in rooms(&path, 0.022) {
                let about = best.start() * 0.7..=best.end() * 1.5;
                assert!(
                    about.contains(&(early as f64)),
                    "{early} of {best:?}, {round} s away"
                );
                for found in [few.expect("it is slow"), late] {
                    assert!(
                        best.contains(&(found as f64)),
                        "{found} of {best:?}, {round} s"
                    );
                }
            }
        }
    }
    // A service that takes longer needs more of them.
    let path = Path {
        speed: 2.5e6,
        ..FAR
    };
    let late = |serves| rooms(&path, serves)[0].2;
    assert!(
        late(0.17) > 6 * late(0.022),
        "{} and {}",
        late(0.17),
        late(0.022)
    );
}

/// A line that is held to a speed may let a few packets pass at once. Then only handshakes show it.
#[test]
fn answers_are_no_proof_of_a_fast_line() {
    let line = Path {
        speed: 2.5e6,
        ..FAR
    }
    .first(1);
    let state = &mut *line.state.lock().unwrap();
    for times in &mut state.first {
        times.answer = Some(0.15);
    }
    state.cost = state.by_answers();
    assert_eq!(state.cost, Cost::Little);
    assert!(matches!(state.by_handshakes(FEW), Some(Cost::Speed(_))));
}

/// The line is fast, but each handshake takes the service some milliseconds.
#[test]
fn a_small_service_gets_few_connections() {
    let path = Path {
        round: 0.0005,
        varies: 0.00002,
        computes: 0.002,
        ..FAR
    };
    for (early, few, late) in rooms(&path, 0.01) {
        assert_eq!(early, usize::MAX);
        assert!(few.unwrap() <= 32 && late <= 32, "{few:?}, {late}");
    }
}

#[test]
fn those_that_are_missing_do_not_tell_much() {
    let line = Path {
        speed: 2.5e6,
        ..FAR
    }
    .first(1);
    let state = &mut *line.state.lock().unwrap();
    assert!(matches!(state.by_answers(), Cost::Speed(_)));
    // A few may be lost.
    for place in [3, 20, 50] {
        state.first[place].answer = None;
    }
    state.first[7].failed = true;
    assert!(matches!(state.by_answers(), Cost::Speed(_)));
    // With more, it is too early to tell.
    state.first[40..]
        .iter_mut()
        .for_each(|times| times.answer = None);
    assert_eq!(state.by_answers(), Cost::Unknown);
    state.first.truncate(SOME - 1);
    assert_eq!(state.by_answers(), Cost::Unknown);
}

/// What is lost on the way comes much later. That must not look as if the line was fast.
#[test]
fn handshakes_that_were_lost_are_no_sign_of_a_fast_line() {
    let line = Path {
        speed: 2.5e6,
        ..FAR
    }
    .first(1);
    let state = &mut *line.state.lock().unwrap();
    state.cost = state.by_answers();
    let slow = state.cost;
    assert!(matches!(slow, Cost::Speed(_)));
    for (place, times) in state.first.iter_mut().enumerate() {
        times.handshake = Some(0.9 - 0.001 * (place * 37 % 64) as f64);
    }
    assert_eq!(state.by_handshakes(TOGETHER), Some(slow));
    state.cost = Cost::Little;
    assert_eq!(state.by_handshakes(TOGETHER), Some(Cost::Unclear));
    // Not so if they just take a round trip and a bit.
    for times in &mut state.first {
        times.handshake = Some(0.16);
    }
    assert_eq!(state.by_handshakes(TOGETHER), Some(Cost::Little));
}

/// Nobody has to wait if the line is fast and far, or for longer than it takes to know.
#[test]
fn others_wait_for_the_first_handshakes() {
    let line = Path { on: 0, ..FAR }.first(1);
    let (far, near) = (Duration::from_millis(150), Duration::from_millis(20));
    let yes = GoesOn::Yes { together: true };
    for _ in 0..TOGETHER {
        assert_eq!(line.goes_on(4_000, Duration::ZERO, near), yes);
    }
    let later = GoesOn::Later(MOMENT);
    assert_eq!(line.goes_on(4_000, Duration::ZERO, near), later);
    assert_eq!(line.goes_on(4_000, 3 * near, near), yes);
    for _ in TOGETHER + 1..AHEAD {
        assert_eq!(line.goes_on(4_000, Duration::ZERO, far), yes);
    }
    assert_eq!(line.goes_on(4_000, Duration::ZERO, far), later);
    line.state.lock().unwrap().is_sure = true;
    assert!((0..1_000).all(|_| line.goes_on(4_000, Duration::ZERO, far) == yes));
}

#[test]
fn handshakes_follow_each_other_on_a_slow_line() {
    let line = Path {
        speed: 2.5e6,
        ..FAR
    }
    .first(1);
    let cost = line.state.lock().unwrap().by_answers();
    (
        line.state.lock().unwrap().cost,
        line.state.lock().unwrap().is_sure,
    ) = (cost, true);
    let room = line.room(None);
    assert!((FEW + 1..40).contains(&room), "{room}");
    let (far, began, mut on) = (Duration::from_millis(150), Instant::now(), 0);
    while on < room {
        match line.goes_on(room, Duration::ZERO, far) {
            GoesOn::Yes { together } => {
                assert!(!together);
                on += 1;
            }
            GoesOn::Later(after) => std::thread::sleep(after),
            GoesOn::No => panic!("{on} of {room}"),
        }
    }
    let each = Duration::from_secs_f64(HANDSHAKE / 2.5e6);
    let took = began.elapsed();
    assert!(took >= each * (room - 4) as u32 / 2, "{took:?} for {room}");
    assert_eq!(line.goes_on(room, Duration::ZERO, far), GoesOn::No);
    line.ends();
    std::thread::sleep(2 * each);
    let found = line.goes_on(room, Duration::ZERO, far);
    assert_eq!(found, GoesOn::Yes { together: false });
}

/// An estimate that was too low must not hold a copy back.
#[test]
fn what_gets_through_shows_that_a_line_is_faster() {
    let line = Path {
        speed: 2.5e6,
        ..FAR
    }
    .first(1);
    let answer = Duration::from_millis(170);
    assert_eq!((line.holds(answer), line.is_slow()), (usize::MAX, false));
    let cost = line.state.lock().unwrap().by_answers();
    line.state.lock().unwrap().cost = cost;
    let holds = line.holds(answer);
    assert!(
        line.is_slow() && (600_000..1_200_000).contains(&holds),
        "{holds}"
    );
    // What had waited somewhere can come all at once.
    for speed in [1e6, 1e7, 1e6] {
        line.carries(speed);
        assert_eq!(line.holds(answer), holds);
    }
    // As much as was on its way has got through in the time of one answer: twice the estimate. So
    // it doubles again and again, as long as the line has more to give.
    for times in 1..4 {
        let speed = line.holds(answer) as f64 / answer.as_secs_f64();
        line.carries(speed);
        line.carries(speed);
        let now = line.holds(answer);
        assert!(now >= (holds << times) / 2 * 19 / 10, "{now} after {times}");
    }
}
