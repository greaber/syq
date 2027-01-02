use super::*;

/// What a line and a service do with the first connections.
#[derive(Clone, Copy)]
struct Path {
    /// Bytes a second that can go to the service, and that can come from there.
    there: f64,
    back: f64,
    round: f64,
    /// Each packet can take up to so much longer.
    varies: f64,
    /// How long the service computes for a handshake, one after the other.
    computes: f64,
    /// Whether files go there.
    uploads: bool,
}
const FAR: Path = Path {
    there: 1e9,
    back: 1e9,
    round: 0.15,
    varies: 0.0002,
    computes: 0.0,
    uploads: false,
};
/// A megabit a second in bytes.
const MEGABIT: f64 = 1e6 / 8.0;

impl Path {
    fn with_speed(there: f64, back: f64) -> Self {
        Self {
            there: there * MEGABIT,
            back: back * MEGABIT,
            ..FAR
        }
    }

    /// The first ones as the lanes see them, once the system has told of so many of them.
    fn first(&self, known: usize, seed: u64) -> Line {
        let line = Line::new(self.uploads);
        let mut seed = seed;
        let mut random = || {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (seed >> 33) as f64 / (1u64 << 31) as f64
        };
        let half = self.round / 2.0;
        // What leaves the service, and when: that it has the first word of each, and its handshake.
        let (mut there, mut service, mut leaves) = (0f64, 0f64, Vec::new());
        for place in 0..TOGETHER {
            there += HELLO / self.there;
            leaves.push((there + half, place, 60.0));
            service = service.max(there + half) + self.computes;
            leaves.push((service, place, HANDSHAKE));
        }
        leaves.sort_by(|a, b| a.0.total_cmp(&b.0));
        let (mut hellos, mut whole, mut back) = (vec![0.0; TOGETHER], Vec::new(), 0f64);
        for (at, place, bytes) in leaves {
            back = back.max(at) + bytes / self.back;
            match bytes == HANDSHAKE {
                true => whole.push(back + half),
                false => hellos[place] = back + half + self.varies * random(),
            }
        }
        // By then, some handshakes are done.
        let until = hellos[..known]
            .iter()
            .copied()
            .fold(whole[known / 2], f64::max);
        let bytes = whole.iter().filter(|at| **at <= until).count() as f64 * HANDSHAKE;
        let began = Instant::now();
        let first = hellos.iter().enumerate().map(|(n, hello)| Times {
            started: Some(began),
            answer: Some(self.round + self.varies * random()),
            began: Some(began + Duration::from_nanos(n as u64)),
            waited: (*hello <= until).then_some(hello - self.round),
            ..Times::default()
        });
        let mut state = line.state.lock().unwrap();
        state.first = first.collect();
        let since = until - (half + half + HANDSHAKE / self.back);
        let since = Duration::from_secs_f64(since.max(0.001));
        state.came = Some((began.checked_sub(since).unwrap(), bytes as u64));
        drop(state);
        line
    }

    /// What the first few tell, and all of them, with twenty seeds.
    fn tells(&self) -> Vec<Cost> {
        let each = (1..=20).flat_map(|seed| {
            [FEW, TOGETHER].map(|few| {
                let line = self.first(few, seed * 7_919);
                let state = line.state.lock().unwrap();
                line.by_hellos(&state, few).expect("the system knows them")
            })
        });
        each.collect()
    }
}
/// The first word for TLS, in bytes.
const HELLO: f64 = 1_700.0;

/// Bytes a second of each of these, all of which are slow.
fn speeds(path: Path) -> Vec<f64> {
    let speed = |cost| match cost {
        Cost::Speed(speed) => speed,
        other => panic!("{other:?}"),
    };
    path.tells().into_iter().map(speed).collect()
}

#[test]
fn a_fast_line_has_room_for_any_number() {
    for (round, varies) in [
        (0.15, 0.0002),
        (0.15, 0.005),
        (0.02, 0.0002),
        (0.0005, 0.00002),
    ] {
        // A service that takes long for each handshake does not make it slow.
        for computes in [0.0, 0.0003, 0.003] {
            for uploads in [false, true] {
                let path = Path {
                    round,
                    varies,
                    computes,
                    uploads,
                    ..FAR
                };
                let any = path.tells().iter().all(|cost| *cost == Cost::Little);
                assert!(any, "{round} s away, +- {varies} s, {computes} s for each");
            }
        }
    }
    let line = FAR.first(TOGETHER, 1);
    line.state.lock().unwrap().cost = Cost::Little;
    assert_eq!((line.room(None), line.is_slow()), (usize::MAX, false));
    assert!(line.lets_go(usize::MAX));
}

#[test]
fn a_slow_line_shows_how_fast_it_is() {
    for speed in [10.0, 50.0, 100.0] {
        let each = speeds(Path::with_speed(speed, speed));
        let about = |found: &f64| (0.5..2.0).contains(&(found / speed / MEGABIT));
        assert!(each.iter().all(about), "{each:?} of {speed}");
    }
    // Here the way there holds them up. That is not as fast as the handshakes seem to be.
    let path = Path {
        uploads: true,
        ..Path::with_speed(10.0, 50.0)
    };
    for found in speeds(path) {
        let times = found / (10.0 * MEGABIT);
        assert!((1.5..5.0).contains(&times), "{times} times as fast");
    }
    // On a line that is not so slow, this makes no difference for what comes from there.
    let path = Path::with_speed(400.0, 400.0);
    assert!(path.tells().iter().all(|cost| *cost == Cost::Little));
}

/// The first words for TLS that were lost are sent again much later.
#[test]
fn a_line_that_loses_something_is_slow() {
    let line = FAR.first(TOGETHER, 1);
    let state = &mut *line.state.lock().unwrap();
    for times in &mut state.first[..TOGETHER / 2 + 1] {
        times.waited = Some(f64::INFINITY);
    }
    let all: Vec<_> = state.first.iter().collect();
    // However fast the others came.
    assert!(matches!(line.judge(state, &all), Cost::Speed(_)));
    state.came = None;
    assert_eq!(line.judge(state, &all), Cost::Speed(SLOWEST));
}

/// As many as keep the line busy, which are more if the service takes longer for each request.
#[test]
fn a_slow_line_has_room_for_some() {
    let line = Line::new(false);
    for (speed, serves, room) in [
        (20.0, 0.022, 16..=24),
        (100.0, 0.022, 70..=110),
        (100.0, 0.17, 600..=800),
        (1.0, 0.022, 16..=16),
    ] {
        line.state.lock().unwrap().cost = Cost::Speed(speed * MEGABIT);
        let found = line.room(Some(Duration::from_secs_f64(serves)));
        assert!(room.contains(&found), "{found} for {speed} and {serves}");
        assert!(line.is_slow());
    }
}

/// How long it takes until the service accepts a connection only tells that a line is slow.
#[test]
fn answers_show_a_slow_line_but_no_fast_one() {
    let line = Line::new(false);
    let began = Instant::now();
    let starts = |each: f64, known: usize| {
        let first = (0..TOGETHER).map(|n| Times {
            started: Some(began + Duration::from_micros(2 * n as u64)),
            answer: (n < known).then_some(0.15 + each * n as f64),
            ..Times::default()
        });
        line.state.lock().unwrap().first = first.collect();
        let speed = line.state.lock().unwrap().by_answers();
        speed.map(|speed| (speed / MEGABIT).round())
    };
    assert_eq!(starts(ANSWER / MEGABIT - 2e-6, TOGETHER), Some(1.0));
    // A few can be lost. With more, it is too early to tell.
    assert_eq!(starts(ANSWER / MEGABIT - 2e-6, 60), Some(1.0));
    assert_eq!(starts(ANSWER / MEGABIT - 2e-6, 40), None);
    assert_eq!(starts(0.0, TOGETHER), None);
}

/// Nobody has to wait if the line is fast and far, or for longer than it takes to know.
#[test]
fn others_wait_for_the_first_ones() {
    let (far, near) = (Duration::from_millis(150), Duration::from_millis(20));
    let (yes, later) = (GoesOn::Yes { together: true }, GoesOn::Later(MOMENT));
    for (round, at_first) in [(near, TOGETHER), (far, AHEAD)] {
        let line = FAR.first(TOGETHER, 1);
        let told = line.state.lock().unwrap().first.clone();
        for times in &mut line.state.lock().unwrap().first {
            times.waited = None;
        }
        for _ in 0..at_first {
            assert_eq!(line.goes_on(4_000, Duration::ZERO, round), yes);
        }
        assert_eq!(line.goes_on(4_000, round, round), later);
        line.state.lock().unwrap().first[..FEW].copy_from_slice(&told[..FEW]);
        // Nobody looks all the time.
        std::thread::sleep(2 * MOMENT);
        assert_eq!(line.goes_on(4_000, round, round), yes);
        assert!(!line.is_slow());
        assert!((0..1_000).all(|_| line.goes_on(4_000, Duration::ZERO, round) == yes));
    }
    // What has not been confirmed after so long has been lost.
    let line = FAR.first(TOGETHER, 1);
    for times in &mut line.state.lock().unwrap().first {
        times.waited = None;
    }
    line.state.lock().unwrap().came = None;
    for _ in 0..TOGETHER {
        line.goes_on(4_000, Duration::ZERO, near);
    }
    line.goes_on(4_000, near * 4, near);
    assert!(line.is_slow());
}

#[test]
fn handshakes_follow_each_other_on_a_slow_line() {
    let line = Line::new(false);
    let speed = 20.0 * MEGABIT;
    line.state.lock().unwrap().cost = Cost::Speed(speed);
    let (far, room) = (Duration::from_millis(150), 30);
    let (began, mut on) = (Instant::now(), 0);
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
    let each = Duration::from_secs_f64(HANDSHAKE / speed);
    let took = began.elapsed();
    assert!(took >= each * (room - 4) as u32 / 2, "{took:?} for {room}");
    assert_eq!(line.goes_on(room, Duration::ZERO, far), GoesOn::No);
    line.ends();
    std::thread::sleep(2 * each);
    let found = line.goes_on(room, Duration::ZERO, far);
    assert_eq!(found, GoesOn::Yes { together: false });
}

/// Something between here and the service can hold a line to a speed that no handshake shows.
#[test]
fn a_line_that_loses_many_packets_gets_a_limit() {
    let seen = |lost| Seen {
        on_the_way: 4e6,
        lost,
        packets: PACKETS,
        answer: Duration::from_millis(50),
        ..Seen::default()
    };
    let (line, turn) = (Line::new(true), Duration::from_millis(20));
    line.state.lock().unwrap().cost = Cost::Little;
    line.turn(turn, seen(PACKETS / 50));
    assert!(line.lets_go(usize::MAX) && line.most().is_none());
    line.turn(turn, seen(PACKETS / 5));
    assert_eq!(line.most(), Some(2_000_000));
    assert!(line.lets_go(1_000_000) && !line.lets_go(3_000_000));
}

/// What the handshakes say is where the limit begins.
#[test]
fn a_slow_line_has_a_limit_from_the_first_request_on() {
    for (uploads, holds) in [(false, HOLDS), (true, HOLDS_THERE)] {
        let line = Line::new(uploads);
        let answer = Duration::from_millis(100);
        line.turn(
            answer,
            Seen {
                answer,
                ..Seen::default()
            },
        );
        line.tells(&mut line.state.lock().unwrap(), Cost::Speed(1e7), "a test");
        assert!(line.lets_go(0));
        let most = line.most().unwrap();
        assert!((most as f64 - holds * 1e6).abs() < 1e3, "{most}");
    }
}
