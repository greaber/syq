//! What copies achieve over simulated paths.
//!
//! Print the whole table with `scripts/test.py -p syq-proto --lib
//! --run-ignored only --no-capture udp::sim::paths::report`.
//! Use `udp::sim::paths::crowd_report` for the shared paths.

use super::super::connection::Broken;
use super::super::packet;
use super::*;

/// Requests and their replies, as workers copy small files: each connection
/// sends its next request once the reply to the one before has arrived.
#[derive(Clone)]
struct Exchanges {
    round_trip: Time,
    megabits: f64,
    connections: usize,
    /// How many of the connections make only one.
    idle: usize,
    /// How many the others make, and how large their two parts are.
    count: usize,
    request: usize,
    reply: usize,
    loss: f64,
    seed: u64,
    /// From this time on nothing gets through that this end sends on the
    /// connection with this id.
    muted: Option<(Time, usize, u32)>,
    /// How fast the server can begin, as an earlier client has found out.
    speed: Option<Speed>,
}

/// What came of them.
struct Exchanged {
    time: Time,
    /// The longest that no reply arrived.
    pause: Time,
    /// When a connection failed, at which end and why.
    failures: Vec<(Time, usize, &'static str)>,
    /// For a later client.
    speed: Option<Speed>,
}

/// How many round trips the slowest connection's exchanges took.
fn exchanges(count: usize, request: usize, reply: usize, loss: f64, seed: u64) -> f64 {
    let exchanges = Exchanges {
        round_trip: 150 * MILLISECOND,
        megabits: 500.0,
        connections: 16,
        idle: 0,
        count,
        request,
        reply,
        loss,
        seed,
        muted: None,
        speed: None,
    };
    exchanges.round_trips()
}

impl Exchanges {
    /// How many round trips they took, none of them failing.
    fn round_trips(self) -> f64 {
        let round_trip = self.round_trip as f64;
        let done = self.run();
        assert!(done.failures.is_empty());
        done.time as f64 / round_trip
    }

    fn run(self) -> Exchanged {
        let Self {
            round_trip,
            megabits,
            connections,
            idle,
            count,
            request,
            reply,
            loss,
            seed,
            muted,
            speed,
        } = self;
        let mut links = [(); 2].map(|()| Link::new(megabits, round_trip / 2, 30 * MILLISECOND));
        for link in &mut links {
            link.loss = loss;
        }
        let mut rng = Rng::new(seed);
        let mut engines = [
            Engine::new(Side::Client, &[9; 32], 0, Some(round_trip), None, 1472),
            Engine::new(Side::Server, &[9; 32], 0, None, None, 1472),
        ];
        engines[0].path().tell(speed);
        for id in 0..connections {
            engines[0].open(0, id as u32 + 1);
            engines[0].connection(id).write(vec![1; request]);
        }
        let count = |id: usize| if id < connections - idle { count } else { 1 };
        let sizes = [reply, request];
        // For each end, the bytes that arrived on each connection.
        let mut arrived = vec![vec![0usize; connections]; 2];
        let mut slots = [vec![None; connections], vec![None; connections]];
        let mut failed = vec![false; connections];
        let mut failures = Vec::new();
        let (mut replied, mut pause) = (0, 0);
        let mut events: BinaryHeap<Reverse<Scheduled>> = BinaryHeap::new();
        let mut order = 0;
        let mut now = 0;
        let mut out = Vec::new();
        while (0..connections).any(|id| !failed[id] && arrived[0][id] < count(id) * reply) {
            assert!(now < 1000 * SECOND, "no end in sight");
            for end in 0..2 {
                loop {
                    let sent = engines[end].transmit(now, &mut out).is_some();
                    if !sent {
                        let Some((slot, Broken(reason))) = engines[end].take_failed().pop() else {
                            break;
                        };
                        // As the reactor does.
                        failures.push((now, end, reason));
                        let id = slots[end].iter().position(|known| *known == Some(slot));
                        failed[id.expect("a known connection")] = true;
                        engines[end].reset(slot, &mut out);
                        engines[end].close(slot);
                    }
                    for datagram in out.chunks(engines[end].sent_segment()) {
                        let id = packet::header(datagram).expect("a header").0;
                        if muted.is_some_and(|(from, by, muted)| {
                            now >= from && (by, muted) == (end, id)
                        }) {
                            continue;
                        }
                        if let Some(at) = links[1 - end].send(now, datagram.len(), &mut rng) {
                            order += 1;
                            let event = Event::Datagram(1 - end, datagram.to_vec());
                            events.push(Reverse(Scheduled(at, order, event)));
                        }
                    }
                }
                assert!(engines[end].deadline(now) > now, "end {end} at {now}");
            }
            let wake = engines[0].deadline(now).min(engines[1].deadline(now));
            match events.peek() {
                Some(Reverse(next)) if next.0 <= wake => now = next.0,
                _ => {
                    now = wake;
                    continue;
                }
            }
            let Some(Reverse(Scheduled(_, _, Event::Datagram(end, mut datagram)))) = events.pop()
            else {
                unreachable!("only datagrams are sent");
            };
            let id = u32::from_be_bytes(datagram[..4].try_into().unwrap()) as usize - 1;
            let slot = match engines[end].receive(now, now, &mut datagram) {
                Received::Ignored | Received::Probe(_) | Received::LetIn(_) => continue,
                Received::Known(slot, _) | Received::Opened(slot) => slot,
            };
            slots[end][id] = Some(slot);
            let connection = engines[end].connection(slot);
            while let Some(segment) = connection.take() {
                if end == 0 {
                    pause = pause.max(now - replied);
                    replied = now;
                }
                let before = arrived[end][id] / sizes[end];
                arrived[end][id] += segment.bytes().len();
                let whole = arrived[end][id] / sizes[end];
                // Each whole message calls for the next one.
                for message in before..whole {
                    if end == 1 || message + 1 < count(id) {
                        connection.write(vec![1; sizes[1 - end]]);
                    }
                }
            }
            let read = connection.taken();
            connection.read_to(now, read);
        }
        Exchanged {
            time: now,
            pause,
            failures,
            speed: engines[0].speedometer().receiving(),
        }
    }
}

/// As when a router on the way forgets one connection in one direction. Both
/// ends still hear something, though not that their own packets arrive.
#[test]
fn a_connection_muted_one_way_fails_and_leaves_the_path_to_others() {
    let large = (20.0, 2 << 20, 40);
    let small = (500.0, 20_000, 300);
    let ways = [(0, large), (0, small), (1, large), (1, small)];
    let cases = ways.into_iter().flat_map(|case| [(0, case), (1, case)]);
    for (idle, (by, (megabits, reply, count))) in cases {
        let exchanges = Exchanges {
            round_trip: 150 * MILLISECOND,
            megabits,
            connections: 2,
            idle,
            count,
            request: 200,
            reply,
            loss: 0.0,
            seed: 1,
            muted: Some((2 * SECOND, by, 1)),
            speed: None,
        };
        let done = exchanges.run();
        let ends: Vec<_> = done.failures.iter().map(|failure| failure.1).collect();
        assert!(!ends.is_empty() && ends.len() <= 2, "{:?}", done.failures);
        let first = done.failures[0].0;
        assert!(first < 40 * SECOND, "{:?}", done.failures);
        let pause = done.pause as f64 / 1e9;
        assert!(idle > 0 || pause < 3.0, "{pause:.1} s");
    }
}

#[test]
#[ignore = "prints a table"]
fn exchange_report() {
    println!("20 exchanges on 16 connections, in round trips: the median and the worst of 21");
    std::thread::scope(|scope| {
        let mut rows = Vec::new();
        for (request, reply) in [(200, 200), (20_000, 200), (200_000, 200), (200, 200_000)] {
            for loss in [0.0, 0.002, 0.01, 0.05, 0.1] {
                rows.push(scope.spawn(move || {
                    let mut trips: Vec<f64> = (0..21)
                        .map(|seed| exchanges(20, request, reply, loss, seed))
                        .collect();
                    trips.sort_by(f64::total_cmp);
                    let loss = loss * 100.0;
                    let (median, worst) = (trips[10], trips[20]);
                    format!("{request:7} {reply:7} {loss:5.1}% | {median:5.1} {worst:5.1}")
                }));
            }
        }
        for row in rows {
            println!("{}", row.join().unwrap());
        }
    });
}

fn check_slow_reader(copy: Copy, least: f64) {
    let outcome = copy.run();
    assert!(outcome.rate > least, "{:.1} MB/s", outcome.rate / 1e6);
    assert!(outcome.held < 64 << 20, "held {} bytes", outcome.held);
}

#[test]
fn a_slow_reader_holds_up_the_sender_and_not_much_memory_slow() {
    // The path carries 125 MB a second and holds 19 MB.
    let mut copy = Copy::new(200 << 20, 1000.0, 150 * MILLISECOND, 30 * MILLISECOND);
    copy.connections = 16;
    copy.reader = Some(40e6);
    check_slow_reader(copy, 36e6);
}

#[test]
fn a_slow_reader_holds_up_the_sender_and_not_much_memory_stalled() {
    // The path carries 125 MB a second and holds 19 MB.
    let mut copy = Copy::new(200 << 20, 1000.0, 150 * MILLISECOND, 30 * MILLISECOND);
    copy.connections = 16;
    copy.stall = Some((SECOND, 4 * SECOND));
    check_slow_reader(copy, 35e6);
}

#[test]
fn a_slow_reader_holds_up_the_sender_and_not_much_memory_stalled_at_once() {
    // An earlier copy found the path fast.
    let mut copy = Copy::new(200 << 20, 1000.0, 150 * MILLISECOND, 30 * MILLISECOND);
    copy.speed = Some(Speed::known(125e6, 150 * MILLISECOND));
    copy.connections = 16;
    copy.stall = Some((0, 4 * SECOND));
    check_slow_reader(copy, 30e6);
}

#[test]
fn a_reader_that_stands_still_is_asked_now_and_then() {
    let mut copy = Copy::new(50 << 20, 100.0, 40 * MILLISECOND, 50 * MILLISECOND);
    copy.stall = Some((SECOND, 61 * SECOND));
    let outcome = copy.clone().run();
    // It goes on soon after the reader does.
    assert!(outcome.seconds < 66.0, "{:.1} s", outcome.seconds);
    let packets = copy.bytes / 1400;
    assert!(outcome.sent < packets + 5000, "{} packets", outcome.sent);
}

/// Run one copy that must get at least a share of what its path carries.
fn check_one(name: &str, best: f64, least: f64, copy: Copy) {
    let outcome = copy.run();
    let share = outcome.rate / best;
    assert_eq!(outcome.failed, None, "{name}");
    assert!(
        share >= least,
        "{name}: {share:.3} of the path, not {least}"
    );
}

fn check_carried_path(
    megabits: f64,
    round_trip: u64,
    bytes: u64,
    least: f64,
    queue: u64,
    loss: f64,
) {
    // Queues shorter than a round trip are the usual case. What a small part
    // of the copy's data waits for at the end of a long path counts too.
    let copy = Copy::new(
        bytes << 20,
        megabits,
        round_trip * MILLISECOND,
        queue * MILLISECOND,
    )
    .loss(loss);
    check_one(
        &format!("{megabits} Mbit/s, {round_trip} ms, {loss}"),
        best(megabits, loss),
        least,
        copy,
    );
}

macro_rules! carried_path_tests {
    ($( $name:ident => ($megabits:expr, $rtt:expr, $bytes:expr, $least:expr, $queue:expr, $loss:expr) ),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                check_carried_path($megabits, $rtt, $bytes, $least, $queue, $loss);
            }
        )*
    };
}

carried_path_tests! {
    copies_get_what_a_path_carries_100m_40ms_q10_loss0 => (100.0, 40, 25, 0.90, 10, 0.0),
    copies_get_what_a_path_carries_100m_40ms_q50_loss001 => (100.0, 40, 25, 0.90, 50, 0.001),
    copies_get_what_a_path_carries_100m_40ms_q50_loss05 => (100.0, 40, 25, 0.90, 50, 0.05),
    copies_get_what_a_path_carries_100m_40ms_q200_loss20 => (100.0, 40, 25, 0.90, 200, 0.2),
    copies_get_what_a_path_carries_100m_150ms_q10_loss0 => (100.0, 150, 75, 0.85, 10, 0.0),
    copies_get_what_a_path_carries_100m_150ms_q50_loss001 => (100.0, 150, 75, 0.85, 50, 0.001),
    copies_get_what_a_path_carries_100m_150ms_q50_loss05 => (100.0, 150, 75, 0.85, 50, 0.05),
    copies_get_what_a_path_carries_100m_150ms_q200_loss20 => (100.0, 150, 75, 0.85, 200, 0.2),
    copies_get_what_a_path_carries_500m_40ms_q10_loss0 => (500.0, 40, 100, 0.88, 10, 0.0),
    copies_get_what_a_path_carries_500m_40ms_q50_loss001 => (500.0, 40, 100, 0.88, 50, 0.001),
    copies_get_what_a_path_carries_500m_40ms_q50_loss05 => (500.0, 40, 100, 0.88, 50, 0.05),
    copies_get_what_a_path_carries_500m_40ms_q200_loss20 => (500.0, 40, 100, 0.88, 200, 0.2),
}

fn check_hard_path(target: &str) {
    let (name, megabits, least, copy) = hard_paths()
        .into_iter()
        .find(|(name, ..)| *name == target)
        .unwrap_or_else(|| panic!("unknown hard path {target:?}"));
    check_one(name, best(megabits, 0.0), least, copy);
}

macro_rules! hard_path_tests {
    ($( $fn_name:ident => $label:expr ),* $(,)?) => {
        const TESTED_HARD_PATHS: &[&str] = &[ $( $label ),* ];
        $(
            #[test]
            fn $fn_name() {
                check_hard_path($label);
            }
        )*
    };
}

hard_path_tests! {
    copies_cope_with_hard_paths_jitter_20ms => "jitter 20ms",
    copies_cope_with_hard_paths_jitter_20ms_loss => "jitter 20ms, 0.5% loss",
    copies_cope_with_hard_paths_reordering_5ms => "reordering by 5ms",
    copies_cope_with_hard_paths_duplicated => "2% duplicated",
    copies_cope_with_hard_paths_burst_loss => "2% loss in runs of 20",
    copies_cope_with_hard_paths_3s_outage => "3s outage",
    copies_cope_with_hard_paths_narrow_mtu => "takes no large packets after 3s",
    copies_cope_with_hard_paths_policer_128kb => "limited to 100 by a 128KB policer",
    copies_cope_with_hard_paths_policer_2mb => "limited to 100 by a 2MB policer",
    copies_cope_with_hard_paths_shaped_500_32kb => "shaped to 500, 32KB at once",
    copies_cope_with_hard_paths_shaped_500_1mb => "shaped to 500, 1MB at once",
    copies_cope_with_hard_paths_shaped_20_1mb => "shaped to 20, 1MB at once",
    copies_cope_with_hard_paths_falls_to_30 => "falls to 30 after 2s",
    copies_cope_with_hard_paths_reader_3mbs => "reader takes 3 MB/s",
    copies_cope_with_hard_paths_writer_5mbs => "writer supplies 5 MB/s",
    copies_cope_with_hard_paths_2mbit => "2 Mbit/s",
    copies_cope_with_hard_paths_10mbit => "10 Mbit/s",
    copies_cope_with_hard_paths_satellite_100 => "satellite, 100 at 600ms",
    copies_cope_with_hard_paths_satellite_loss => "satellite, 1% loss",
    copies_cope_with_hard_paths_one_rival_short => "one rival, short queue",
    copies_cope_with_hard_paths_one_rival_long => "one rival, long queue",
    copies_cope_with_hard_paths_eight_rivals_short => "eight rivals, short queue",
    copies_cope_with_hard_paths_eight_rivals_long => "eight rivals, long queue",
}

#[test]
fn copies_cope_with_hard_paths_covers_every_small_case() {
    let expected: Vec<&str> = hard_paths()
        .into_iter()
        .filter(|(.., copy)| copy.bytes <= 125 << 20)
        .map(|(name, ..)| name)
        .collect();
    assert_eq!(TESTED_HARD_PATHS, expected.as_slice());
}

/// Computers that are busy or shared wake up late. TCP hardly notices.
#[test]
fn late_timers_hardly_slow_a_copy_down() {
    let paths = [
        (20.0, 40, 60),
        (100.0, 60, 30),
        // What goes out at once must not be too much for a short queue.
        (100.0, 60, 10),
        (200.0, 1, 20),
    ];
    for (megabits, round_trip, queue) in paths {
        let bytes = (megabits * 125_000.0 * 3.0) as u64;
        let times = [round_trip, queue].map(|time| time * MILLISECOND);
        let copy = Copy::new(bytes, megabits, times[0], times[1]);
        let precise = copy.clone().run().seconds;
        for late in [[10, 10], [40, 0], [0, 40], [40, 40], [80, 80]] {
            let copy = Copy {
                late: late.map(|late| late * MILLISECOND),
                ..copy.clone()
            };
            let outcome = copy.run();
            let seconds = outcome.seconds;
            let path = format!("{megabits} Mbit/s, {round_trip} ms, late by {late:?} ms");
            let log = format!("{path}: {seconds:.1} s instead of {precise:.1}");
            assert!(outcome.failed.is_none(), "{path}: {:?}", outcome.failed);
            assert!(seconds < 1.3 * precise, "{log}");
        }
    }
}

/// On busy wireless networks, packets wait for their turn, often for longer than a round trip
/// takes otherwise. That is no queue. TCP hardly notices that either.
#[test]
fn a_copy_is_fast_where_packets_wait_for_their_turn() {
    // How fast the path is, for how long it was slower before, the round trip, how long the queue
    // may get, how long packets wait there and back, and which part a copy has to use.
    let paths = [
        (50.0, 0, 20, 80, [40, 40], 0.7),
        (50.0, 0, 20, 80, [100, 100], 0.35),
        (100.0, 0, 5, 50, [20, 20], 0.75),
        (100.0, 0, 5, 50, [40, 40], 0.6),
        (100.0, 0, 5, 50, [0, 40], 0.7),
        (100.0, 0, 60, 60, [100, 100], 0.45),
        (100.0, 3, 5, 50, [40, 40], 0.3),
        (300.0, 0, 5, 50, [20, 20], 0.65),
    ];
    let runs = paths.map(|(megabits, slow, round_trip, queue, waits, _)| {
        (0..4).map(move |seed| {
            let times = [round_trip, queue].map(|time| time * MILLISECOND);
            let mut copy = Copy::new(1 << 40, megabits, times[0], times[1]);
            copy.there.rates = vec![(0, 1e6), (slow * SECOND, megabits * 125_000.0)];
            [copy.there.turns, copy.back.turns] = waits.map(|wait| wait * MILLISECOND);
            (copy.seed, copy.limit) = (seed + 1, (slow + 5) * SECOND);
            copy
        })
    });
    let outcomes = run_all(runs.into_iter().flatten().collect());
    for (path, runs) in paths.iter().zip(outcomes.chunks(4)) {
        let (megabits, slow, .., least) = *path;
        let arrived = mean(runs.iter().map(|run| run.rate * run.seconds)) - slow as f64 * 1e6;
        let share = arrived / 5.0 / best(megabits, 0.0);
        assert!(share > least, "{path:?}: {share:.2}");
    }
}

/// Others often have their turns only now and then, but for long.
#[test]
fn a_copy_is_fast_where_packets_wait_now_and_then() {
    let paths = [(50.0, 10), (100.0, 10), (100.0, 20), (300.0, 10)];
    let copies = paths.map(|(megabits, round_trip)| {
        let times = [round_trip, 50].map(|time| time * MILLISECOND);
        let mut copy = Copy::new(1 << 40, megabits, times[0], times[1]);
        let turns = |every, last| Some((every * MILLISECOND, last * MILLISECOND));
        (copy.there.others_turns, copy.back.others_turns) = (turns(270, 100), turns(650, 90));
        copy.limit = 6 * SECOND;
        copy
    });
    for (path, outcome) in paths.iter().zip(run_all(copies.into())) {
        assert!(outcome.failed.is_none(), "{path:?}: {:?}", outcome.failed);
        let share = outcome.rate / best(path.0, 0.0);
        assert!(share > 0.8, "{path:?}: {share:.2}");
    }
}

#[test]
fn a_copy_outlasts_a_long_interruption() {
    // As when a router restarts.
    let mut copy = Copy::new(100 << 20, 100.0, 60 * MILLISECOND, 50 * MILLISECOND);
    copy.there.outage = Some((3 * SECOND, 123 * SECOND));
    copy.back.outage = copy.there.outage;
    let outcome = copy.run();
    assert_eq!(outcome.failed, None);
    assert!(outcome.seconds < 135.0, "{:.1} s", outcome.seconds);
}

#[test]
fn a_connection_fails_when_only_questions_get_through() {
    // Smaller than any data packet the sender tries.
    let mut copy = Copy::new(100 << 20, 100.0, 60 * MILLISECOND, 50 * MILLISECOND);
    copy.there.narrow = Some((3 * SECOND, 600));
    let outcome = copy.run();
    assert_eq!(outcome.failed, Some("data does not get through"));
    assert!(outcome.seconds < 45.0, "{:.1} s", outcome.seconds);
}

#[test]
fn a_connection_fails_when_only_others_are_answered() {
    // As when a router forgets one of them.
    let mut copy = Copy::new(1000 << 20, 100.0, 60 * MILLISECOND, 50 * MILLISECOND);
    copy.cut = Some((3 * SECOND, 5));
    let outcome = copy.run();
    assert_eq!(outcome.failed, Some("no answer on this connection"));
    assert!(outcome.seconds < 40.0, "{:.1} s", outcome.seconds);
}

/// Loss, reordering, duplicates, delays and outages of all sizes at once.
fn check_random_network_seeds(seeds: std::ops::Range<u64>) {
    for seed in seeds {
        let mut rng = Rng::new(seed);
        let megabits = 2.0 + rng.below(200) as f64;
        let round_trip = (1 + rng.below(200)) * MILLISECOND;
        let queue = (1 + rng.below(100)) * MILLISECOND;
        let mut copy = Copy::new(1 + rng.below(3 << 20), megabits, round_trip, queue);
        copy.seed = seed;
        copy.connections = 1 + rng.below(16) as usize;
        for link in [&mut copy.there, &mut copy.back] {
            link.queue = link.queue.max(3000.0);
            link.loss = [0.0, 0.01, 0.1, 0.3][rng.below(4) as usize];
            link.burst = 1.0 + rng.below(10) as f64;
            link.jitter = rng.below(50) * MILLISECOND;
            link.reorder = rng.below(2) == 0;
            link.duplicate = rng.below(20) as f64 / 100.0;
            if rng.below(3) == 0 {
                let from = rng.below(500) * MILLISECOND;
                link.outage = Some((from, from + rng.below(5000) * MILLISECOND));
            }
        }
        if rng.below(3) == 0 {
            copy.reader = Some(1e5 + rng.below(3_000_000) as f64);
        }
        if rng.below(3) == 0 {
            copy.writer = Some(1e5 + rng.below(3_000_000) as f64);
        }
        // `Copy::run` checks the data. All that is left is that it ends.
        let outcome = copy.run();
        assert_eq!(outcome.failed, None, "seed {seed}");
        assert!(
            outcome.seconds < 120.0,
            "seed {seed}: {:.1} s",
            outcome.seconds
        );
    }
}

#[test]
fn every_byte_arrives_whatever_the_network_does_seeds_00_09() {
    check_random_network_seeds(0..10);
}

#[test]
fn every_byte_arrives_whatever_the_network_does_seeds_10_19() {
    check_random_network_seeds(10..20);
}

#[test]
fn every_byte_arrives_whatever_the_network_does_seeds_20_29() {
    check_random_network_seeds(20..30);
}

#[test]
fn every_byte_arrives_whatever_the_network_does_seeds_30_39() {
    check_random_network_seeds(30..40);
}

#[test]
fn every_byte_arrives_whatever_the_network_does_seeds_40_49() {
    check_random_network_seeds(40..50);
}

#[test]
fn every_byte_arrives_whatever_the_network_does_seeds_50_59() {
    check_random_network_seeds(50..60);
}

#[test]
fn small_exchanges_hardly_notice_loss() {
    let median = |loss| {
        let mut trips: Vec<f64> = (0..5)
            .map(|seed| exchanges(20, 20_000, 200, loss, seed))
            .collect();
        trips.sort_by(f64::total_cmp);
        trips[2]
    };
    // Twenty round trips and the time it takes to send the data are the least
    // possible. Waiting for word of every loss would take forty.
    assert!(median(0.0) < 21.5);
    assert!(median(0.05) < 26.0);
}

/// A server does not know how long the path is until the client first answers.
#[test]
fn a_reply_goes_on_as_soon_as_its_start_has_arrived() {
    for round_trip in [10, 40, 150] {
        let exchanges = Exchanges {
            round_trip: round_trip * MILLISECOND,
            megabits: 1000.0,
            connections: 8,
            idle: 0,
            count: 1,
            request: 200,
            // Together more than the first round trip carries.
            reply: 64 << 10,
            loss: 0.0,
            seed: 1,
            muted: None,
            speed: None,
        };
        // Two and the time it takes to send the data are the least possible.
        let round_trips = exchanges.round_trips();
        assert!(round_trips < 2.6, "{round_trips:.1} of {round_trip} ms");
    }
}

#[test]
fn repeats_take_little_of_a_long_copy() {
    // The writers leave most of the path idle all the time.
    let mut copy = Copy::new(400 << 20, 1000.0, 100 * MILLISECOND, 30 * MILLISECOND).loss(0.02);
    copy.writer = Some(20e6);
    let outcome = copy.run();
    // Two in a hundred were lost, and one part in sixteen and 32 MB more may
    // be repeated.
    assert!(
        outcome.resent > 0.02 && outcome.resent < 0.17,
        "{:.3}",
        outcome.resent
    );
    assert!(outcome.rate > 0.9 * 20e6);
}

/// Others are to have what the writer leaves.
#[test]
fn a_connection_that_sends_once_repeats_only_what_is_lost() {
    let mut copy = Copy::new(100 << 20, 1000.0, 100 * MILLISECOND, 30 * MILLISECOND).loss(0.02);
    copy.writer = Some(20e6);
    copy.sends_once = true;
    let outcome = copy.run();
    // Two in a hundred were lost.
    assert!(
        outcome.resent > 0.015 && outcome.resent < 0.03,
        "{:.3}",
        outcome.resent
    );
    assert!(outcome.rate > 0.9 * 20e6);
}

/// Run every case on its own thread, a machine's worth at a time, and return
/// the outcomes in order.
fn run_all(cases: Vec<Copy>) -> Vec<Outcome> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let outcomes: Vec<_> = cases.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let threads = std::thread::available_parallelism().map_or(4, |count| count.get() / 3 + 1);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(case) = cases.get(index) else { break };
                *outcomes[index].lock().unwrap() = Some(case.clone().run());
            });
        }
    });
    outcomes
        .into_iter()
        .map(|outcome| outcome.into_inner().unwrap().expect("a finished run"))
        .collect()
}

/// The most file data a path can deliver per second: full packets less their
/// headers, less what it loses.
fn best(megabits: f64, loss: f64) -> f64 {
    megabits * 125_000.0 * (1435.0 / 1500.0) * (1.0 - loss)
}

// A whole table can take longer than nextest's two minutes on a small
// runner. Give it consecutive groups of rows to schedule independently.
// Use the actual table length so new cases are included automatically.
macro_rules! report_parts {
    ($($part:ident => $index:literal),+ $(,)?) => {
        const PARTS: usize = [$($index),+].len();
        mod report {
            $(
                #[test]
                #[ignore = "prints a table"]
                fn $part() {
                    super::print_report($index);
                }
            )+
        }
        mod crowd_report {
            $(
                #[test]
                #[ignore = "prints a table"]
                fn $part() {
                    super::print_crowd_report($index);
                }
            )+
        }
    };
}

report_parts! {
    part_01 => 0, part_02 => 1, part_03 => 2, part_04 => 3,
    part_05 => 4, part_06 => 5, part_07 => 6, part_08 => 7,
    part_09 => 8, part_10 => 9, part_11 => 10, part_12 => 11,
}

fn table_part<T>(rows: &[T], part: usize) -> &[T] {
    &rows[part * rows.len() / PARTS..(part + 1) * rows.len() / PARTS]
}

fn print_report(part: usize) {
    let mut labels = Vec::new();
    for (megabits, round_trip) in [(100.0, 40), (100.0, 150), (500.0, 40), (500.0, 150)] {
        for queue in [10, 50, 200] {
            for loss in [0.0, 0.001, 0.01, 0.05, 0.2] {
                for bytes in [(megabits * 0.25) as u64, (megabits * 1.5) as u64] {
                    labels.push((megabits, round_trip, queue, loss, bytes));
                }
            }
        }
    }
    println!("Mbit/s  rtt queue   loss     MiB |     s   share overflow resent queued");
    for &(megabits, round_trip, queue, loss, bytes) in table_part(&labels, part) {
        let outcome = Copy::new(
            bytes << 20,
            megabits,
            round_trip * MILLISECOND,
            queue * MILLISECOND,
        )
        .loss(loss)
        .run();
        println!(
            "{megabits:6} {round_trip:4} {queue:5} {loss:6} {bytes:7} | {:5.2} {:6.1}% {:7.2}% {:5.2}% {:5.1}ms",
            outcome.seconds,
            100.0 * outcome.rate / best(megabits, loss),
            100.0 * outcome.overflow,
            100.0 * outcome.resent,
            outcome.queued,
        );
    }
}

/// Follow one copy: `SIM="megabits,round trip ms,queue ms,loss,MiB,connections"`, or the
/// name of a hard path.
#[test]
#[ignore = "prints a trace"]
fn trace() {
    let case = std::env::var("SIM").unwrap_or_else(|_| "500,150,50,0,125".into());
    if let Some((_, megabits, _, mut copy)) =
        hard_paths().into_iter().find(|(name, ..)| *name == case)
    {
        copy.trace = true;
        let outcome = copy.run();
        println!(
            "{:.2}s, {:.1}% of the path",
            outcome.seconds,
            100.0 * outcome.rate / best(megabits, 0.0)
        );
        return;
    }
    let part: Vec<f64> = case.split(',').map(|part| part.parse().unwrap()).collect();
    let mut copy = Copy::new(
        (part[4] * 1048576.0) as u64,
        part[0],
        (part[1] * MILLISECOND as f64) as Time,
        (part[2] * MILLISECOND as f64) as Time,
    )
    .loss(part[3]);
    copy.trace = true;
    copy.connections = part
        .get(5)
        .map_or(copy.connections, |count| *count as usize);
    let outcome = copy.run();
    println!(
        "{:.3}s, {:.1}% of the path",
        outcome.seconds,
        100.0 * outcome.rate / best(part[0], part[3])
    );
}

/// Paths with more wrong with them than a fixed rate of loss: each with what
/// it carries, in megabits a second, and the share of that a copy must get.
fn hard_paths() -> Vec<(&'static str, f64, f64, Copy)> {
    let path = |bytes: u64, megabits: f64, round_trip: u64, queue: u64| {
        Copy::new(
            bytes << 20,
            megabits,
            round_trip * MILLISECOND,
            queue * MILLISECOND,
        )
    };
    let with = |mut copy: Copy, change: fn(&mut Copy)| {
        change(&mut copy);
        copy
    };
    vec![
        (
            "jitter 20ms",
            100.0,
            0.95,
            with(path(100, 100.0, 60, 100), |copy| {
                copy.there.jitter = 20 * MILLISECOND;
                copy.back.jitter = 20 * MILLISECOND;
            }),
        ),
        (
            "jitter 20ms, 0.5% loss",
            99.5,
            0.95,
            with(path(100, 100.0, 60, 100).loss(0.005), |copy| {
                copy.there.jitter = 20 * MILLISECOND;
                copy.back.jitter = 20 * MILLISECOND;
            }),
        ),
        (
            "reordering by 5ms",
            100.0,
            0.95,
            with(path(100, 100.0, 60, 100), |copy| {
                copy.there.jitter = 5 * MILLISECOND;
                copy.there.reorder = true;
            }),
        ),
        (
            "2% duplicated",
            98.0,
            0.95,
            with(path(100, 100.0, 60, 100), |copy| {
                copy.there.duplicate = 0.02;
                copy.back.duplicate = 0.02;
            }),
        ),
        (
            "2% loss in runs of 20",
            98.0,
            0.94,
            with(path(100, 100.0, 60, 100).loss(0.02), |copy| {
                copy.there.burst = 20.0;
            }),
        ),
        (
            "3s outage",
            100.0,
            0.68,
            with(path(100, 100.0, 60, 100), |copy| {
                copy.there.outage = Some((3 * SECOND, 6 * SECOND));
                copy.back.outage = Some((3 * SECOND, 6 * SECOND));
            }),
        ),
        (
            "takes no large packets after 3s",
            100.0,
            0.80,
            with(path(100, 100.0, 60, 100), |copy| {
                copy.there.narrow = Some((3 * SECOND, 1300));
            }),
        ),
        (
            "limited to 100 by a 128KB policer",
            100.0,
            0.90,
            with(path(100, 1000.0, 60, 50), |copy| {
                copy.there.policer = Some((12.5e6, 128e3));
            }),
        ),
        (
            "limited to 100 by a 2MB policer",
            100.0,
            0.92,
            with(path(100, 1000.0, 60, 50), |copy| {
                copy.there.policer = Some((12.5e6, 2e6));
            }),
        ),
        (
            "shaped to 500, 32KB at once",
            500.0,
            0.78,
            with(path(125, 500.0, 150, 30), |copy| {
                copy.there.allowance = 32e3;
            }),
        ),
        (
            "shaped to 500, 1MB at once",
            500.0,
            0.78,
            with(path(125, 500.0, 150, 30), |copy| {
                copy.there.allowance = 1e6;
            }),
        ),
        (
            "shaped to 20, 1MB at once",
            20.0,
            0.90,
            with(path(10, 20.0, 150, 100), |copy| {
                copy.there.allowance = 1e6;
            }),
        ),
        (
            "falls to 30 after 2s",
            30.0 + 140.0 / 23.0,
            0.90,
            with(path(100, 100.0, 60, 50), |copy| {
                copy.there.rates.push((2 * SECOND, 30.0 * 125_000.0));
            }),
        ),
        (
            "rises to 400 after 2s",
            400.0,
            0.70,
            with(path(400, 50.0, 60, 50), |copy| {
                copy.there.rates.push((2 * SECOND, 400.0 * 125_000.0));
                copy.there.queue *= 8.0;
            }),
        ),
        (
            "reader takes 3 MB/s",
            24.0 * 1500.0 / 1435.0,
            0.95,
            with(path(40, 100.0, 60, 50), |copy| {
                copy.reader = Some(3e6);
            }),
        ),
        (
            "writer supplies 5 MB/s",
            40.0 * 1500.0 / 1435.0,
            0.95,
            with(path(40, 100.0, 60, 50), |copy| {
                copy.writer = Some(5e6);
            }),
        ),
        (
            "way back 2 Mbit/s",
            200.0,
            0.93,
            with(path(200, 200.0, 60, 50), |copy| {
                copy.back = Link::new(2.0, 30 * MILLISECOND, 100 * MILLISECOND);
            }),
        ),
        ("2 Mbit/s", 2.0, 0.90, path(2, 2.0, 60, 200)),
        ("10 Mbit/s", 10.0, 0.93, path(10, 10.0, 60, 200)),
        (
            "satellite, 100 at 600ms",
            100.0,
            0.80,
            path(100, 100.0, 600, 600),
        ),
        (
            "satellite, 1% loss",
            99.0,
            0.75,
            path(100, 100.0, 600, 600).loss(0.01),
        ),
        (
            "2.5 Gbit/s at 100ms, 0.01% loss",
            2500.0,
            0.88,
            path(2000, 2500.0, 100, 20).loss(0.0001),
        ),
        (
            "one rival, short queue",
            100.0,
            0.80,
            with(path(100, 100.0, 60, 15), |copy| {
                copy.rivals = vec![0];
            }),
        ),
        (
            "one rival, long queue",
            100.0,
            0.55,
            with(path(100, 100.0, 60, 200), |copy| {
                copy.rivals = vec![0];
            }),
        ),
        (
            "eight rivals, short queue",
            100.0,
            0.55,
            with(path(50, 100.0, 60, 15), |copy| {
                copy.rivals = vec![0; 8];
            }),
        ),
        (
            "eight rivals, long queue",
            100.0,
            0.42,
            with(path(50, 100.0, 60, 200), |copy| {
                copy.rivals = vec![0; 8];
            }),
        ),
    ]
}

/// How long sixteen Cubic connections would take over the same path, against
/// the same rivals.
fn with_tcp(copy: &Copy) -> f64 {
    const OURS: usize = 16;
    let mut rng = Rng::new(copy.seed);
    let mut link = copy.there.clone();
    let round_trip = link.delay + copy.back.delay;
    let mut flows: Vec<Cubic> = (0..OURS)
        .map(|_| Cubic::new(0))
        .chain(copy.rivals.iter().map(|began| Cubic::new(*began)))
        .collect();
    let mut events = BinaryHeap::new();
    let mut order = 0;
    let mut now = 0;
    loop {
        let ours: u64 = flows[..OURS].iter().map(|flow| flow.delivered).sum();
        if ours * 1448 >= copy.bytes || now > copy.limit {
            return now as f64 / SECOND as f64;
        }
        for (index, flow) in flows.iter_mut().enumerate() {
            while now >= flow.began && (flow.inflight as f64) < flow.window {
                flow.inflight += 1;
                order += 1;
                let known = flow.round_trip.max(round_trip);
                let (at, arrived) = match link.send(now, 1472, &mut rng) {
                    Some(at) => (at + round_trip / 2, true),
                    None => (now + known, false),
                };
                events.push(Reverse(Scheduled(
                    at,
                    order,
                    Event::Tcp(index, now, arrived),
                )));
            }
        }
        let Reverse(Scheduled(at, _, event)) = events.pop().expect("a packet in flight");
        now = at;
        match event {
            Event::Tcp(index, sent, true) => flows[index].acknowledged(now, sent),
            Event::Tcp(index, _, false) => flows[index].lost(now),
            Event::Datagram(..) | Event::Bbr(..) => unreachable!(),
        }
    }
}

#[test]
#[ignore = "prints a table"]
fn hard_path_report() {
    let (labels, cases): (Vec<_>, Vec<_>) = hard_paths()
        .into_iter()
        .map(|(name, megabits, _, copy)| ((name, megabits, with_tcp(&copy)), copy))
        .unzip();
    println!(
        "path                                 TCPx16      s    share overflow resent queued rivals"
    );
    for ((name, megabits, tcp), outcome) in labels.into_iter().zip(run_all(cases)) {
        println!(
            "{name:34} {tcp:7.2} {:7.2} {:6.1}% {:7.2}% {:5.2}% {:5.1}ms {:5.1}%",
            outcome.seconds,
            100.0 * outcome.rate / best(megabits, 0.0),
            100.0 * outcome.overflow,
            100.0 * outcome.resent,
            outcome.queued,
            100.0 * outcome.rival_rate / (megabits * 125_000.0),
        );
    }
}

/// `copies` that begin one after another, and TCP connections, on one path.
fn crowd(megabits: f64, times: (u64, u64), copies: u64, cubic: usize, bbr: usize) -> Crowd {
    let (round_trip, queue) = times;
    let link = Link::new(megabits, round_trip * MILLISECOND / 2, queue * MILLISECOND);
    Crowd {
        there: link.clone(),
        back: link,
        copies: (0..copies).map(|n| n * 1500 * MILLISECOND).collect(),
        speed: None,
        connections: 8,
        longer: 0,
        cubic,
        bbr,
        time: 24 * SECOND,
        counted: 12 * SECOND,
        seed: 1,
        trace: false,
    }
}

/// Copies that share a path must neither flood it nor starve each other or TCP.
fn check_shared_path(crowd: Crowd, least: f64, least_tcp: f64) {
    let megabits = crowd.there.rates[0].1 / 125_000.0;
    let copies = crowd.copies.len();
    let cubic = crowd.cubic;
    let shares = crowd.run();
    let total = shares.copies.iter().sum::<f64>() + shares.cubic;
    let even = megabits / shares.copies.len() as f64;
    assert!(
        shares.dropped <= 0.08
            && shares.offered <= 1.1 * megabits
            && total >= 0.85 * megabits
            && slowest(&shares) >= least * even
            && shares.cubic >= least_tcp * megabits,
        "{megabits} Mbit/s, {copies} copies, {cubic} Cubic: {shares:?}"
    );
}

/// More than two copies look for more at the same time more often, so a little more is
/// dropped. Chance decides more, so what counts is the mean of similar paths, but none
/// of them may be flooded, nor may a copy starve.
fn check_path_shared_by(copies: u64, megabits: f64, times: (u64, u64)) {
    let shares = on_similar_paths(megabits, |megabits| crowd(megabits, times, copies, 0, 0));
    let mean_of = |value: &dyn Fn(&Shares) -> f64| mean(shares.iter().map(value));
    let even = megabits / copies as f64;
    let dropped = mean_of(&|shares| shares.dropped);
    let offered = mean_of(&|shares| shares.offered) / megabits;
    let total = mean_of(&|shares| shares.copies.iter().sum()) / megabits;
    let least = mean_of(&slowest) / even;
    let is_bearable = |shares: &Shares| shares.dropped <= 0.17 && slowest(shares) >= 0.35 * even;
    assert!(
        dropped <= 0.12 && offered <= 1.14 && total >= 0.85 && least >= 0.6 && shares.iter().all(is_bearable),
        "{megabits} Mbit/s, {copies} copies: {dropped:.3} dropped, {offered:.2} of the path offered, {total:.2} arrived, the slowest gets {least:.2} of its part: {shares:?}"
    );
}

fn lossy_shared_crowd(loss: f64) -> Crowd {
    let mut crowd = crowd(100.0, (60, 15), 2, 0, 0);
    crowd.there.loss = loss;
    crowd.back.loss = loss;
    crowd
}

#[test]
fn copies_share_a_path_100m_q5_2_copies() {
    check_shared_path(crowd(100.0, (60, 5), 2, 0, 0), 0.5, 0.0);
}

#[test]
fn copies_share_a_path_100m_q15_4_copies() {
    check_path_shared_by(4, 100.0, (60, 15));
}

#[test]
fn copies_share_a_path_100m_q60_2_copies() {
    check_shared_path(crowd(100.0, (60, 60), 2, 0, 0), 0.5, 0.0);
}

#[test]
fn copies_share_a_path_20m_q100_2_copies() {
    check_shared_path(crowd(20.0, (100, 100), 2, 0, 0), 0.5, 0.0);
}

#[test]
fn copies_share_a_path_30m_q30_3_copies() {
    check_path_shared_by(3, 30.0, (20, 30));
}

#[test]
fn copies_share_a_path_100m_q15_with_8_cubic() {
    check_shared_path(crowd(100.0, (60, 15), 1, 8, 0), 0.1, 0.3);
}

#[test]
fn copies_share_a_path_100m_q60_with_8_cubic() {
    check_shared_path(crowd(100.0, (60, 60), 1, 8, 0), 0.1, 0.3);
}

#[test]
fn copies_share_a_path_20m_q100_with_1_cubic() {
    check_shared_path(crowd(20.0, (40, 100), 1, 1, 0), 0.3, 0.1);
}

#[test]
fn copies_share_a_path_100m_q15_2_copies_1pct_loss() {
    check_shared_path(lossy_shared_crowd(0.01), 0.5, 0.0);
}

#[test]
fn copies_share_a_path_100m_q15_2_copies_5pct_loss() {
    check_shared_path(lossy_shared_crowd(0.05), 0.5, 0.0);
}

/// The same crowd on paths that carry a little more or less. The least difference
/// can change what a copy gets, so what counts is what comes of all of them.
fn on_similar_paths(megabits: f64, crowd: impl Fn(f64) -> Crowd) -> Vec<Shares> {
    let paths = (0..8).map(|n| megabits * (0.98 + 0.005 * n as f64));
    let crowds: Vec<Crowd> = paths.map(crowd).collect();
    std::thread::scope(|scope| {
        let runs: Vec<_> = crowds
            .into_iter()
            .map(|crowd| scope.spawn(|| crowd.run()))
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    })
}

fn slowest(shares: &Shares) -> f64 {
    shares.copies.iter().copied().fold(f64::INFINITY, f64::min)
}

fn mean(values: impl ExactSizeIterator<Item = f64>) -> f64 {
    let count = values.len() as f64;
    values.sum::<f64>() / count
}

/// Packets that arrive in batches make a path look faster than it is, and what a
/// copy has of it smaller.
fn check_batches(copies: u64, cubic: usize, batch: u64, most_dropped: f64, least_tcp: f64) {
    let shares = on_similar_paths(100.0, |megabits| {
        let mut crowd = crowd(megabits, (60, 15), copies, cubic, 0);
        crowd.there.batch = batch * MILLISECOND;
        crowd
    });
    let dropped = mean(shares.iter().map(|shares| shares.dropped));
    let tcp = mean(shares.iter().map(|shares| shares.cubic));
    assert!(
        dropped <= most_dropped && tcp >= least_tcp,
        "{dropped:.3} dropped, Cubic {tcp:.1} Mbit/s: {shares:?}"
    );
}

#[test]
fn batches_do_not_look_like_a_crowd_10ms_1_copy() {
    check_batches(1, 0, 10, 0.02, 0.0);
}

#[test]
fn batches_do_not_look_like_a_crowd_10ms_2_copies() {
    check_batches(2, 0, 10, 0.08, 0.0);
}

#[test]
fn batches_do_not_look_like_a_crowd_4ms_3_copies_with_4_cubic() {
    check_batches(3, 4, 4, 0.11, 1.5);
}

#[test]
fn batches_do_not_look_like_a_crowd_10ms_1_copy_with_4_cubic() {
    check_batches(1, 4, 10, 0.03, 14.0);
}

/// Others and other copies let a queue grow and shrink. Packets do not wait for their turn there.
#[test]
fn a_queue_is_not_taken_for_waiting_for_a_turn() {
    for (megabits, times, copies, cubic, slower) in [
        // Each packet takes 6 ms.
        (2.0, (10, 100), 2, 0, None),
        (10.0, (12, 100), 2, 0, None),
        (100.0, (10, 100), 3, 0, None),
        (50.0, (20, 80), 1, 4, None),
        (100.0, (6, 100), 1, 8, None),
        // What the link seemed to carry before says nothing about its queue then.
        (50.0, (20, 60), 1, 4, Some(2.0)),
    ] {
        let shares = on_similar_paths(megabits, |megabits| {
            let mut crowd = crowd(megabits, times, copies, cubic, 0);
            // That they wait would count for ten seconds.
            (crowd.counted, crowd.time) = (12 * SECOND, 14 * SECOND);
            let slower = slower.map(|megabits| (6 * SECOND, megabits * 125_000.0));
            crowd.there.rates.extend(slower);
            crowd
        });
        let path = format!(
            "{megabits} Mbit/s, {times:?} ms, {copies} copies, {cubic} Cubic, then {slower:?}"
        );
        assert!(shares.iter().all(|shares| !shares.turns), "{path}");
    }
}

/// Nor where they arrive together with some that left long before, since they overtake those or are
/// on a shorter way, even if acknowledgements get lost.
#[test]
fn overtaking_is_not_taken_for_waiting_for_a_turn() {
    // Of the acknowledgements, a part gets lost in runs of so many.
    for (megabits, connections, jitter, longer, loss) in [
        (100.0, 8, 8, 0, (0.0, 1.0)),
        (100.0, 8, 0, 8, (0.0, 1.0)),
        (100.0, 8, 0, 30, (0.1, 20.0)),
        (25.0, 1, 12, 0, (0.1, 10.0)),
    ] {
        let shares = on_similar_paths(megabits, |megabits| {
            let mut crowd = crowd(megabits, (20, 50), 1, 0, 0);
            (crowd.there.jitter, crowd.there.reorder) = (jitter * MILLISECOND, jitter > 0);
            (crowd.connections, crowd.longer) = (connections, longer * MILLISECOND);
            (crowd.back.loss, crowd.back.burst) = loss;
            (crowd.counted, crowd.time) = (2 * SECOND, 3 * SECOND);
            crowd
        });
        let path = format!("{connections} connections, {jitter} ms, {longer} ms longer");
        assert!(shares.iter().all(|shares| !shares.turns), "{path}");
    }
}

/// When several copies begin on a slow path, it seems to lose a lot anyway. They
/// must not all make up for that.
fn check_slow_shared_path(megabits: f64, times: (u64, u64)) {
    let shares = on_similar_paths(megabits, |megabits| crowd(megabits, times, 4, 0, 0));
    let slowest = mean(shares.iter().map(slowest)) / (megabits / 4.0);
    let dropped = mean(shares.iter().map(|shares| shares.dropped));
    assert!(
        slowest >= 0.35 && dropped <= 0.26,
        "{megabits} Mbit/s, {times:?} ms: the slowest gets {slowest:.2} of its part, {dropped:.3} dropped"
    );
}

#[test]
fn copies_share_a_slow_path_5m_60ms_q60() {
    check_slow_shared_path(5.0, (60, 60));
}

#[test]
fn copies_share_a_slow_path_10m_120ms_q30() {
    check_slow_shared_path(10.0, (120, 30));
}

/// Of many copies each has little of the path. Not all of them may ask for more
/// all the time.
#[test]
fn copies_share_a_path_50m_100ms_q30_8_copies() {
    let shares = on_similar_paths(50.0, |megabits| crowd(megabits, (100, 30), 8, 0, 0));
    let dropped = mean(shares.iter().map(|shares| shares.dropped));
    assert!(dropped <= 0.18, "{dropped:.3} dropped");
}

/// When the path becomes much slower, none of them may be left with nothing.
#[test]
fn copies_share_a_path_that_becomes_much_slower() {
    let shares = on_similar_paths(200.0, |megabits| {
        let mut crowd = crowd(megabits, (60, 10), 4, 0, 0);
        crowd
            .there
            .rates
            .push((10 * SECOND, megabits / 8.0 * 125_000.0));
        (crowd.counted, crowd.time) = (10 * SECOND, 15 * SECOND);
        crowd
    });
    let slowest = mean(shares.iter().map(slowest)) / (25.0 / 4.0);
    assert!(slowest >= 0.6, "the slowest gets {slowest:.2} of its part");
}

/// BBR takes all that others leave who slow down when packets are lost, as Cubic
/// does. Beside it, a copy that did so would have next to nothing.
fn check_beside_bbr(megabits: f64, times: (u64, u64), bbr: usize, least: f64) {
    let shares = on_similar_paths(megabits, |megabits| crowd(megabits, times, 1, 0, bbr));
    let copies: Vec<f64> = shares.iter().map(slowest).collect();
    let dropped = mean(shares.iter().map(|shares| shares.dropped));
    assert!(
        copies.iter().all(|rate| *rate >= least * megabits) && dropped <= 0.1,
        "{megabits} Mbit/s, {times:?} ms, {bbr} BBR: {copies:.1?}, {dropped:.3} dropped"
    );
}

#[test]
fn a_copy_keeps_a_part_of_a_path_beside_bbr_100m_60ms_q15_1_bbr() {
    check_beside_bbr(100.0, (60, 15), 1, 0.15);
}

#[test]
fn a_copy_keeps_a_part_of_a_path_beside_bbr_100m_60ms_q60_1_bbr() {
    check_beside_bbr(100.0, (60, 60), 1, 0.2);
}

#[test]
fn a_copy_keeps_a_part_of_a_path_beside_bbr_100m_60ms_q60_2_bbr() {
    check_beside_bbr(100.0, (60, 60), 2, 0.12);
}

#[test]
fn a_copy_keeps_a_part_of_a_path_beside_bbr_130m_90ms_q45_2_bbr() {
    // Tiny differences in time decide whether it is less than an eighth, as in one of sixty runs.
    check_beside_bbr(130.0, (90, 45), 2, 0.08);
}

#[test]
fn a_copy_keeps_a_part_of_a_path_beside_bbr_130m_120ms_q30_2_bbr() {
    check_beside_bbr(130.0, (120, 30), 2, 0.1);
}

#[test]
fn a_copy_keeps_a_part_of_a_path_beside_bbr_130m_120ms_q150_2_bbr() {
    check_beside_bbr(130.0, (120, 150), 2, 0.3);
}

/// Paths that several copies share, by themselves or with TCP: a name, what the
/// path carries in megabits a second, and who is on it.
fn crowds() -> Vec<(String, f64, Crowd)> {
    let mut cases = Vec::new();
    for (megabits, round_trip, queue, copies, cubic, bbr) in [
        (100.0, 60, 5, 1, 0, 0),
        (100.0, 60, 5, 2, 0, 0),
        (100.0, 60, 15, 2, 0, 0),
        (100.0, 60, 60, 2, 0, 0),
        (20.0, 100, 100, 2, 0, 0),
        (300.0, 40, 30, 2, 0, 0),
        (20.0, 40, 100, 1, 1, 0),
        (20.0, 40, 100, 1, 8, 0),
        (20.0, 100, 30, 1, 1, 0),
        (20.0, 100, 30, 1, 8, 0),
        (100.0, 60, 15, 4, 0, 0),
        (100.0, 60, 60, 4, 0, 0),
        (100.0, 60, 15, 8, 0, 0),
        (100.0, 60, 60, 8, 0, 0),
        (100.0, 60, 200, 4, 0, 0),
        (100.0, 60, 15, 2, 1, 0),
        (100.0, 60, 15, 1, 8, 0),
        (100.0, 60, 60, 1, 8, 0),
        (100.0, 60, 200, 1, 8, 0),
        (100.0, 60, 15, 1, 16, 0),
        (100.0, 60, 60, 1, 16, 0),
        (100.0, 60, 15, 1, 0, 1),
        (100.0, 60, 60, 1, 0, 1),
        (100.0, 60, 200, 1, 0, 1),
        (100.0, 60, 15, 1, 0, 8),
        (100.0, 60, 60, 1, 0, 8),
        (100.0, 60, 200, 1, 0, 8),
        (100.0, 60, 15, 1, 0, 16),
        (100.0, 120, 15, 1, 0, 2),
        (130.0, 120, 30, 1, 0, 1),
        (130.0, 120, 30, 1, 0, 2),
        (130.0, 120, 150, 1, 0, 2),
        (130.0, 120, 30, 1, 4, 0),
        (130.0, 120, 150, 1, 4, 0),
        // What TCP does by itself.
        (100.0, 60, 15, 0, 24, 0),
        (100.0, 60, 15, 0, 0, 24),
        (130.0, 120, 30, 0, 0, 1),
        (130.0, 120, 30, 0, 0, 2),
        (130.0, 120, 30, 0, 0, 3),
        (130.0, 120, 150, 0, 0, 2),
        (130.0, 120, 15, 0, 0, 8),
        (100.0, 60, 15, 0, 16, 8),
        (100.0, 60, 60, 0, 16, 8),
        (100.0, 60, 15, 0, 8, 16),
        (100.0, 60, 60, 0, 8, 16),
    ] {
        let name = format!(
            "{megabits} at {round_trip} ms, queue {queue} ms: {copies} copies, {cubic} Cubic, {bbr} BBR"
        );
        let crowd = crowd(megabits, (round_trip, queue), copies, cubic, bbr);
        cases.push((name, megabits, crowd));
    }
    for loss in [0.001, 0.01, 0.05] {
        let mut copies = crowd(100.0, (60, 15), 2, 0, 0);
        copies.there.loss = loss;
        copies.back.loss = loss;
        let name = format!(
            "100 at 60 ms, queue 15 ms: 2 copies, {}% loss",
            loss * 100.0
        );
        cases.push((name, 100.0, copies));
    }
    for (copies, cubic) in [(1, 0), (2, 0), (4, 0), (1, 8), (0, 24)] {
        let mut crowd = crowd(1000.0, (60, 50), copies, cubic, 0);
        crowd.there.policer = Some((12.5e6, 128e3));
        let name = format!("policed to 100, 128 KB: {copies} copies, {cubic} Cubic");
        cases.push((name, 100.0, crowd));
    }
    cases
}

fn print_crowd_report(part: usize) {
    println!(
        "{:58} offered dropped queued Cubic   BBR | copies",
        "Mbit/s in the second half of 24 s"
    );
    for (name, _, crowd) in table_part(&crowds(), part) {
        let shares = crowd.clone().run();
        let copies: Vec<String> = shares
            .copies
            .iter()
            .map(|rate| format!("{rate:.1}"))
            .collect();
        println!(
            "{name:58} {:7.1} {:6.1}% {:4.0}ms {:5.1} {:5.1} | {}",
            shares.offered,
            100.0 * shares.dropped,
            shares.queued,
            shares.cubic,
            shares.bbr,
            copies.join(" "),
        );
    }
}

/// Follow the copies of one crowd: `SIM="part of its name"`.
#[test]
#[ignore = "prints a trace"]
fn crowd_trace() {
    let wanted = std::env::var("SIM").unwrap_or_else(|_| "queue 15 ms: 2 copies".into());
    let mut cases = crowds().into_iter();
    let (name, _, mut crowd) = cases.find(|(name, ..)| name.contains(&wanted)).unwrap();
    println!("{name}");
    crowd.trace = true;
    let shares = crowd.run();
    println!(
        "{:?}, {:.1}% dropped",
        shares.copies,
        100.0 * shares.dropped
    );
}

/// A path that becomes much slower behind a buffer of `megabytes`, after ten
/// seconds. Counts from two seconds later on.
fn falls(from: f64, to: f64, megabytes: f64, round_trip: u64) -> Crowd {
    let mut crowd = crowd(from, (round_trip, 1), 1, 0, 0);
    crowd.there.queue = megabytes * 1e6;
    crowd.there.rates.push((10 * SECOND, to * 125_000.0));
    crowd.time = 70 * SECOND;
    crowd.counted = 12 * SECOND;
    crowd
}

/// As when a route changes. The old round trip must not count for long.
fn check_longer_path(megabits: f64, round_trip: u64, longer: u64, seed: u64) {
    let mut crowd = crowd(megabits, (round_trip, 40), 1, 0, 0);
    for link in [&mut crowd.there, &mut crowd.back] {
        let more = (longer - round_trip) * MILLISECOND / 2;
        link.longer = Some((10 * SECOND + seed * 77 * MILLISECOND, more));
    }
    (crowd.time, crowd.counted) = (35 * SECOND, 20 * SECOND);
    let shares = crowd.run();
    let used = shares.copies[0] / megabits;
    assert!(used > 0.7, "{megabits} Mbit/s: {used:.2} of the path");
}

macro_rules! longer_path_tests {
    ($( $name:ident => ($megabits:expr, $rtt:expr, $longer:expr, $seed:expr) ),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                check_longer_path($megabits, $rtt, $longer, $seed);
            }
        )*
    };
}

longer_path_tests! {
    a_path_that_becomes_much_longer_is_still_filled_20m_20_to_100_s1 => (20.0, 20, 100, 1),
    a_path_that_becomes_much_longer_is_still_filled_20m_20_to_100_s2 => (20.0, 20, 100, 2),
    a_path_that_becomes_much_longer_is_still_filled_20m_20_to_100_s3 => (20.0, 20, 100, 3),
    a_path_that_becomes_much_longer_is_still_filled_50m_20_to_200_s1 => (50.0, 20, 200, 1),
    a_path_that_becomes_much_longer_is_still_filled_50m_20_to_200_s2 => (50.0, 20, 200, 2),
    a_path_that_becomes_much_longer_is_still_filled_50m_20_to_200_s3 => (50.0, 20, 200, 3),
    a_path_that_becomes_much_longer_is_still_filled_50m_40_to_120_s1 => (50.0, 40, 120, 1),
    a_path_that_becomes_much_longer_is_still_filled_50m_40_to_120_s2 => (50.0, 40, 120, 2),
    a_path_that_becomes_much_longer_is_still_filled_50m_40_to_120_s3 => (50.0, 40, 120, 3),
    a_path_that_becomes_much_longer_is_still_filled_100m_20_to_100_s1 => (100.0, 20, 100, 1),
    a_path_that_becomes_much_longer_is_still_filled_100m_20_to_100_s2 => (100.0, 20, 100, 2),
    a_path_that_becomes_much_longer_is_still_filled_100m_20_to_100_s3 => (100.0, 20, 100, 3),
    a_path_that_becomes_much_longer_is_still_filled_20m_30_to_150_s1 => (20.0, 30, 150, 1),
    a_path_that_becomes_much_longer_is_still_filled_20m_30_to_150_s2 => (20.0, 30, 150, 2),
    a_path_that_becomes_much_longer_is_still_filled_20m_30_to_150_s3 => (20.0, 30, 150, 3),
}

/// The longer way is not taken for a queue that others fill either.
#[test]
fn a_path_that_becomes_much_longer_is_soon_used_again_40m_30_to_330() {
    let mut crowd = crowd(40.0, (30, 60), 1, 0, 0);
    for link in [&mut crowd.there, &mut crowd.back] {
        link.longer = Some((5 * SECOND, 150 * MILLISECOND));
    }
    (crowd.time, crowd.counted) = (20 * SECOND, 7 * SECOND);
    let shares = crowd.run();
    assert!(shares.copies[0] > 0.3 * 40.0, "{shares:?}");
}

/// Old measurements must not count for long behind a queue that takes seconds
/// to empty.
fn check_slower_path(from: f64, to: f64, megabytes: f64, round_trip: u64) {
    let case = (from, to, megabytes, round_trip);
    let shares = falls(from, to, megabytes, round_trip).run();
    let dropped = shares.dropped * shares.offered / 8.0 * 58.0;
    assert!(dropped < 20.0, "{case:?}: {dropped:.0} MB dropped");
    let used = shares.copies[0] / to;
    assert!(used > 0.6, "{case:?}: {used:.2} of the path");
}

#[test]
fn a_path_that_becomes_much_slower_is_not_flooded_500_to_10_8mb_60ms() {
    check_slower_path(500.0, 10.0, 8.0, 60);
}

#[test]
fn a_path_that_becomes_much_slower_is_not_flooded_500_to_1_4mb_150ms() {
    check_slower_path(500.0, 1.0, 4.0, 150);
}

#[test]
fn a_path_that_becomes_much_slower_is_not_flooded_500_to_5_8mb_150ms() {
    check_slower_path(500.0, 5.0, 8.0, 150);
}

#[test]
fn a_path_that_becomes_much_slower_is_not_flooded_100_to_1_4mb_150ms() {
    check_slower_path(100.0, 1.0, 4.0, 150);
}

#[test]
fn a_path_that_becomes_much_slower_is_not_flooded_100_to_10_1mb_150ms() {
    check_slower_path(100.0, 10.0, 1.0, 150);
}

/// Runs at the same time.
fn run_crowds(crowds: impl Iterator<Item = Crowd>) -> Vec<Shares> {
    std::thread::scope(|scope| {
        let runs: Vec<_> = crowds.map(|crowd| scope.spawn(|| crowd.run())).collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    })
}

/// Runs of a copy on a path on which packets wait for their turn for up to `waits` milliseconds.
fn run_with_waits(crowd: &Crowd, waits: u64) -> Vec<Shares> {
    run_crowds((0..8).map(|seed| {
        let mut crowd = crowd.clone();
        (crowd.there.turns, crowd.back.turns) = (waits * MILLISECOND, waits * MILLISECOND);
        crowd.seed += seed;
        crowd
    }))
}

/// Nor while packets wait for their turn.
#[test]
fn a_path_that_becomes_much_slower_is_not_flooded_while_packets_wait() {
    let mut crowd = falls(300.0, 20.0, 4.0, 20);
    crowd.time = 32 * SECOND;
    let shares = run_with_waits(&crowd, 100);
    for shares in &shares {
        let dropped = shares.dropped * shares.offered / 8.0 * 20.0;
        assert!(dropped < 2.0, "{dropped:.1} MB dropped");
    }
    let used = mean(shares.iter().map(|shares| shares.copies[0])) / 20.0;
    assert!(used > 0.8, "{used:.2} of the path");
}

/// What had to wait arrives together, and must not pass for what the path carries.
#[test]
fn an_outage_does_not_flood_a_path_while_packets_wait() {
    let mut crowd = falls(300.0, 300.0, 4.0, 20);
    crowd.there.outage = Some((9400 * MILLISECOND, 10 * SECOND));
    crowd.back.outage = crowd.there.outage;
    (crowd.counted, crowd.time) = (10 * SECOND, 12 * SECOND);
    let shares = run_with_waits(&crowd, 20);
    for shares in &shares {
        let dropped = shares.dropped * shares.offered / 8.0 * 2.0;
        assert!(dropped < 2.0, "{dropped:.1} MB dropped");
    }
    let used = mean(shares.iter().map(|shares| shares.copies[0])) / 300.0;
    assert!(used > 0.6, "{used:.2} of the path");
}

/// As when a laptop is too far from its router for a while.
#[test]
fn a_copy_is_soon_fast_again_after_a_path_was_very_slow() {
    for (megabits, jitter) in [(100.0, 0), (300.0, MILLISECOND)] {
        let shares = run_crowds((0..8).map(|seed| {
            let mut crowd = crowd(megabits, (10, 50), 1, 0, 0);
            let fast = (12 * SECOND + seed * 13 * MILLISECOND, 125_000.0 * megabits);
            crowd.there.rates.extend([(5 * SECOND, 125_000.0), fast]);
            (crowd.there.jitter, crowd.back.jitter) = (jitter, jitter);
            (crowd.counted, crowd.time) = (14 * SECOND, 17 * SECOND);
            crowd.seed += seed;
            crowd
        }));
        for shares in shares {
            let used = shares.copies[0] / megabits;
            assert!(used > 0.85, "{megabits} Mbit/s: {used:.2} of the path");
        }
    }
}

/// A network that limits what a copy sends to a small part of what the link
/// carries is told from most others. Where the queue is short and TCP shares the
/// path, there can be false alarms, which only have a copy try TCP.
fn check_held_back(mut crowd: Crowd, expect_held: bool) {
    (crowd.time, crowd.counted) = (12 * SECOND, 5 * SECOND);
    let megabits = crowd.there.rates[0].1 / 125_000.0;
    let (copies, cubic, bbr) = (crowd.copies.len(), crowd.cubic, crowd.bbr);
    let loss = crowd.there.loss;
    let shares = crowd.run();
    let name = format!("{megabits} Mbit/s, {copies} copies, {cubic} Cubic, {bbr} BBR, {loss} lost");
    let first = shares
        .held
        .iter()
        .flatten()
        .min()
        .map(|at| *at as f64 / SECOND as f64);
    if expect_held {
        assert!(
            first.is_some_and(|at| at < 5.0),
            "{name}: held from {first:?} s"
        );
    } else {
        assert!(first.is_none(), "{name}: held from {first:?} s");
    }
}

fn check_policed_held_back(megabits: f64, limit: f64, round_trip: u64, loss: f64) {
    let mut crowd = crowd(megabits, (round_trip, 50), 1, 0, 0);
    crowd.there.policer = Some((limit * 125_000.0, 128e3));
    crowd.there.loss = loss;
    check_held_back(crowd, true);
}

fn check_unpoliced_not_held_back(
    copies: u64,
    cubic: usize,
    bbr: usize,
    megabits: f64,
    times: (u64, u64),
) {
    for loss in [0.0, 0.01] {
        let mut crowd = crowd(megabits, times, copies, cubic, bbr);
        crowd.there.loss = loss;
        crowd.back.loss = loss;
        check_held_back(crowd, false);
    }
}

macro_rules! held_back_policed_tests {
    ($( $name:ident => ($megabits:expr, $limit:expr, $rtt:expr, $loss:expr) ),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                check_policed_held_back($megabits, $limit, $rtt, $loss);
            }
        )*
    };
}

held_back_policed_tests! {
    a_copy_notices_that_it_is_held_back_policed_200_to_20_40ms => (200.0, 20.0, 40, 0.0),
    a_copy_notices_that_it_is_held_back_policed_200_to_20_40ms_loss => (200.0, 20.0, 40, 0.001),
    a_copy_notices_that_it_is_held_back_policed_200_to_40_40ms => (200.0, 40.0, 40, 0.0),
    a_copy_notices_that_it_is_held_back_policed_100_to_20_150ms_loss => (100.0, 20.0, 150, 0.002),
    a_copy_notices_that_it_is_held_back_policed_200_to_20_60ms_loss => (200.0, 20.0, 60, 0.01),
}

/// Uneven delays look as if packets queued.
#[test]
fn a_copy_notices_that_it_is_held_back_policed_200_to_20_60ms_jitter() {
    let mut crowd = crowd(200.0, (60, 50), 1, 0, 0);
    crowd.there.policer = Some((20.0 * 125_000.0, 128e3));
    crowd.there.jitter = 8 * MILLISECOND;
    check_held_back(crowd, true);
}

// Three copies on one path would each get as little as counts as held back.
macro_rules! held_back_normal_tests {
    ($( $name:ident => ($copies:expr, $cubic:expr, $bbr:expr, $megabits:expr, $times:expr) ),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                check_unpoliced_not_held_back($copies, $cubic, $bbr, $megabits, $times);
            }
        )*
    };
}

held_back_normal_tests! {
    a_copy_notices_that_it_is_held_back_normal_1c_100m_60ms_q5 => (1, 0, 0, 100.0, (60, 5)),
    a_copy_notices_that_it_is_held_back_normal_1c_50m_60ms_q60 => (1, 0, 0, 50.0, (60, 60)),
    a_copy_notices_that_it_is_held_back_normal_1c_100m_20ms_q10 => (1, 0, 0, 100.0, (20, 10)),
    a_copy_notices_that_it_is_held_back_normal_2c_100m_60ms_q5 => (2, 0, 0, 100.0, (60, 5)),
    a_copy_notices_that_it_is_held_back_normal_2c_50m_60ms_q60 => (2, 0, 0, 50.0, (60, 60)),
    a_copy_notices_that_it_is_held_back_normal_2c_100m_20ms_q10 => (2, 0, 0, 100.0, (20, 10)),
    a_copy_notices_that_it_is_held_back_normal_cubic8_100m_60ms_q5 => (1, 8, 0, 100.0, (60, 5)),
    a_copy_notices_that_it_is_held_back_normal_cubic8_50m_60ms_q60 => (1, 8, 0, 50.0, (60, 60)),
    a_copy_notices_that_it_is_held_back_normal_cubic8_100m_20ms_q10 => (1, 8, 0, 100.0, (20, 10)),
    a_copy_notices_that_it_is_held_back_normal_bbr1_100m_60ms_q15 => (1, 0, 1, 100.0, (60, 15)),
    a_copy_notices_that_it_is_held_back_normal_bbr1_50m_60ms_q60 => (1, 0, 1, 50.0, (60, 60)),
    a_copy_notices_that_it_is_held_back_normal_bbr1_100m_20ms_q10 => (1, 0, 1, 100.0, (20, 10)),
}

/// With loss that has nothing to do with the load, there would be a false alarm.
#[test]
fn a_copy_notices_that_it_is_held_back_normal_bbr1_100m_60ms_q5() {
    check_held_back(crowd(100.0, (60, 5), 1, 0, 1), false);
}

/// Long bursts tell what the link carries, but one whose queue is short drops
/// most of each. So they must stay rare.
fn check_slow_short_queue(megabits: f64, round_trip: u64, queue: u64) {
    let mut crowd = crowd(megabits, (round_trip, queue), 1, 0, 0);
    (crowd.time, crowd.counted) = (15 * SECOND, 5 * SECOND);
    let shares = crowd.run();
    let used = shares.copies[0] / megabits;
    assert!(
        used > 0.8,
        "{:?}: {used:.2} of the path",
        (megabits, round_trip, queue)
    );
}

#[test]
fn a_slow_path_with_a_short_queue_is_used_well_5m_40ms_q5() {
    check_slow_short_queue(5.0, 40, 5);
}

#[test]
fn a_slow_path_with_a_short_queue_is_used_well_10m_15ms_q5() {
    check_slow_short_queue(10.0, 15, 5);
}

#[test]
fn a_slow_path_with_a_short_queue_is_used_well_10m_40ms_q5() {
    check_slow_short_queue(10.0, 40, 5);
}

#[test]
fn a_slow_path_with_a_short_queue_is_used_well_20m_15ms_q2() {
    check_slow_short_queue(20.0, 15, 2);
}

#[test]
fn a_slow_path_with_a_short_queue_is_used_well_20m_40ms_q4() {
    check_slow_short_queue(20.0, 40, 4);
}

#[test]
fn a_slow_path_with_a_short_queue_is_used_well_50m_120ms_q2() {
    check_slow_short_queue(50.0, 120, 2);
}

/// Where only a few packets arrive in a round trip, chance decides how many. That
/// does not mean that others are there.
#[test]
fn a_slow_path_with_a_short_queue_is_used_well_2m_8ms_q20() {
    check_slow_short_queue(2.0, 8, 20);
}

/// Copies of a few sizes, one after the other, and after one over a path that was faster.
/// Print it with `scripts/test.py -p syq-proto --lib --run-ignored only --no-capture
/// udp::sim::paths::later_copies_report`.
#[test]
#[ignore = "a report"]
fn later_copies_report() {
    println!("megabits rtt queue loss      size |  first second  third fourth |  cold (lost, queued ms)  wrong: x2                x4                  x20                 x0.1");
    for (megabits, round_trip, queue, loss) in [
        (1000.0, 100, 50, 0.0),
        (1000.0, 30, 30, 0.0),
        (300.0, 100, 20, 0.0),
        (50.0, 100, 100, 0.0),
        (50.0, 100, 10, 0.0),
        (20.0, 40, 200, 0.0),
        (20.0, 100, 20, 0.0),
        (300.0, 100, 30, 0.01),
        (5.0, 60, 100, 0.0),
        (5.0, 100, 50, 0.0),
    ] {
        for size in [100 << 10, 900 << 10, 4 << 20, 40 << 20] {
            let copy = |speed, seed| {
                let times = [round_trip, queue].map(|time| time * MILLISECOND);
                let mut copy = Copy::new(size, megabits, times[0], times[1]).loss(loss);
                (copy.speed, copy.seed) = (speed, seed);
                copy.run()
            };
            let mut speed: Option<Speed> = None;
            let mut trips = Vec::new();
            for seed in 1..=4 {
                let outcome = copy(speed, seed);
                trips.push(outcome.seconds * 1000.0 / round_trip as f64);
                let now = outcome
                    .speed
                    .filter(|now| !speed.is_some_and(|before| before.outlasts(now)));
                speed = now.or(speed);
            }
            let wrong = |times: f64| {
                let speed = Speed::known(megabits * 125_000.0 * times, round_trip * MILLISECOND);
                let outcome = copy((times > 0.0).then_some(speed), 9);
                let trips = outcome.seconds * 1000.0 / round_trip as f64;
                format!(
                    "{trips:6.2} ({:4.1}%, {:5.1})",
                    outcome.overflow * 100.0,
                    outcome.queued
                )
            };
            println!(
                "{megabits:8} {round_trip:3} {queue:5} {loss:4} {size:9} | {} | {} {} {} {} {}",
                trips
                    .iter()
                    .map(|it| format!("{it:6.2}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                wrong(0.0),
                wrong(2.0),
                wrong(4.0),
                wrong(20.0),
                wrong(0.1),
            );
        }
    }
}

/// What a copy does to established TCP connections in its first seconds, if it knows nothing
/// of the path, and if an earlier one had it for itself.
/// Print it with `scripts/test.py -p syq-proto --lib --run-ignored only --no-capture
/// udp::sim::paths::joining_report`.
#[test]
#[ignore = "a report"]
fn joining_report() {
    println!("megabits rtt queue tcp seconds | knows nothing: copy   tcp  dropped queued | knows it alone: copy   tcp  dropped queued | alone: tcp");
    for (megabits, times) in [
        (100.0, (60, 15)),
        (100.0, (60, 60)),
        (1000.0, (30, 20)),
        (50.0, (100, 100)),
        (20.0, (40, 200)),
    ] {
        for tcp in [1, 8] {
            for seconds in [1, 4] {
                let run = |copies: usize, speed: bool| {
                    std::thread::scope(|scope| {
                        let runs = [1, 2, 3, 4].map(|seed| {
                            let mut crowd = crowd(megabits, times, 0, tcp, 0);
                            crowd.copies = vec![20 * SECOND; copies];
                            crowd.speed = speed.then_some(Speed::known(
                                megabits * 125_000.0,
                                times.0 * MILLISECOND,
                            ));
                            crowd.counted = 20 * SECOND;
                            crowd.time = (20 + seconds) * SECOND;
                            crowd.seed = seed;
                            scope.spawn(move || crowd.run())
                        });
                        runs.map(|run| run.join().unwrap())
                    })
                };
                let show = |outcomes: &[Shares]| {
                    let copies = mean(outcomes.iter().map(|it| it.copies.iter().sum()));
                    let tcp = mean(outcomes.iter().map(|it| it.cubic));
                    let dropped = mean(outcomes.iter().map(|it| it.dropped * 100.0));
                    let queued = mean(outcomes.iter().map(|it| it.queued));
                    format!("{copies:6.1} {tcp:6.1} {dropped:6.1}% {queued:6.1}")
                };
                println!(
                    "{megabits:8} {:3} {:5} {tcp:3} {seconds:3} | {} | {} | {}",
                    times.0,
                    times.1,
                    show(&run(1, false)),
                    show(&run(1, true)),
                    show(&run(0, false)),
                );
            }
        }
    }
}

/// The round trips that copies one after the other take, each of which knows what the ones
/// before found out.
fn round_trips_of_each(size: u64, megabits: f64, connections: usize) -> Vec<f64> {
    let mut speed: Option<Speed> = None;
    let mut trips = Vec::new();
    for _ in 0..3 {
        let mut copy = Copy::new(size, megabits, 100 * MILLISECOND, 50 * MILLISECOND);
        (copy.speed, copy.connections) = (speed, connections);
        let outcome = copy.run();
        assert_eq!(outcome.failed, None);
        trips.push(outcome.seconds * 10.0);
        let now = outcome
            .speed
            .filter(|now| !speed.is_some_and(|before| before.outlasts(now)));
        speed = now.or(speed);
    }
    trips
}

#[test]
fn a_later_copy_takes_fewer_round_trips() {
    // How many the third one takes at most, and how many fewer than the first at least.
    for (size, megabits, most, fewer) in [
        (900 << 10, 1000.0, 0.9, 0.9),
        (4 << 20, 1000.0, 1.2, 1.5),
        (900 << 10, 50.0, 2.3, 0.5),
        // The path has no more to give, or everything goes out at first anyway.
        (900 << 10, 5.0, 19.5, -0.7),
        (50 << 10, 1000.0, 0.6, -0.1),
    ] {
        for connections in [1, 8] {
            let trips = round_trips_of_each(size, megabits, connections);
            assert!(
                trips[2] < most && trips[2] < trips[0] - fewer,
                "{size} bytes at {megabits} Mbit/s, {connections} connections: {trips:.2?}"
            );
        }
    }
}

/// Paths that carry less than one pulse in a round trip, or whose queue holds less.
#[test]
fn a_later_copy_is_no_slower_on_a_slow_path() {
    // The times in milliseconds, and how many times as fast it has to be at least.
    for (size, megabits, round_trip, queue, least) in [
        (900 << 10, 10.0, 40, 5, 1.0),
        (900 << 10, 20.0, 40, 4, 1.0),
        (900 << 10, 5.0, 10, 20, 0.94),
        (100 << 10, 5.0, 10, 200, 0.94),
        (200 << 10, 20.0, 10, 20, 1.3),
    ] {
        let copy = |speed| {
            let times = [round_trip, queue].map(|time| time * MILLISECOND);
            let mut copy = Copy::new(size, megabits, times[0], times[1]);
            copy.speed = speed;
            let outcome = copy.run();
            assert_eq!(outcome.failed, None);
            outcome
        };
        let first = copy(None);
        let mut speed = first.speed;
        for _ in 0..3 {
            let later = copy(speed);
            assert!(
                first.seconds > least * later.seconds,
                "{size} bytes at {megabits} Mbit/s, {round_trip} ms, {queue} ms queue: {:.0} ms, then {:.0} ms",
                first.seconds * 1000.0,
                later.seconds * 1000.0
            );
            let is_better = |now: &Speed| !speed.is_some_and(|before| before.outlasts(now));
            speed = later.speed.filter(is_better).or(speed);
        }
    }
}

/// They do not change between what is known and a guess, either, which would be too fast for
/// every other one.
#[test]
fn every_later_download_is_as_fast_as_the_second() {
    for (megabits, reply) in [(100.0, 900 << 10), (100.0, 3 << 20), (30.0, 900 << 10)] {
        let mut speed = None;
        let mut trips = Vec::new();
        for seed in 1..=6 {
            let exchanges = Exchanges {
                round_trip: 100 * MILLISECOND,
                megabits,
                connections: 8,
                idle: 0,
                count: 1,
                request: 200,
                reply: reply / 8,
                loss: 0.0,
                seed,
                muted: None,
                speed,
            };
            let done = exchanges.run();
            assert!(done.failures.is_empty());
            trips.push(done.time as f64 / 1e8);
            let is_better = |now: &Speed| !speed.is_some_and(|before| before.outlasts(now));
            speed = done.speed.filter(is_better).or(speed);
        }
        let said = format!("{reply} bytes at {megabits} Mbit/s: {trips:.2?}");
        let slowest = trips[2..].iter().copied().fold(0.0, f64::max);
        assert!(slowest < trips[1] + 0.2 && slowest < trips[0], "{said}");
    }
}

/// The path is slower than it was, or an earlier copy shared it with others.
#[test]
fn a_wrong_speed_costs_little() {
    let copies = [(900 << 10, 50.0), (900 << 10, 300.0), (4 << 20, 300.0)];
    let queues = [10, 50];
    for ((size, megabits), queue) in copies.into_iter().flat_map(|it| queues.map(|q| (it, q))) {
        for times in [0.1, 4.0, 20.0] {
            let copy = |speed: Option<Speed>| {
                let mut copy = Copy::new(size, megabits, 100 * MILLISECOND, queue * MILLISECOND);
                copy.speed = speed;
                let outcome = copy.run();
                assert_eq!(outcome.failed, None);
                outcome.seconds * 10.0
            };
            let wrong = Speed::known(megabits * 125_000.0 * times, 100 * MILLISECOND);
            let (without, with) = (copy(None), copy(Some(wrong)));
            let said =
                format!("{size} bytes at {megabits} Mbit/s, {queue} ms, {times} times that:");
            assert!(
                with < without + 2.0,
                "{said} {with:.2} round trips instead of {without:.2}"
            );
        }
    }
}

/// Where one connection carries all of a small copy, and the sender knows from the start how much
/// that is, it takes fewer round trips, and no longer on a slow path.
#[test]
fn what_is_known_from_the_start_takes_fewer_round_trips() {
    // Megabits, the round trip and the queue in milliseconds, KiB, how many round trips that
    // takes at most, and how many fewer at least than without knowing.
    for (megabits, round_trip, queue, size, most, fewer) in [
        (4352.0, 112, 50, 2048, 2.2, 0.5),
        (1000.0, 50, 20, 2048, 2.3, 0.5),
        (1000.0, 112, 20, 400, 1.7, 0.0),
        (100.0, 112, 100, 2048, 4.0, 0.0),
        (100.0, 50, 20, 400, 2.5, 0.0),
        (50.0, 50, 100, 2048, 9.0, 0.0),
        (20.0, 112, 100, 400, 4.0, 0.0),
    ] {
        let run = |expected| {
            let times = [round_trip, queue].map(|time| time * MILLISECOND);
            let mut copy = Copy::new(size << 10, megabits, times[0], times[1]);
            (copy.connections, copy.expected) = (1, expected);
            let outcome = copy.run();
            assert_eq!(outcome.failed, None);
            outcome.seconds * 1000.0 / round_trip as f64
        };
        let (usual, known) = (run(false), run(true));
        assert!(
            known < most && known < usual - fewer + 0.1,
            "{size} KiB at {megabits} Mbit/s, {round_trip} ms, {queue} ms queue: {known:.2} round trips, {usual:.2} without knowing"
        );
    }
}
