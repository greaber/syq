//! What copies achieve over simulated paths.
//!
//! The ignored tests print tables:
//! `cargo test -p syq-proto --lib udp::sim::paths::report -- --ignored
//! --nocapture`.

use super::super::connection::Broken;
use super::super::packet;
use super::*;

/// Requests and their replies, as workers copy small files: each connection
/// sends its next request once the reply to the one before has arrived.
#[derive(Clone)]
struct Exchanges {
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
}

/// What came of them.
struct Exchanged {
    time: Time,
    /// The longest that no reply arrived.
    pause: Time,
    /// When a connection failed, at which end and why.
    failures: Vec<(Time, usize, &'static str)>,
}

/// How many round trips the slowest connection's exchanges took.
fn exchanges(count: usize, request: usize, reply: usize, loss: f64, seed: u64) -> f64 {
    let exchanges = Exchanges {
        megabits: 500.0,
        connections: 16,
        idle: 0,
        count,
        request,
        reply,
        loss,
        seed,
        muted: None,
    };
    let done = exchanges.run();
    assert!(done.failures.is_empty());
    done.time as f64 / Exchanges::ROUND_TRIP as f64
}

impl Exchanges {
    const ROUND_TRIP: Time = 150 * MILLISECOND;

    fn run(self) -> Exchanged {
        let Self {
            megabits,
            connections,
            idle,
            count,
            request,
            reply,
            loss,
            seed,
            muted,
        } = self;
        let round_trip = Self::ROUND_TRIP;
        let mut links = [(); 2].map(|()| Link::new(megabits, round_trip / 2, 30 * MILLISECOND));
        for link in &mut links {
            link.loss = loss;
        }
        let mut rng = Rng::new(seed);
        let mut engines = [
            Engine::new(Side::Client, &[9; 32], 0, Some(round_trip), 1472),
            Engine::new(Side::Server, &[9; 32], 0, None, 1472),
        ];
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
                Received::Ignored | Received::Probe(_) => continue,
                Received::Known(slot) | Received::Opened(slot) => slot,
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
            megabits,
            connections: 2,
            idle,
            count,
            request: 200,
            reply,
            loss: 0.0,
            seed: 1,
            muted: Some((2 * SECOND, by, 1)),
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

#[test]
fn a_slow_reader_holds_up_the_sender_and_not_much_memory() {
    // The path carries 125 MB a second and holds 19 MB.
    let mut copy = Copy::new(200 << 20, 1000.0, 150 * MILLISECOND, 30 * MILLISECOND);
    copy.connections = 16;
    let mut slow = copy.clone();
    slow.reader = Some(40e6);
    copy.stall = Some((SECOND, 4 * SECOND));
    for (copy, least) in [(slow, 36e6), (copy, 35e6)] {
        let outcome = copy.run();
        assert!(outcome.rate > least, "{:.1} MB/s", outcome.rate / 1e6);
        assert!(outcome.held < 64 << 20, "held {} bytes", outcome.held);
    }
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

#[test]
fn copies_get_what_a_path_carries() {
    // Queues shorter than a round trip are the usual case. What a small part
    // of the copy's data waits for at the end of a long path counts too.
    let mut cases = Vec::new();
    for (megabits, round_trip, bytes, least) in [
        (100.0, 40, 25, 0.90),
        (100.0, 150, 75, 0.85),
        (500.0, 40, 100, 0.88),
    ] {
        for (queue, loss) in [(10, 0.0), (50, 0.001), (50, 0.05), (200, 0.2)] {
            let copy = Copy::new(
                bytes << 20,
                megabits,
                round_trip * MILLISECOND,
                queue * MILLISECOND,
            );
            cases.push((
                format!("{megabits} Mbit/s, {round_trip} ms, {loss}"),
                best(megabits, loss),
                least,
                copy.loss(loss),
            ));
        }
    }
    check(cases);
}

#[test]
fn copies_cope_with_hard_paths() {
    let cases = hard_paths().into_iter();
    let cases = cases.filter(|(.., copy)| copy.bytes <= 125 << 20);
    check(
        cases
            .map(|(name, megabits, least, copy)| (name.into(), best(megabits, 0.0), least, copy))
            .collect(),
    );
}

/// Run copies that must each get at least a share of what their path carries.
fn check(cases: Vec<(String, f64, f64, Copy)>) {
    let copies = cases.iter().map(|(.., copy)| copy.clone()).collect();
    let mut slow = Vec::new();
    for ((name, best, least, _), outcome) in cases.iter().zip(run_all(copies)) {
        let share = outcome.rate / best;
        assert_eq!(outcome.failed, None, "{name}");
        if share < *least {
            slow.push(format!("{name}: {share:.3} of the path, not {least}"));
        }
    }
    assert!(slow.is_empty(), "{}", slow.join("\n"));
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
#[test]
fn every_byte_arrives_whatever_the_network_does() {
    let cases = (0..60)
        .map(|seed| {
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
            copy
        })
        .collect();
    // `Copy::run` checks the data. All that is left is that it ends.
    for (seed, outcome) in run_all(cases).iter().enumerate() {
        assert_eq!(outcome.failed, None, "seed {seed}");
        assert!(
            outcome.seconds < 120.0,
            "seed {seed}: {:.1} s",
            outcome.seconds
        );
    }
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

#[test]
#[ignore = "prints a table"]
fn report() {
    let mut labels = Vec::new();
    let mut cases = Vec::new();
    for (megabits, round_trip) in [(100.0, 40), (100.0, 150), (500.0, 40), (500.0, 150)] {
        for queue in [10, 50, 200] {
            for loss in [0.0, 0.001, 0.01, 0.05, 0.2] {
                for bytes in [(megabits * 0.25) as u64, (megabits * 1.5) as u64] {
                    labels.push((megabits, round_trip, queue, loss, bytes));
                    cases.push(
                        Copy::new(
                            bytes << 20,
                            megabits,
                            round_trip * MILLISECOND,
                            queue * MILLISECOND,
                        )
                        .loss(loss),
                    );
                }
            }
        }
    }
    println!("Mbit/s  rtt queue   loss     MiB |     s   share overflow resent queued");
    for ((megabits, round_trip, queue, loss, bytes), outcome) in
        labels.into_iter().zip(run_all(cases))
    {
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

/// Follow one copy: `SIM="megabits,round trip ms,queue ms,loss,MiB"`, or the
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
    let outcome = copy.run();
    println!(
        "{:.2}s, {:.1}% of the path",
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
        cubic,
        bbr,
        time: 24 * SECOND,
        counted: 12 * SECOND,
        seed: 1,
        trace: false,
    }
}

/// Copies that share a path must neither flood it nor starve each other or TCP.
#[test]
fn copies_share_a_path() {
    // How much a copy gets of an even share at the least, and how much TCP does
    // of the whole.
    let cases = [
        (crowd(100.0, (60, 5), 2, 0, 0), 0.5, 0.0),
        (crowd(100.0, (60, 15), 4, 0, 0), 0.5, 0.0),
        (crowd(100.0, (60, 60), 2, 0, 0), 0.5, 0.0),
        (crowd(20.0, (100, 100), 2, 0, 0), 0.5, 0.0),
        (crowd(30.0, (20, 30), 3, 0, 0), 0.5, 0.0),
        (crowd(100.0, (60, 15), 1, 8, 0), 0.1, 0.3),
        (crowd(100.0, (60, 60), 1, 8, 0), 0.1, 0.3),
        (crowd(20.0, (40, 100), 1, 1, 0), 0.3, 0.1),
    ];
    let lossy = |loss| {
        let mut crowd = crowd(100.0, (60, 15), 2, 0, 0);
        crowd.there.loss = loss;
        crowd.back.loss = loss;
        crowd
    };
    let cases = cases
        .into_iter()
        .chain([(lossy(0.01), 0.5, 0.0), (lossy(0.05), 0.5, 0.0)]);
    let (cases, limits): (Vec<_>, Vec<_>) = cases
        .map(|(crowd, least, tcp)| (crowd, (least, tcp)))
        .unzip();
    let mut wrong = Vec::new();
    for ((shares, crowd), (least, least_tcp)) in
        share_all(cases.clone()).into_iter().zip(cases).zip(limits)
    {
        let megabits = crowd.there.rates[0].1 / 125_000.0;
        let total = shares.copies.iter().sum::<f64>() + shares.cubic;
        let slowest = shares.copies.iter().copied().fold(f64::INFINITY, f64::min);
        let even = megabits / shares.copies.len() as f64;
        if shares.dropped > 0.08
            || shares.offered > 1.1 * megabits
            || total < 0.85 * megabits
            || slowest < least * even
            || shares.cubic < least_tcp * megabits
        {
            wrong.push(format!(
                "{megabits} Mbit/s, {} copies, {} Cubic: {shares:?}",
                crowd.copies.len(),
                crowd.cubic
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
        // What TCP does by itself.
        (100.0, 60, 15, 0, 24, 0),
        (100.0, 60, 15, 0, 0, 24),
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

/// Run every case on a thread of its own, a machine's worth at a time.
fn share_all(cases: Vec<Crowd>) -> Vec<Shares> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let shares: Vec<_> = cases.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let threads = std::thread::available_parallelism().map_or(4, |count| count.get() / 3 + 1);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(case) = cases.get(index) else { break };
                *shares[index].lock().unwrap() = Some(case.clone().run());
            });
        }
    });
    let shares = shares.into_iter();
    shares
        .map(|shares| shares.into_inner().unwrap().expect("a finished run"))
        .collect()
}

#[test]
#[ignore = "prints a table"]
fn crowd_report() {
    println!(
        "{:58} offered dropped queued Cubic   BBR | copies",
        "Mbit/s in the second half of 24 s"
    );
    let cases = crowds();
    let shares = share_all(cases.iter().map(|(.., crowd)| crowd.clone()).collect());
    for ((name, ..), shares) in cases.iter().zip(shares) {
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
#[test]
fn a_path_that_becomes_much_longer_is_still_filled() {
    let mut crowds = Vec::new();
    for (megabits, round_trip, longer) in [
        (20.0, 20, 100),
        (50.0, 20, 200),
        (50.0, 40, 120),
        (100.0, 20, 100),
        (20.0, 30, 150),
    ] {
        for seed in 1..4 {
            let mut crowd = crowd(megabits, (round_trip, 40), 1, 0, 0);
            for link in [&mut crowd.there, &mut crowd.back] {
                let more = (longer - round_trip) * MILLISECOND / 2;
                link.longer = Some((10 * SECOND + seed * 77 * MILLISECOND, more));
            }
            (crowd.time, crowd.counted) = (35 * SECOND, 20 * SECOND);
            crowds.push(crowd);
        }
    }
    for (crowd, shares) in crowds.iter().zip(share_all(crowds.clone())) {
        let megabits = crowd.there.rates[0].1 / 125_000.0;
        let used = shares.copies[0] / megabits;
        assert!(used > 0.7, "{megabits} Mbit/s: {used:.2} of the path");
    }
}

/// Old measurements must not count for long behind a queue that takes seconds
/// to empty.
#[test]
fn a_path_that_becomes_much_slower_is_not_flooded() {
    let cases = [
        (500.0, 10.0, 8.0, 60),
        (500.0, 1.0, 4.0, 150),
        (500.0, 5.0, 8.0, 150),
        (100.0, 1.0, 4.0, 150),
        (100.0, 10.0, 1.0, 150),
    ];
    let crowds =
        cases.map(|(from, to, megabytes, round_trip)| falls(from, to, megabytes, round_trip));
    for (case, shares) in cases.iter().zip(share_all(crowds.into())) {
        let dropped = shares.dropped * shares.offered / 8.0 * 58.0;
        assert!(dropped < 20.0, "{case:?}: {dropped:.0} MB dropped");
        let used = shares.copies[0] / case.1;
        assert!(used > 0.6, "{case:?}: {used:.2} of the path");
    }
}

/// A network that limits what a copy sends to a small part of what the link
/// carries is told from most others. Where the queue is short and TCP shares the
/// path, there can be false alarms, which only have a copy try TCP.
#[test]
fn a_copy_notices_that_it_is_held_back() {
    let limited = [
        (200.0, 20.0, 40, 0.0),
        (200.0, 20.0, 40, 0.001),
        (200.0, 40.0, 40, 0.0),
        (100.0, 20.0, 150, 0.002),
        (200.0, 20.0, 60, 0.01),
    ];
    let mut crowds: Vec<Crowd> = Vec::new();
    for (megabits, limit, round_trip, loss) in limited {
        let mut crowd = crowd(megabits, (round_trip, 50), 1, 0, 0);
        crowd.there.policer = Some((limit * 125_000.0, 128e3));
        crowd.there.loss = loss;
        crowds.push(crowd);
    }
    // Three copies on one path would each get as little as counts as held back.
    for (copies, cubic, bbr) in [(1, 0, 0), (2, 0, 0), (1, 8, 0), (1, 0, 1)] {
        for (megabits, times) in [(100.0, (60, 5)), (50.0, (60, 60)), (100.0, (20, 10))] {
            for loss in [0.0, 0.01] {
                let mut crowd = crowd(megabits, times, copies, cubic, bbr);
                crowd.there.loss = loss;
                crowd.back.loss = loss;
                crowds.push(crowd);
            }
        }
    }
    for crowd in &mut crowds {
        (crowd.time, crowd.counted) = (12 * SECOND, 5 * SECOND);
    }
    let shares = share_all(crowds.clone());
    for (number, (crowd, shares)) in crowds.iter().zip(shares).enumerate() {
        let megabits = crowd.there.rates[0].1 / 125_000.0;
        let (copies, cubic, bbr) = (crowd.copies.len(), crowd.cubic, crowd.bbr);
        let name = format!(
            "{number}: {megabits} Mbit/s, {copies} copies, {cubic} Cubic, {bbr} BBR, {} lost",
            crowd.there.loss
        );
        let first = shares.held.iter().flatten().min();
        let first = first.map(|at| *at as f64 / SECOND as f64);
        if number < limited.len() {
            assert!(
                first.is_some_and(|at| at < 5.0),
                "{name}: held from {first:?} s"
            );
        } else {
            assert!(first.is_none(), "{name}: held from {first:?} s");
        }
    }
}

/// Long bursts tell what the link carries, but one whose queue is short drops
/// most of each. So they must stay rare.
#[test]
fn a_slow_path_with_a_short_queue_is_used_well() {
    let cases = [
        (5.0, 40, 5),
        (10.0, 15, 5),
        (10.0, 40, 5),
        (20.0, 15, 2),
        (20.0, 40, 4),
        (50.0, 120, 2),
    ];
    let crowds = cases.map(|(megabits, round_trip, queue)| {
        let mut crowd = crowd(megabits, (round_trip, queue), 1, 0, 0);
        (crowd.time, crowd.counted) = (15 * SECOND, 5 * SECOND);
        crowd
    });
    for (case, shares) in cases.iter().zip(share_all(crowds.into())) {
        let used = shares.copies[0] / case.0;
        assert!(used > 0.8, "{case:?}: {used:.2} of the path");
    }
}
