use super::*;
use std::collections::BTreeMap;

/// A line to a service, and back.
#[derive(Clone, Copy, Debug)]
struct Line {
    /// Bytes a second, a round trip, and how many bytes can wait in front of it.
    speed: f64,
    round: f64,
    queue: f64,
    /// How long the service works on a request.
    serves: f64,
    /// This share of the packets is lost whatever is on the line.
    loses: f64,
}

/// What came of a copy.
#[derive(Debug)]
struct Copied {
    took: f64,
    lost: f64,
}

const FILE: f64 = 4_700.0;
const PACKET: f64 = FILE / 4.0;

impl Line {
    /// Send so many `files`, beginning with a limit of so many bytes.
    fn copies(&self, files: usize, first: f64) -> Copied {
        const TURN: f64 = 0.02;
        const TICK: f64 = 0.005;
        let mut flow = Flow::new(first, first);
        // What happens when: a file leaves or a packet goes again, or its answer comes.
        #[derive(Clone, Copy)]
        enum Event {
            Packet { file: usize, tries: i32 },
            Answer(usize),
        }
        let mut events = BTreeMap::new();
        let mut number = 0u64;
        let mut at = |events: &mut BTreeMap<(u64, u64), Event>, time: f64, event| {
            number += 1;
            events.insert(((time * 1e9) as u64, number), event);
        };
        let (mut left, mut done, mut free) = (files, 0, 0.0f64);
        let mut sent: Vec<(f64, u32)> = Vec::new();
        let (mut on_the_way, mut next_turn, mut now) = (0.0, TURN, 0.0f64);
        let (mut asked, mut next_tick) = (0.0f64, TICK);
        let (mut seen, mut all, mut lost) = (Seen::default(), 0u64, 0u64);
        let mut seed = 1u64;
        let mut random = || {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (seed >> 33) as f64 / (1u64 << 31) as f64
        };
        seen.answer = Duration::from_secs_f64(self.round + self.serves);
        seen.quickest = f64::INFINITY;
        while done < files {
            let mut may = left > 0 && flow.lets_go(Duration::from_secs_f64((now - asked).max(0.0)));
            asked = now;
            while may && left > 0 && on_the_way < flow.most() as f64 {
                flow.leaves(FILE);
                may = flow.lets_go(Duration::ZERO);
                left -= 1;
                on_the_way += FILE;
                let file = sent.len();
                sent.push((now, 4));
                for _ in 0..4 {
                    at(&mut events, now, Event::Packet { file, tries: 0 });
                }
            }
            let next = events
                .first_key_value()
                .map_or(f64::MAX, |(key, _)| key.0 as f64 / 1e9);
            if next > next_tick && next_tick < next_turn {
                now = next_tick;
                next_tick += TICK;
                continue;
            }
            if next > next_turn {
                now = next_turn;
                next_turn += TURN;
                seen.on_the_way = on_the_way;
                flow.turn(Duration::from_secs_f64(TURN), seen);
                seen = Seen {
                    answer: seen.answer,
                    quickest: f64::INFINITY,
                    ..Seen::default()
                };
                continue;
            }
            let (_, event) = events.pop_first().unwrap();
            now = next;
            match event {
                Event::Packet { file, tries } => {
                    seen.packets += 1;
                    all += 1;
                    // The system only notices that it was lost when it sends it again.
                    seen.lost += u64::from(tries > 0);
                    let is_full = (free - now).max(0.0) * self.speed + PACKET > self.queue;
                    if is_full || random() < self.loses {
                        // It is sent again after a while, and later each time.
                        lost += 1;
                        let after = (0.1 + self.round) * 2f64.powi(tries) * (1.0 + random());
                        at(
                            &mut events,
                            now + after,
                            Event::Packet {
                                file,
                                tries: tries + 1,
                            },
                        );
                        continue;
                    }
                    free = free.max(now) + PACKET / self.speed;
                    sent[file].1 -= 1;
                    if sent[file].1 == 0 {
                        at(
                            &mut events,
                            free + self.round + self.serves,
                            Event::Answer(file),
                        );
                    }
                }
                Event::Answer(file) => {
                    done += 1;
                    on_the_way -= FILE;
                    seen.carried += FILE;
                    seen.answers += 1;
                    seen.quickest = seen.quickest.min(now - sent[file].0);
                }
            }
        }
        Copied {
            took: now,
            lost: lost as f64 / all as f64,
        }
    }

    /// The least time that it can take.
    fn needs(&self, files: usize) -> f64 {
        files as f64 * FILE / self.speed + self.round + self.serves
    }
}

/// The one in the middle of these, and the last.
fn usual_and_worst(mut of: Vec<f64>) -> (f64, f64) {
    of.sort_unstable_by(f64::total_cmp);
    (of[of.len() / 2], of[of.len() - 1])
}

/// Lines of all kinds. Some lose packets whatever is on them, which are no reason to send less and less.
#[test]
fn finds_what_a_line_can_take() {
    // How many files, a first limit of so many times what fits, the share of packets that is lost anyway,
    // and how many times as long as it has to that takes, as usual and at worst.
    for (files, first, loses, usual, worst) in [
        (3_000, 1.0, 0.0, 1.05, 1.6),
        (3_000, 0.3, 0.0, 1.25, 2.2),
        (3_000, 3.0, 0.0, 1.15, 2.8),
        (300, 1.0, 0.0, 1.1, 2.9),
        (3_000, 1.0, 0.03, 1.5, 2.6),
        (3_000, 0.3, 0.03, 2.1, 4.5),
        (3_000, 0.3, 0.06, 3.2, 7.0),
    ] {
        let (mut took, mut lost) = (Vec::new(), Vec::new());
        for speed in [10.0, 50.0, 100.0] {
            for round in [0.02, 0.09, 0.15] {
                for queue in [0.02, 0.1, 0.3] {
                    let speed = speed * 1e6 / 8.0;
                    let line = Line {
                        speed,
                        round,
                        queue: f64::max(queue * speed, 15_000.0),
                        serves: 0.022,
                        loses,
                    };
                    let copied = line.copies(files, first * speed * (round + line.serves));
                    took.push(copied.took / line.needs(files));
                    lost.push(copied.lost);
                }
            }
        }
        let (took, lost) = (usual_and_worst(took), usual_and_worst(lost));
        let what = format!("{files} files from {first}, {loses} lost: {took:?}, lost {lost:?}");
        assert!(took.0 < usual && took.1 < worst, "{what}");
        assert!(lost.0 < 0.15, "{what}");
    }
}

/// What a round brings that was `seen` in its turns of 20 ms each.
fn round(flow: &mut Flow, seen: Seen) {
    let turn = Duration::from_millis(20);
    let turns = (flow.answer / turn.as_secs_f64()).ceil().max(1.0);
    for _ in 0..turns as u32 {
        let each = Seen {
            carried: seen.carried / turns,
            ..seen
        };
        flow.turn(turn, each);
    }
}

#[test]
fn grows_until_answers_take_longer_or_packets_are_lost() {
    let seen = |most: usize, took: f64, lost: u64| Seen {
        on_the_way: most as f64,
        carried: most as f64,
        answers: 10,
        quickest: took,
        lost,
        packets: 200,
        answer: Duration::from_millis(100),
    };
    let mut flow = Flow::new(1e6, 1e7);
    let mut before = flow.most();
    for _ in 0..3 {
        let all = seen(before, 0.1, 0);
        round(&mut flow, all);
        let most = flow.most();
        assert!(most > before * 9 / 5, "{most} after {before}");
        before = most;
    }
    // They wait for each other now. That is enough, and no more is lost than usual.
    let all = seen(before, 0.17, 2);
    (0..5).for_each(|_| round(&mut flow, all));
    let most = flow.most();
    assert!(
        (before..before * 5 / 2).contains(&most),
        "{most} after {before}"
    );
    // A part is lost, so there should be less by that much. It takes some rounds until all of it has shown.
    let all = seen(most, 0.17, 80);
    (0..5).for_each(|_| round(&mut flow, all));
    let less = flow.most();
    assert!(
        (most / 4..most * 2 / 3).contains(&less),
        "{less} after {most}"
    );
    // Then there is room again.
    let all = seen(less, 0.1, 0);
    (0..6).for_each(|_| round(&mut flow, all));
    assert!(flow.most() > less * 5 / 4, "{} after {less}", flow.most());
    // It never ends up with nothing.
    let all = seen(1, 1.0, 150);
    (0..50).for_each(|_| round(&mut flow, all));
    assert_eq!(flow.most(), LEAST as usize);
}

/// While a line is overloaded, answers take long. What was measured then must not set the pace for ever:
/// so slow that there never is as much on the way as there may be, and the limit never grows.
#[test]
fn the_pace_goes_by_the_shortest_answers() {
    let mut flow = Flow::new(LEAST, LEAST);
    let took = |each: f64| Seen {
        answers: 10,
        quickest: each,
        answer: Duration::from_millis(500),
        ..Seen::default()
    };
    let leaves_in_a_second = |flow: &mut Flow| {
        let mut bytes = 0.0;
        for _ in 0..200 {
            while flow.lets_go(Duration::ZERO) {
                flow.leaves(FILE);
                bytes += FILE;
            }
            flow.lets_go(Duration::from_millis(5));
        }
        bytes
    };
    round(&mut flow, took(0.5));
    let before = leaves_in_a_second(&mut flow);
    (0..2).for_each(|_| round(&mut flow, took(0.05)));
    let after = leaves_in_a_second(&mut flow);
    assert!(after > 5.0 * before, "{after} after {before}");
    // As much as may be on its way leaves in the time of an answer, and a bit more.
    let times = after * 0.05 / flow.most() as f64;
    assert!((1.0..1.3).contains(&times), "{times}");
}
