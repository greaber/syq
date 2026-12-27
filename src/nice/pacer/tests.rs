use super::*;
use std::collections::BTreeMap;
use std::ops::Range;

/// A line on which a nice copy and others download, in steps of a millisecond.
#[derive(Clone, Debug)]
struct Line {
    /// Megabits a second from each of these seconds on.
    speeds: Vec<(f64, f64)>,
    /// Round trip and longest queue in milliseconds.
    round_trip: usize,
    room: f64,
    /// Nothing arrives for a tenth of a second now and then, as on a wireless network,
    /// and then everything at once.
    is_wireless: bool,
    /// The seconds in which others want all that they can get, and those in which packets
    /// queue the other way.
    others: Vec<(f64, f64)>,
    elsewhere: Vec<(f64, f64)>,
    /// What part of the line others take all the time and no more, however full it is.
    steady: f64,
    /// When the copy begins, and how much later it has something to send.
    begins: f64,
    late: f64,
    /// Every so many milliseconds, it has nothing to send for so many.
    gaps: Option<(usize, usize)>,
    /// The tightest spot is the interface from which the data comes. The copy has so many
    /// connections there, others have one, and each gets as much as the others.
    connections: Option<f64>,
    /// What waits there for long is dropped, so others only get faster as Cubic does.
    drops: bool,
    /// The interface claims to be so many times as fast as it is, and counts what it sends
    /// until then, when it may also vanish.
    claims: f64,
    counts_until: f64,
    vanishes: bool,
    /// It does so every so many milliseconds.
    counts_every: usize,
    /// The copy's transport takes so many bytes that it cannot send yet.
    holds: f64,
    /// The chance that a packet is lost, however little is sent. If it carries a message, those
    /// behind it wait until it was sent again, as after one that found no room.
    loses: f64,
}

/// What part of the line the copy and the others had in each second.
struct Parts(Vec<(f64, f64)>);

impl Parts {
    fn of(&self, seconds: Range<usize>) -> (f64, f64) {
        let count = seconds.len() as f64;
        let parts = &self.0[seconds];
        let sum = parts.iter().fold((0.0, 0.0), |a, b| (a.0 + b.0, a.1 + b.1));
        (sum.0 / count, sum.1 / count)
    }

    fn ours(&self, seconds: Range<usize>) -> f64 {
        self.of(seconds).0
    }

    fn others(&self, seconds: Range<usize>) -> f64 {
        self.of(seconds).1
    }
}

/// Others that use Cubic, as one connection.
#[derive(Default)]
struct Cubic {
    /// How many packets it has under way, how many it had when one was dropped last, and
    /// when that was.
    window: f64,
    highest: f64,
    dropped_at: usize,
}

impl Cubic {
    /// The bytes that it sends in this millisecond, if a round trip takes so many.
    fn sends(&mut self, now: usize, round_trip: f64) -> f64 {
        if self.highest == 0.0 {
            self.window = (self.window * 2f64.powf(1.0 / round_trip)).max(10.0);
        } else {
            let since = (now - self.dropped_at) as f64 / 1000.0;
            let since = since - (self.highest * 0.75).cbrt();
            self.window = self.window.max(0.4 * since.powi(3) + self.highest);
        }
        self.window * 1500.0 / round_trip
    }

    fn dropped(&mut self, now: usize, round_trip: f64) {
        if now > self.dropped_at + round_trip as usize {
            (self.highest, self.dropped_at) = (self.window, now);
            self.window *= 0.7;
        }
    }
}

impl Line {
    fn new(megabits: f64, round_trip: usize, room: f64) -> Self {
        Self {
            speeds: vec![(0.0, megabits)],
            round_trip,
            room,
            is_wireless: false,
            others: Vec::new(),
            elsewhere: Vec::new(),
            steady: 0.0,
            begins: 0.0,
            late: 0.0,
            gaps: None,
            connections: None,
            drops: false,
            claims: 1.0,
            counts_until: f64::INFINITY,
            vanishes: false,
            counts_every: 1000,
            holds: 4e6,
            loses: 0.0,
        }
    }

    fn beside(&self, others: &[(f64, f64)]) -> Self {
        Self {
            others: others.to_vec(),
            ..self.clone()
        }
    }

    fn run(&self, nice: u8, limit: Option<u64>, seconds: usize) -> Parts {
        let half = self.round_trip as f64 / 2.0;
        let mut pacer = Pacer::new(nice, limit);
        let mut random = 1u64;
        let mut chance = || {
            random = random
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (random >> 33) as f64 / (1u64 << 31) as f64
        };
        // Bytes of the copy and of the others that wait in each step.
        let mut queue: VecDeque<(f64, f64)> = VecDeque::new();
        // What the copy's transport was given, what waits there, how much it can send, and
        // what it has to send again. It doubles what it sends in every round trip.
        let (mut sent, mut backlog, mut carries) = (0.0, 0.0, 240e3 / self.round_trip as f64);
        let mut again = BTreeMap::<usize, f64>::new();
        let mut arriving = BTreeMap::<usize, f64>::new();
        let (mut arrived, mut arrived_then) = (0.0, VecDeque::from([0.0; 1]));
        // When the sender hears which rate, and when questions and answers arrive.
        let mut rate = START;
        let mut rates = BTreeMap::<usize, u64>::new();
        let mut questions = VecDeque::<(usize, usize)>::new();
        let mut answers = BTreeMap::<usize, Vec<(usize, i64, i64, f64, u64, f64)>>::new();
        let (mut asked_at, mut last_answer, mut waiting) = (0, 0, VecDeque::new());
        let mut cubic = Cubic::default();
        let (mut counted, mut shown, mut waited) = (0.0, 0.0, 0);
        let mut parts = vec![(0.0, 0.0); seconds];
        let after_pause = |at: usize| match at % 430 {
            since @ 0..100 if self.is_wireless => at - since + 100,
            _ => at,
        };
        for now in 0..seconds * 1000 {
            let second = now as f64 / 1000.0;
            let is_in = |spells: &[(f64, f64)]| {
                let mut spells = spells.iter();
                spells.any(|(from, to)| (*from..*to).contains(&second))
            };
            let mut speeds = self.speeds.iter().rev();
            let speed = speeds.find(|(from, _)| *from <= second).unwrap().1 * 125.0;
            let waits: f64 = queue.iter().map(|(ours, others)| ours + others).sum();
            let round_trip = self.round_trip as f64 + waits / speed;
            let others = if is_in(&self.others) {
                cubic.sends(now, round_trip)
            } else {
                let window = self.steady * speed * self.round_trip as f64 / 1500.0;
                cubic = Cubic {
                    window,
                    highest: window,
                    dropped_at: now,
                };
                self.steady * speed
            };
            rate = rates.remove(&now).unwrap_or(rate);
            if arrived_then.len() > self.round_trip {
                let speed = (arrived - arrived_then.pop_front().unwrap()) / self.round_trip as f64;
                carries = f64::max(carries, 2.0 * speed);
            }
            arrived_then.push_back(arrived);
            let runs = second >= self.begins;
            let has_data = second >= self.begins + self.late;
            let mut gaps = self.gaps.iter();
            if has_data && !gaps.any(|(every, gap)| now % every < *gap) {
                let more = (rate as f64 / 1000.0).min(self.holds - backlog).max(0.0);
                (sent, backlog) = (sent + more, backlog + more);
            }
            backlog += again.remove(&now).unwrap_or(0.0);
            let mut ours = f64::min(backlog, carries);
            let mut others = others;
            if let Some(connections) = self.connections {
                let wanted = if is_in(&self.others) && !self.drops {
                    speed
                } else {
                    others
                };
                let fair = speed / (connections + 1.0);
                others = wanted.min(fair.max(speed - ours));
                waited = if wanted > others { waited + 1 } else { 0 };
                if waited > 100 {
                    cubic.dropped(now, round_trip);
                    waited = 0;
                }
                ours = ours.min(speed - others);
                counted += 1.046 * (ours + others);
                if now % self.counts_every == 0 && second < self.counts_until {
                    shown = counted;
                }
            }
            backlog -= ours;
            // The router drops what it has no room for.
            let room = self.room * speed;
            let kept = ((room + speed - waits) / (ours + others).max(1e-9)).clamp(0.0, 1.0);
            let passes = kept * (1.0 - self.loses);
            queue.push_back((ours * passes, others * kept));
            *again.entry(now + round_trip as usize).or_default() += ours * (1.0 - passes);
            if kept < 1.0 {
                cubic.dropped(now, round_trip);
            }
            // An answer waits behind what is there.
            while questions.front().is_some_and(|(at, _)| *at <= now) {
                let (at, left) = questions.pop_front().unwrap();
                let queued = (waits + ours + others).min(room) / speed;
                let late = if self.is_wireless { 3.0 } else { 0.2 } * chance();
                let mut came = after_pause(now + (half + queued + late).ceil() as usize);
                // The first time, it may also find no room.
                let mut gets_there = kept * (1.0 - self.loses).powi(2);
                while gets_there < 1.0 && chance() >= gets_there {
                    gets_there = (1.0 - self.loses).powi(2);
                    // What comes after it shows that it is lost.
                    came += self.round_trip + 2 * pacer.interval() as usize / 1000;
                }
                last_answer = came.max(last_answer);
                // Their clock is an hour ahead.
                let there = (at - left) as i64 * 1000 + 3_600_000_000;
                let back = (last_answer - now) as i64 * 1000 - 3_600_000_000;
                let answers = answers.entry(last_answer).or_default();
                let at = now as Time * MILLISECOND + 3_600_000_000;
                answers.push((left, there, back, sent, at, shown));
            }
            let mut room = speed;
            while let Some((ours, others)) = queue.pop_front() {
                let bytes = ours + others;
                let passes = (room / bytes.max(1e-9)).min(1.0);
                let at = after_pause(now + half as usize);
                *arriving.entry(at).or_default() += ours * passes;
                let part = &mut parts[now / 1000];
                part.0 += ours * passes / speed / 1000.0;
                part.1 += others * passes / speed / 1000.0;
                room -= bytes * passes;
                if passes < 1.0 {
                    queue.push_front((ours * (1.0 - passes), others * (1.0 - passes)));
                    break;
                }
            }
            arrived += arriving.remove(&now).unwrap_or(0.0);
            let time = now as Time * MILLISECOND;
            let mut next = None;
            for (left, there, back, sent, at, shown) in answers.remove(&now).unwrap_or_default() {
                waiting.retain(|other| *other != left);
                if self.connections.is_some() {
                    let speed = (1046.0 * speed / 0.984 * self.claims) as u64;
                    // It has sent much before, and only the first connection tells which it is.
                    let look = Look {
                        at,
                        sent: 5_000_000_000_000 + shown as u64,
                        arrived_at: time,
                        arrived: arrived as u64,
                    };
                    let is_known = second > self.begins + 0.3;
                    let is_there = second < self.counts_until || !self.vanishes;
                    pacer.port_shows((is_known && is_there).then_some((speed, look)));
                }
                let (sent, arrived) = (sent as u64, arrived as u64);
                next = Some(pacer.answered(time, time, back, there, sent, arrived));
            }
            if let (None, Some(left)) = (next, waiting.front()) {
                let since = (now - left) as Time * MILLISECOND;
                next = pacer.unanswered(time, since, arrived as u64);
            }
            if let Some(next) = next {
                rates.insert(now + half as usize + 1, next);
            }
            if runs && time >= asked_at + pacer.interval() {
                asked_at = time;
                let there = if is_in(&self.elsewhere) { 120.0 } else { half };
                let last = questions.back().map_or(0, |(at, _)| *at);
                questions.push_back((last.max(now + there as usize), now));
                waiting.push_back(now);
            }
        }
        Parts(parts)
    }
}

/// Slow and fast, near and far, with room for short and long queues.
fn lines() -> Vec<Line> {
    let lines = [
        (20.0, 30, 300.0),
        (100.0, 20, 200.0),
        (200.0, 60, 30.0),
        (300.0, 200, 50.0),
        (1000.0, 10, 20.0),
        (1000.0, 150, 100.0),
    ];
    let lines = lines.iter().flat_map(|(megabits, round_trip, room)| {
        [false, true].map(|is_wireless| Line {
            is_wireless,
            ..Line::new(*megabits, *round_trip, *room)
        })
    });
    lines.collect()
}

/// The mean of what comes of eight similar beginnings, since chance decides a lot.
fn mean(run: impl Fn(f64) -> f64) -> f64 {
    let sum: f64 = (0..8).map(|n| run(f64::from(n) * 0.13)).sum();
    sum / 8.0
}

#[test]
fn a_nice_copy_uses_a_line_that_nobody_else_needs() {
    for line in lines() {
        for nice in [1, 50, 100] {
            let parts = line.run(nice, None, 20);
            let ours = parts.ours(3..20);
            // It pushes on for longer the more it keeps, and then a short queue overflows.
            let least = if nice == 50 && line.is_wireless {
                0.93
            } else {
                0.97
            };
            assert!(ours > least, "{nice}: {ours:.3} {line:?}");
            // It begins slowly, but not for long.
            let ours = parts.ours(2..3);
            assert!(ours > 0.75, "{nice}: {ours:.3} {line:?}");
        }
    }
}

/// What waits for a lost message does not look like a queue.
#[test]
fn a_nice_copy_uses_a_line_that_loses_packets() {
    for (megabits, round_trip, room) in [(100.0, 260, 60.0), (200.0, 60, 30.0), (100.0, 20, 50.0)] {
        for loses in [0.005, 0.02, 0.06] {
            let line = Line {
                loses,
                ..Line::new(megabits, round_trip, room)
            };
            let ours = mean(|begins| {
                let line = Line {
                    begins,
                    ..line.clone()
                };
                line.run(100, None, 40).ours(10..40)
            });
            assert!(ours > 0.8, "{ours:.2} {line:?}");
        }
    }
}

#[test]
fn who_was_there_first_keeps_nearly_all() {
    for line in lines() {
        let line = line.beside(&[(0.0, 40.0)]);
        let others = |seconds: Range<usize>| {
            mean(|shift| {
                let begins = 12.0 + 10.0 * shift;
                let line = Line {
                    begins,
                    ..line.clone()
                };
                let begins = begins.ceil() as usize;
                let seconds = begins + seconds.start..begins + seconds.end;
                line.run(100, None, seconds.end).others(seconds)
            })
        };
        let (soon, later) = (others(0..5), others(10..15));
        assert!(soon > 0.45 && later > 0.8, "{soon:.2} {later:.2} {line:?}");
    }
}

/// How fast others take over depends on them. One Cubic connection takes longer the more
/// packets a line has under way, also when it is alone.
#[test]
fn who_comes_later_gets_more_and_more() {
    for line in lines() {
        let others = |seconds: Range<usize>| {
            mean(|shift| {
                let line = line.beside(&[(5.5 + shift, 60.0)]);
                line.run(100, None, seconds.end).others(seconds.clone())
            })
        };
        let (soon, later) = (others(8..12), others(40..50));
        assert!(later > 0.9, "{soon:.2} {later:.2} {line:?}");
        // There is room for this many packets.
        let packets = line.speeds[0].1 * 1e6 / 8.0 / 1500.0 * line.round_trip as f64 / 1000.0;
        let least = if packets < 200.0 { 0.9 } else { 0.1 };
        assert!(soon > least, "{soon:.2} {later:.2} {line:?}");
    }
}

/// A wireless network that pauses for a tenth of a second holds messages up as well. If that
/// passed for lost packets, it would notice others too late.
#[test]
fn who_comes_later_gets_more_and_more_on_long_wireless_lines() {
    for round_trip in [100, 130, 160, 180, 190] {
        let line = Line {
            is_wireless: true,
            ..Line::new(100.0, round_trip, 50.0)
        };
        let others = mean(|shift| {
            let line = line.beside(&[(5.5 + shift, 60.0)]);
            line.run(100, None, 50).others(40..50)
        });
        assert!(others > 0.95, "{others:.2} {line:?}");
    }
}

/// It takes longer to notice others there, but not much.
#[test]
fn others_get_more_and_more_on_lines_that_lose_packets() {
    for (megabits, round_trip, room) in [(100.0, 100, 50.0), (200.0, 60, 30.0), (100.0, 20, 50.0)] {
        for loses in [0.01, 0.03] {
            let line = Line {
                loses,
                ..Line::new(megabits, round_trip, room)
            };
            let first = mean(|shift| {
                let begins = 10.0 + shift;
                let line = Line {
                    begins,
                    ..line.beside(&[(0.0, 60.0)])
                };
                line.run(100, None, 40).others(20..40)
            });
            let later = mean(|shift| {
                let line = line.beside(&[(10.0 + shift, 60.0)]);
                line.run(100, None, 60).others(45..60)
            });
            assert!(first > 0.9 && later > 0.9, "{first:.2} {later:.2} {line:?}");
        }
    }
}

#[test]
fn it_takes_back_what_others_leave() {
    for line in lines() {
        let ours = |seconds: Range<usize>| {
            mean(|shift| {
                let line = line.beside(&[(5.0, 25.0 + shift)]);
                line.run(100, None, seconds.end).ours(seconds.clone())
            })
        };
        let (soon, later) = (ours(28..32), ours(36..40));
        assert!(soon > 0.5 && later > 0.95, "{soon:.2} {later:.2} {line:?}");
    }
}

#[test]
fn the_line_is_used_well_if_others_come_and_go() {
    let bursts: Vec<_> = (2..10).map(|n| 4.0 * f64::from(n)).collect();
    let bursts: Vec<_> = bursts.iter().map(|at| (*at, at + 1.0)).collect();
    for line in lines() {
        let (ours, others) = line.beside(&bursts).run(100, None, 40).of(8..40);
        assert!(ours + others > 0.75, "{ours:.2} {others:.2} {line:?}");
    }
}

#[test]
fn a_copy_that_is_half_nice_keeps_half_of_its_speed() {
    for line in lines() {
        for (nice, keeps) in [(50, 0.5), (20, 0.8)] {
            let line = line.beside(&[(6.0, 60.0)]);
            let (ours, others) = line.run(nice, None, 60).of(50..60);
            let expected = keeps - 0.12..keeps + 0.12;
            assert!(
                expected.contains(&ours) && ours + others > 0.9,
                "{nice}: {ours:.2} {others:.2} {line:?}"
            );
        }
    }
}

/// What part of the line the copy or others have in these seconds after the copy has something
/// to send, if the others were there first.
fn beside_who_was_first(
    line: &Line,
    (nice, late): (u8, f64),
    whose: fn(&Parts, Range<usize>) -> f64,
    seconds: Range<usize>,
) -> f64 {
    let line = line.beside(&[(0.0, 60.0)]);
    mean(|shift| {
        let begins = 10.0 + 10.0 * shift;
        let line = Line {
            begins,
            late,
            ..line.clone()
        };
        let from = (begins + late).ceil() as usize;
        let seconds = from + seconds.start..from + seconds.end;
        whose(&line.run(nice, None, seconds.end), seconds)
    })
}

/// It pushes others aside while it sees how fast it can be, so the less it may keep, the
/// less time it takes for that.
#[test]
fn a_nicer_copy_pushes_others_aside_for_less_time() {
    let levels = [50, 80, 90, 99, 100];
    let others = lines().into_iter().map(|line| {
        levels.map(|nice| beside_who_was_first(&line, (nice, 0.0), Parts::others, 0..10))
    });
    let others: Vec<_> = others.collect();
    let all = levels.iter().enumerate();
    let all = all.map(|(n, _)| others.iter().map(|others| others[n]).sum::<f64>());
    let all: Vec<_> = all.map(|sum| sum / others.len() as f64).collect();
    // It has to go on with one hundredth in any case.
    let is_same = others.iter().all(|others| others[3] == others[4]);
    let is_less = all[..4].is_sorted_by(|one, next| one + 0.1 < *next);
    assert!(is_same && is_less, "{all:.2?} {others:.2?}");
}

/// If others are there first, it does not know what the line carries. It sees how much it
/// can get, and keeps a part of that. Until it has something to send, it can not see that.
#[test]
fn a_copy_that_is_half_nice_first_sees_how_much_it_can_get() {
    for line in lines() {
        for late in [0.0, 5.0] {
            let ours = beside_who_was_first(&line, (50, late), Parts::ours, 10..20);
            assert!(ours > 0.35, "{late} {ours:.2} {line:?}");
        }
    }
}

#[test]
fn it_keeps_to_a_bandwidth_limit() {
    for line in lines() {
        let limit = 0.3 * line.speeds[0].1 * 125_000.0;
        let ours = line.run(100, Some(limit as u64), 20).ours(5..20);
        assert!((0.29..=0.301).contains(&ours), "{ours:.3} {line:?}");
    }
}

#[test]
fn it_follows_a_line_that_changes_its_speed() {
    for mut line in lines() {
        let megabits = line.speeds[0].1;
        line.speeds.push((10.0, megabits / 4.0));
        line.speeds.push((30.0, megabits));
        let parts = line.run(100, None, 45);
        let (slower, faster) = (parts.ours(14..30), parts.ours(37..45));
        assert!(
            slower > 0.8 && faster > 0.9,
            "{slower:.2} {faster:.2} {line:?}"
        );
    }
}

#[test]
fn packets_that_queue_the_other_way_do_not_slow_it_down() {
    for mut line in lines() {
        line.elsewhere = vec![(6.0, 8.0), (10.0, 20.0)];
        let ours = line.run(100, None, 20).ours(5..20);
        assert!(ours > 0.95, "{ours:.3} {line:?}");
    }
}

/// Messages that take so long the way that the data goes, and the other way.
fn queue(trips: &mut Trips, now: Time, way: i64, other: i64) -> Time {
    trips.add(now, now, way, other)
}

#[test]
fn clocks_that_drift_apart_do_not_look_like_a_queue() {
    let mut trips = Trips::default();
    for n in 0..10_000 {
        // Three seconds in a hundred.
        let (now, drift) = (n * 25 * MILLISECOND, n as i64 * 750);
        let found = queue(&mut trips, now, 30_000 + drift, 30_000 - drift);
        assert_eq!(found, 0, "{n}");
    }
}

/// While nothing gets through, messages wait, and then come all at once. That is no queue
/// in front of the line.
#[test]
fn messages_that_were_held_up_together_do_not_count() {
    let mut trips = Trips::default();
    let mut now = 0;
    for _ in 0..20 {
        for _ in 0..16 {
            now += 25 * MILLISECOND;
            assert_eq!(queue(&mut trips, now, 30_000, 30_000), 0);
        }
        now += 100 * MILLISECOND;
        for n in 0..4 {
            let late = 100_000 - 25_000 * n;
            let found = queue(&mut trips, now + n as Time, 30_000 + late, 30_000);
            assert_eq!(found, 0);
        }
    }
}

/// If a message is lost, those behind it wait until it was sent again. The more often it asks,
/// the more of them do.
#[test]
fn it_asks_less_often_while_packets_get_lost() {
    let mut pacer = Pacer::new(100, None);
    let mut now = SECOND;
    // Messages arrive so long after each other or together, and so late.
    let mut intervals = |every: Time, late: &[i64]| {
        let intervals = late.iter().map(|late| {
            now += every;
            pacer.answered(now, now, 50_000 + late, 50_000, 0, 0);
            pacer.interval() / MILLISECOND
        });
        intervals.collect::<Vec<_>>()
    };
    let every = 25 * MILLISECOND;
    assert_eq!(intervals(every, &[0; 10]), [25; 10]);
    // They wait for a moment, as on a busy computer or a wireless network.
    assert_eq!(intervals(every, &[100_000]), [25]);
    assert_eq!(intervals(1, &[50_000, 5_000]), [25; 2]);
    assert_eq!(intervals(every, &[0; 10]), [25; 10]);
    // One finds no room in a queue.
    assert_eq!(intervals(every, &[50_000; 10]), [25; 10]);
    assert_eq!(intervals(every, &[200_000]), [25]);
    assert_eq!(intervals(1, &[100_000, 25_000]), [25; 2]);
    assert_eq!(intervals(every, &[0; 10]), [25; 10]);
    // One is lost by chance.
    assert_eq!(intervals(every, &[200_000]), [25]);
    assert_eq!(intervals(1, &[125_000, 25_000]), [25, 50]);
    // For two seconds, it asks less often.
    assert_eq!(intervals(50 * MILLISECOND, &[0; 39]), [50; 39]);
    assert_eq!(intervals(50 * MILLISECOND, &[0; 3])[1..], [25; 2]);
}

/// Where messages waited behind the copy's own data, that looked as if others were there. So it
/// starts over when they do not any more. But if it has been fast, others were there.
#[test]
fn it_starts_over_only_if_it_was_never_fast() {
    for fast in [1_000_000, 10_000_000] {
        let mut pacer = Pacer::new(100, None);
        let (mut now, mut arrived) = (SECOND, 0);
        // Messages arrive every 25 ms, for so long and so late, while so much data does.
        let mut answer = |pacer: &mut Pacer, count: Time, late: i64, speed: u64| {
            let rates = (0..count).map(|_| {
                now += 25 * MILLISECOND;
                arrived += speed / 40;
                pacer.answered(now, now, 50_000 + late, 50_000, arrived, arrived)
            });
            rates.last().unwrap()
        };
        answer(&mut pacer, 200, 0, fast);
        let slow = answer(&mut pacer, 200, 50_000, fast / 100);
        assert!(slow <= 100_000, "{slow}");
        pacer.start_over();
        let first = answer(&mut pacer, 1, 0, fast / 100);
        assert!(
            first < if pacer.is_fresh { 2_000_000 } else { 500_000 },
            "{first}"
        );
        assert_eq!(pacer.is_fresh, fast < 2_000_000);
    }
}

/// Some networks always pass on several packets together.
#[test]
fn messages_that_always_arrive_together_count() {
    let mut trips = Trips::default();
    let mut bunch = |number: Time, late: i64| {
        let now = number * 50 * MILLISECOND;
        let found = (0..3).map(|n| {
            let late = late + 100 * (2 - n as i64);
            queue(&mut trips, now + n, 30_000 + late, 30_000)
        });
        found.last().unwrap()
    };
    assert_eq!((0..40).map(|number| bunch(number, 0)).max(), Some(0));
    let after = (40..44).map(|number| bunch(number, 50_000)).last();
    assert_eq!(after, Some(50_000));
}

/// No queue shows others there, but the interface counts what it sends, all the time or once a
/// second.
#[test]
fn others_at_the_same_interface_get_what_they_want() {
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 10), (1000.0, 250)] {
        for (connections, counts_every) in [(4.0, 1000), (16.0, 1), (16.0, 1000), (64.0, 1)] {
            let line = Line {
                connections: Some(connections),
                counts_every,
                ..Line::new(megabits, round_trip, 100.0)
            };
            let shown = format!("{line:?}");
            for is_wireless in [false, true] {
                let line = Line {
                    is_wireless,
                    ..line.clone()
                };
                let alone = line.run(100, None, 60).ours(5..60);
                assert!(alone > 0.95, "{alone:.3} {line:?}");
            }
            let first = line.beside(&[(0.0, 90.0)]).run(100, None, 90);
            let first = [first.others(5..10), first.others(10..90)];
            assert!(first[0] > 0.9 && first[1] > 0.98, "{first:?} {shown}");
            // It does not wait for the next time if they take enough to be seen.
            let later = |seconds: Range<usize>| {
                mean(|shift| {
                    let line = line.beside(&[(26.1 + shift, 90.0)]);
                    line.run(100, None, seconds.end).others(seconds.clone())
                })
            };
            let (soon, later) = (later(33..37), later(47..60));
            assert!(connections > 16.0 || soon > 0.9, "{soon:.3} {shown}");
            assert!(later > 0.95, "{later:.3} {shown}");
            let back = line.beside(&[(0.0, 30.0)]).run(100, None, 60);
            let back = back.ours(37..60);
            assert!(back > 0.9, "{back:.3} {shown}");
            // When they need less than before, it takes most of the rest within seconds.
            let line = Line {
                steady: 0.3,
                ..line
            };
            let less = line.beside(&[(10.0, 14.0)]).run(100, None, 26);
            let less = less.ours(20..26);
            assert!(less > 0.45, "{less:.3} {shown}");
            // They may need only a part.
            for steady in [0.1, 0.4, 0.7, 0.9] {
                let line = Line {
                    steady,
                    ..line.clone()
                };
                let parts = line.run(100, None, 60);
                let others = parts.others(5..60);
                assert!(others > 0.99 * steady, "{others:.3} {steady} {shown}");
                let rest = parts.ours(20..60) / (0.97 - steady);
                assert!(rest > 0.6, "{rest:.3} {steady} {shown}");
            }
        }
    }
}

/// They may need only a part from the beginning. Then it does not take the rest step by step.
#[test]
fn a_copy_starts_fast_beside_others_at_the_same_interface() {
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 2)] {
        for (steady, counts_every) in [(0.1, 1), (0.1, 1000), (0.5, 1), (0.5, 1000)] {
            let line = Line {
                steady,
                counts_every,
                connections: Some(16.0),
                ..Line::new(megabits, round_trip, 100.0)
            };
            let ours = line.run(100, None, 3).ours(1..3);
            assert!(ours > 0.8 * (0.97 - steady), "{ours:.3} {line:?}");
        }
    }
}

/// Like downloads one after another. It does not take all back as soon as they pause.
#[test]
fn others_that_come_and_go_get_most_of_what_they_want() {
    let spells: Vec<_> = (1..6).map(|n| 10.0 * f64::from(n)).collect();
    let spells: Vec<_> = spells.iter().map(|at| (*at, at + 5.0)).collect();
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 10)] {
        for counts_every in [1, 1000] {
            let line = Line {
                counts_every,
                connections: Some(16.0),
                ..Line::new(megabits, round_trip, 100.0)
            };
            let others = line.beside(&spells).run(100, None, 60).others(10..60);
            assert!(others > 0.55 * 0.5, "{others:.3} {line:?}");
        }
    }
}

/// They may take long for more than they have. The copy leaves them room for that, but not
/// much more than they take.
#[test]
fn others_at_the_same_interface_get_faster_at_their_own_pace() {
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 10), (1000.0, 60)] {
        for (connections, claims, counts_every) in
            [(8.0, 1.0, 1), (32.0, 1.0, 1000), (32.0, 1.035, 1)]
        {
            let line = Line {
                connections: Some(connections),
                claims,
                counts_every,
                drops: true,
                ..Line::new(megabits, round_trip, 100.0)
            };
            let parts = |seconds: Range<usize>, what: fn(f64, f64) -> f64| {
                mean(|shift| {
                    let line = line.beside(&[(20.1 + shift, 120.0)]);
                    let parts = line.run(100, None, seconds.end);
                    let (ours, others) = parts.of(seconds.clone());
                    what(ours, others)
                })
            };
            let theirs = |_, others| others;
            let (soon, later) = (parts(41..51, theirs), parts(61..81, theirs));
            assert!(soon > 0.25 && later > 0.55, "{soon:.2} {later:.2} {line:?}");
            let used = parts(21..51, |ours, others| ours + others);
            assert!(used > 0.8, "{used:.2} {line:?}");
        }
        // Also if it has nothing to send now and then.
        for gaps in [(1000, 500), (3000, 1000), (5000, 2000)] {
            let line = Line {
                gaps: Some(gaps),
                connections: Some(16.0),
                drops: true,
                ..Line::new(megabits, round_trip, 100.0)
            };
            let others = mean(|shift| {
                let line = line.beside(&[(20.1 + shift, 120.0)]);
                line.run(100, None, 80).others(60..80)
            });
            assert!(others > 0.8, "{others:.2} {line:?}");
        }
    }
}

/// Then others have next to nothing, and it takes long until the copy really sends less. The
/// interface may also send a little less than it says that it can.
#[test]
fn others_are_seen_beside_a_hundred_connections() {
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 2), (1000.0, 60)] {
        for (claims, counts_every) in [(1.0, 1), (1.0, 1000), (1.04, 1), (1.04, 1000)] {
            let line = Line {
                claims,
                counts_every,
                connections: Some(150.0),
                holds: 0.2 * megabits * 125_000.0,
                ..Line::new(megabits, round_trip, 100.0)
            };
            let first = line.beside(&[(0.0, 90.0)]).run(100, None, 10);
            let first = first.others(3..10);
            let later = mean(|shift| {
                let line = line.beside(&[(20.1 + shift, 90.0)]);
                line.run(100, None, 60).others(45..60)
            });
            let log = format!("{first:.2} {later:.2} {line:?}");
            assert!(first > 0.95 && later > 0.95, "{log}");
        }
    }
}

/// What part of an interface each of several copies had in the last of 90 seconds. Each begins
/// three seconds after the one before.
fn parts_of_copies(count: usize, claims: f64, counts_every: usize) -> Vec<f64> {
    const SPEED: f64 = 125_000.0;
    struct Copy {
        pacer: Pacer,
        rate: u64,
        waits: f64,
        arrived: f64,
        had: f64,
    }
    let copies = (0..count).map(|_| Copy {
        pacer: Pacer::new(100, None),
        rate: START,
        waits: 0.0,
        arrived: 0.0,
        had: 0.0,
    });
    let mut copies: Vec<_> = copies.collect();
    let (mut counted, mut shown) = (0.0, 0.0);
    for now in 0..90_000 {
        // Each gets as much as the others, but no more than it has to send.
        let mut left = SPEED;
        let mut others = count;
        let mut order: Vec<_> = copies.iter_mut().collect();
        order.sort_by(|one, other| one.waits.total_cmp(&other.waits));
        for copy in order {
            let sends = copy.waits.min(left / others as f64);
            (left, others) = (left - sends, others - 1);
            (copy.waits, copy.arrived) = (copy.waits - sends, copy.arrived + sends);
            counted += 1.046 * sends;
            if now >= 30_000 {
                copy.had += sends / SPEED / 60_000.0;
            }
        }
        if now % counts_every == 0 {
            shown = counted;
        }
        for (n, copy) in copies.iter_mut().enumerate() {
            if now < 3000 * n {
                continue;
            }
            copy.waits = (copy.waits + copy.rate as f64 / 1000.0).min(4.0 * SPEED);
            if now % 10 == n % 10 {
                let time = now as Time * MILLISECOND;
                let speed = (1046.0 * SPEED / 0.984 * claims) as u64;
                let look = look(time, shown as u64, copy.arrived as u64);
                copy.pacer.port_shows(Some((speed, look)));
                let arrived = copy.arrived as u64;
                copy.rate = copy
                    .pacer
                    .answered(time, time, 1000, 1000, arrived, arrived);
            }
        }
    }
    copies.iter().map(|copy| copy.had).collect()
}

/// To each of them, the others look like any others.
#[test]
fn several_nice_copies_use_an_interface_together() {
    for count in [2, 3, 5] {
        for (claims, counts_every) in [(1.0, 1), (1.0, 1000), (1.035, 1), (1.035, 1000)] {
            let parts = parts_of_copies(count, claims, counts_every);
            let log = format!("{parts:.2?} {claims} {counts_every}");
            assert!(parts.iter().sum::<f64>() > 0.88, "{log}");
            // None of them is left with much less than the others.
            let least = 0.2 / count as f64;
            assert!(parts.iter().all(|part| *part > least), "{log}");
        }
    }
}

/// The interface has sent so much by a time, and so much of the copy has arrived.
fn look(at: Time, sent: u64, arrived: u64) -> Look {
    let (at, arrived_at) = (at + 9 * SECOND, at);
    Look {
        at,
        sent,
        arrived_at,
        arrived,
    }
}

/// If it counts once a second, the first look comes at some time in between. But then it
/// tells of a whole second.
#[test]
fn a_reading_begins_when_the_interface_counts() {
    let mut port = Port::new();
    port.speed = 1e6;
    let mut readings = (5..40).filter_map(|n| {
        let at = n * 100 * MILLISECOND;
        port.look = Some(look(at, 1_000_000 * (7 + n / 10), 0));
        port.read().map(|reading| (n, reading))
    });
    for n in [10, 20, 30] {
        assert_eq!(readings.next(), Some((n, (1e6, 0.0))));
    }
    // What it showed before it was gone does not count any more.
    port.look = Some(look(5 * SECOND, 11_000_000, 0));
    port.forget();
    assert_eq!(port.read(), None);
}

/// Some tunnels and virtual machines do not know how fast they are.
#[test]
fn an_interface_that_claims_another_speed_does_not_hold_it_up() {
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 10), (1000.0, 150)] {
        for (claims, late) in [
            (0.05, 0.0),
            (0.05, 1.0),
            (0.5, 1.0),
            (0.9, 0.0),
            (20.0, 0.0),
        ] {
            let line = Line {
                claims,
                late,
                connections: Some(16.0),
                ..Line::new(megabits, round_trip, 100.0)
            };
            let ours = line.run(100, None, 40).ours(10..40);
            assert!(ours > 0.95, "{ours:.3} {line:?}");
        }
    }
}

/// It may be gone, or the data may take another one. Here it is not seen that others leave.
#[test]
fn an_interface_that_stops_counting_does_not_hold_it_up() {
    for vanishes in [false, true] {
        let line = Line {
            counts_until: 12.0,
            vanishes,
            connections: Some(16.0),
            ..Line::new(1000.0, 10, 100.0)
        };
        let ours = line.beside(&[(6.0, 12.0)]).run(100, None, 40);
        let (before, after) = (ours.ours(10..12), ours.ours(20..40));
        let log = format!("{vanishes} {before:.2} {after:.2}");
        assert!(before < 0.5 && after > 0.95, "{log}");
    }
    // If more of the copy arrives than it sends in all, it does not send that.
    let mut port = Port::new();
    (port.speed, port.most) = (1e6, 0.0);
    let mut shows = |n: u64, all, ours| {
        let at = n * 100 * MILLISECOND;
        port.look = Some(look(at, n * all, n * ours));
        port.read();
        port.most
    };
    assert!((1..50).all(|n| shows(n, 50_000, 40_000) == 0.0));
    assert!((50..100).any(|n| shows(n, 50_000, 60_000) == f64::INFINITY));
}

/// It never fills the interface for long, so nothing shows that others are gone.
#[test]
fn a_copy_with_pauses_takes_back_what_others_leave() {
    for gaps in [(500, 50), (1000, 500), (5000, 2000)] {
        let line = Line {
            gaps: Some(gaps),
            connections: Some(16.0),
            ..Line::new(1000.0, 10, 100.0)
        };
        let ours = |line: Line| line.run(100, None, 80).ours(40..80);
        let line = line.beside(&[(10.0, 20.0)]);
        let light = ours(Line {
            steady: 0.03,
            ..line.clone()
        });
        let beside = ours(line.clone());
        let alone = ours(line.beside(&[]));
        let log = format!("{light:.2} {beside:.2} {alone:.2} {line:?}");
        assert!(beside > 0.95 * alone, "{log}");
        // Those that go on sending a little do not hold it up after each pause.
        assert!(light > 0.8 * alone, "{log}");
    }
}

/// There it also first sees how fast it can be, however late it has something to send.
#[test]
fn a_copy_that_is_half_nice_keeps_half_of_an_interface() {
    for (megabits, round_trip) in [(200.0, 60), (1000.0, 150)] {
        let line = Line {
            connections: Some(16.0),
            ..Line::new(megabits, round_trip, 100.0)
        };
        for (nice, late, keeps) in [(20, 0.0, 0.8), (50, 0.0, 0.5), (50, 5.0, 0.5)] {
            let ours = beside_who_was_first(&line, (nice, late), Parts::ours, 10..20);
            let expected = keeps - 0.1..keeps + 0.05;
            assert!(expected.contains(&ours), "{nice} {late} {ours:.2} {line:?}");
        }
        // Others that only take a part at first do not make it think that it is slower.
        for (nice, steady, keeps) in [(1, 0.7, 0.9), (50, 0.7, 0.4), (50, 0.9, 0.4)] {
            let line = Line {
                steady,
                ..line.clone()
            };
            let ours = line.beside(&[(12.0, 60.0)]).run(nice, None, 40);
            let ours = ours.ours(20..40);
            assert!(ours > keeps, "{nice} {steady} {ours:.2} {line:?}");
        }
    }
}

/// They need no more, but what is dropped of that slows them down.
#[test]
fn others_that_take_little_lose_nothing() {
    for line in lines() {
        for steady in [0.08, 0.3] {
            let line = Line {
                steady,
                ..line.clone()
            };
            let (ours, others) = line.run(100, None, 40).of(5..40);
            assert!(others > 0.999 * steady, "{others:.4} {line:?}");
            assert!(ours + others > 0.96, "{ours:.3} {line:?}");
        }
    }
}

/// That is how a connection goes on that lost much in the beginning. It takes long to get
/// faster, but no longer than if it had the line alone.
#[test]
fn others_that_begin_with_little_get_more_and_more() {
    for line in lines() {
        for steady in [0.05, 0.1] {
            let others = vec![(5.0, 100.0)];
            let line = Line {
                steady,
                others,
                ..line.clone()
            };
            let has_half = |begins| {
                let line = Line {
                    begins,
                    ..line.clone()
                };
                let parts = line.run(100, None, 60);
                (5..60).find(|n| parts.others(*n..n + 1) > 0.5)
            };
            let (beside, alone) = (has_half(0.0), has_half(100.0).unwrap());
            assert!(
                beside.is_some_and(|beside| beside <= alone + 2),
                "{beside:?} instead of {alone}: {line:?}"
            );
        }
    }
}

/// While it reads a large directory, for example.
#[test]
fn it_begins_slowly_however_long_it_had_nothing_to_send() {
    let mut pacer = Pacer::new(100, None);
    for n in 1..500 {
        let now = n * 10 * MILLISECOND;
        let rate = pacer.answered(now, now, 5000, 5000, 0, 0);
        assert_eq!(rate, START);
    }
}

/// Between files, for example. What is there for half a second after a longer one goes as fast
/// as the transport gets in that time.
#[test]
fn it_goes_on_as_fast_after_a_gap() {
    for line in lines() {
        for (every, gap, least) in [(500, 50, 0.92), (1000, 200, 0.92), (2000, 1500, 0.4)] {
            let gaps = Some((every, gap));
            let line = Line {
                gaps,
                ..line.clone()
            };
            let ours = line.run(100, None, 20).ours(4..20);
            let possible = 1.0 - gap as f64 / every as f64;
            assert!(ours > least * possible, "{ours:.3} {line:?}");
        }
    }
}

/// They take little at first, and what is on a login that carries data waits for that.
#[test]
fn new_connections_do_not_look_like_a_full_line() {
    let mut pacer = Pacer::new(100, None);
    let (mut now, mut sent, mut arrived, mut rate) = (0, 0, 0, START);
    for n in 0..60 {
        now += 25 * MILLISECOND;
        sent += rate / 40;
        let is_new = n < 20;
        let passes = if is_new { START / 40 } else { u64::MAX / 2 };
        arrived = sent.min(arrived + passes);
        let waits = if is_new && n > 10 { 50_000 } else { 0 };
        rate = pacer.answered(now, now, 30_000 + waits, 30_000, sent, arrived);
    }
    assert!(rate > 20 * START, "{rate}");
}

#[test]
fn it_sends_less_if_no_answer_comes() {
    let mut pacer = Pacer::new(100, None);
    let mut now = 0;
    let mut arrived = 0;
    let mut rate = 0;
    for _ in 0..200 {
        now += 25 * MILLISECOND;
        arrived += rate / 40;
        rate = pacer.answered(now, now, 30_000, 30_000, arrived, arrived);
    }
    let before = rate;
    assert!(before > 10 * START, "{before}");
    // A lost packet can take that long.
    assert_eq!(pacer.unanswered(now, 300 * MILLISECOND, arrived), None);
    for waits in (400..1500).step_by(25) {
        let now = now + waits * MILLISECOND;
        rate = pacer
            .unanswered(now, waits * MILLISECOND, arrived)
            .unwrap_or(rate);
    }
    assert!(rate < before / 5, "{rate} {before}");
}

/// The transport took more than it can send. A copy that others want to pass would go on
/// with that for long.
#[test]
fn it_does_not_send_more_while_much_is_held() {
    let mut pacer = Pacer::new(100, None);
    let (mut now, mut arrived, mut sent, mut rate) = (0, 0, 0, START);
    // The transport gets ten megabytes a second through, and the line has room.
    for _ in 0..400 {
        now += 25 * MILLISECOND;
        sent += rate / 40;
        arrived = sent.min(arrived + 250_000);
        rate = pacer.answered(now, now, 30_000, 30_000, sent, arrived);
        assert!(sent - arrived < 2_500_000, "{now} {}", sent - arrived);
    }
    assert!(arrived > 80_000_000, "{arrived}");
}

/// What that one had never arrives, and it does not wait for it for ever.
#[test]
fn it_still_gets_faster_after_it_lost_a_connection() {
    let mut pacer = Pacer::new(100, None);
    let (mut now, mut arrived, mut rate) = (0, 0, START);
    for n in 0..1600 {
        now += 25 * MILLISECOND;
        let lost = if n < 200 { 0 } else { 50_000_000 };
        // The line gets twice as fast.
        let passes = if n < 800 { 250_000 } else { 500_000 };
        arrived += passes.min(rate / 40);
        rate = pacer.answered(now, now, 30_000, 30_000, arrived + lost, arrived);
    }
    assert!(rate > 18_000_000, "{rate}");
}

/// For work on these rules: what comes of them on each line, in percent. Alone in the first,
/// second and third second and then; what others have who were there first, after 0, 2, 5
/// and 10 seconds, and later ones after 1, 3, 6 and 14; what the copy has when they have
/// left, after 0 and 2; and what others have who come for one second in four, and how much
/// is used then.
#[test]
#[ignore = "prints a table"]
fn report() {
    println!(
        "line               alone          | others first   | others later   | back   | bursts"
    );
    for line in lines() {
        let alone = line.run(100, None, 20);
        let first = |from: usize, to: usize| {
            mean(|shift| {
                let mut line = line.beside(&[(0.0, 50.0)]);
                line.begins = 10.0 + 10.0 * shift;
                let begins = line.begins.ceil() as usize;
                line.run(100, None, begins + to)
                    .others(begins + from..begins + to)
            })
        };
        let later = |from: usize, to: usize| {
            mean(|shift| {
                let line = line.beside(&[(5.1 + shift, 60.0)]);
                line.run(100, None, 6 + to).others(6 + from..6 + to)
            })
        };
        let back = |from: usize, to: usize| {
            mean(|shift| {
                let line = line.beside(&[(6.0, 35.1 + shift)]);
                line.run(100, None, 36 + to).ours(36 + from..36 + to)
            })
        };
        let bursts: Vec<_> = (2..10).map(|n| 4.0 * f64::from(n)).collect();
        let bursts: Vec<_> = bursts.iter().map(|at| (*at, at + 1.0)).collect();
        let bursts = line.beside(&bursts).run(100, None, 40).of(8..40);
        let columns = [
            &[alone.ours(0..1), alone.ours(1..2), alone.ours(2..3)][..],
            &[alone.ours(3..20)],
            &[first(0, 2), first(2, 5), first(5, 10), first(10, 20)],
            &[later(1, 3), later(3, 6), later(6, 14), later(14, 30)],
            &[back(0, 2), back(2, 6)],
            &[4.0 * bursts.1, bursts.0 + bursts.1],
        ];
        let columns = columns.map(|columns| {
            let columns = columns.iter().map(|part| format!("{:4.0}", 100.0 * part));
            columns.collect::<String>()
        });
        let wireless = if line.is_wireless { "~" } else { " " };
        println!(
            "{:4} {:3} {:3}{wireless} {} {} | {} | {} | {} | {}",
            line.speeds[0].1,
            line.round_trip,
            line.room,
            columns[0],
            columns[1],
            columns[2],
            columns[3],
            columns[4],
            columns[5],
        );
    }
}
