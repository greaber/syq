use super::*;

mod tcp;

const MIB: u64 = 1 << 20;

/// A connection in virtual time.
#[derive(Clone, Copy)]
struct Line {
    /// Bytes a second.
    pace: f64,
    /// Brings nothing after this many bytes.
    stalls: u64,
    /// Brings hardly anything after this many.
    slows: u64,
    /// How long each request waits for an answer.
    wait: Duration,
}
impl Line {
    fn new(pace: f64) -> Self {
        Self {
            pace,
            stalls: u64::MAX,
            slows: u64::MAX,
            wait: SETUP,
        }
    }
}

const SETUP: Duration = Duration::from_millis(100);

/// Download `size` bytes over `lines`, the first of which has the response
/// with the whole file. Returns the seconds that took, the requests for
/// ranges, and the bytes that arrived for nothing.
fn simulate(size: u64, lines: &[Line]) -> (f64, usize, u64) {
    const STEP: Duration = Duration::from_millis(10);
    struct State {
        known: Experience,
        /// The part, where the response is, where it ends, and from when on.
        reading: Option<(usize, u64, u64, Instant)>,
        whole: bool,
        brought: u64,
        used: u64,
    }
    let start = Instant::now();
    let mut now = start;
    let mut plan = Plan::new(size, lines.len(), SETUP, now);
    plan.running = lines.len();
    assert!(plan.go_on(&(0..1), now));
    let mut states: Vec<_> = (0..lines.len())
        .map(|number| State {
            known: Experience {
                pace: None,
                wait: SETUP,
            },
            reading: (number == 0).then_some((FIRST, 0, size, now)),
            whole: number == 0,
            brought: 0,
            used: 0,
        })
        .collect();
    let (mut claims, mut requests, mut wasted) = (Vec::new(), 0, 0);
    while plan.done < size {
        now += STEP;
        assert!(now - start < Duration::from_secs(600), "{plan:?}");
        for (line, state) in lines.iter().zip(&mut states) {
            let Some((id, at, end, from)) = state.reading else {
                if let Some((id, range)) = plan.take(state.known, now) {
                    state.reading = Some((id, range.start, range.end, now + line.wait));
                    state.used = 0;
                    requests += 1;
                }
                continue;
            };
            if from > now || state.brought >= line.stalls {
                continue;
            }
            let slow = state.brought >= line.slows;
            let pace = if slow { 3e4 } else { line.pace };
            let length = ((pace * STEP.as_secs_f64()) as u64).min(end - at);
            state.brought += length;
            let (wanted, more) = plan.arrived(id, at..at + length, state.whole, now);
            let used: u64 = wanted.iter().map(|range| range.end - range.start).sum();
            state.used += used;
            wasted += length - used;
            plan.done += used;
            claims.extend(wanted.into_iter().map(|range| (range.start, range.end)));
            state.reading = Some((id, at + length, end, from));
            if !more || at + length == end {
                plan.leave(id);
                state.reading = None;
                state.whole = false;
                let seconds = (now + STEP + line.wait - from).as_secs_f64();
                state.known = Experience {
                    pace: Some(state.used as f64 / seconds).filter(|pace| *pace > 0.0),
                    wait: line.wait,
                };
            }
        }
    }
    // Every byte was written exactly once.
    claims.sort_unstable();
    assert_eq!(claims.first().unwrap().0, 0);
    assert_eq!(claims.last().unwrap().1, size);
    assert!(claims.windows(2).all(|pair| pair[0].1 == pair[1].0));
    ((now - start).as_secs_f64(), requests, wasted)
}

#[test]
fn equal_connections_share_a_file_evenly() {
    let (seconds, requests, _) = simulate(256 * MIB, &[Line::new(4e6); 8]);
    let ideal = 256.0 * MIB as f64 / 32e6;
    assert!(seconds < ideal * 1.15, "{seconds} s, ideally {ideal} s");
    assert!(requests < 100, "{requests} requests");
}

#[test]
fn slow_connections_do_not_hold_up_a_fast_first_one() {
    let mut lines = [Line::new(5e4); 4];
    lines[0].pace = 10e6;
    let (seconds, ..) = simulate(64 * MIB, &lines);
    let alone = 64.0 * MIB as f64 / 10e6;
    // The others would need another 14 seconds for what they had taken.
    assert!(seconds < alone + 1.5, "{seconds} s, alone {alone} s");
}

#[test]
fn a_slow_first_connection_is_relieved() {
    let mut lines = [Line::new(10e6); 4];
    lines[0].pace = 1e5;
    let (seconds, ..) = simulate(64 * MIB, &lines);
    let ideal = 64.0 * MIB as f64 / 30e6;
    assert!(seconds < ideal + 1.5, "{seconds} s, ideally {ideal} s");
}

/// A rule that helps one case can cost another more. A change of the rules
/// should not raise the average. Connections are at full speed from the start
/// here, which makes the short first parts look worse than in `tcp`.
#[test]
fn little_time_is_lost_over_many_kinds_of_connections() {
    let (mut lost, mut cases) = (0.0, 0);
    for size in [16, 48, 128, 256] {
        for count in [2, 4, 8, 16] {
            for (pace, wait) in [(1e6, 30), (2.5e6, 10), (5e6, 80), (12e6, 30), (12e6, 250)] {
                for uneven in [0.0, 0.15] {
                    let line = |number: usize| Line {
                        pace: pace * (1.0 - (number * 7 % 5) as f64 * uneven),
                        wait: Duration::from_millis(wait),
                        ..Line::new(pace)
                    };
                    let lines: Vec<_> = (0..count).map(line).collect();
                    let together: f64 = lines.iter().map(|line| line.pace).sum();
                    let ideal = (size * MIB) as f64 / together;
                    let (seconds, ..) = simulate(size * MIB, &lines);
                    lost += (seconds - ideal) / (ideal + 3.0 * wait as f64 / 1e3);
                    cases += 1;
                }
            }
        }
    }
    let average = lost / f64::from(cases);
    assert!(average < 0.28, "{:.1}% on average", average * 100.0);
}

#[test]
fn stalled_connections_are_relieved() {
    for stalled in [0, 2] {
        let mut lines = [Line::new(10e6); 4];
        lines[stalled].stalls = 3 * MIB;
        let (seconds, ..) = simulate(64 * MIB, &lines);
        assert!(
            seconds < 5.0,
            "{seconds} s with connection {stalled} stalled"
        );
    }
}

/// How fast a connection has been on average says little then.
#[test]
fn connections_that_lose_their_speed_are_relieved() {
    for slow in 0..8 {
        for after in [1, 5, 9, 14] {
            let mut lines = [Line::new(5e6); 8];
            lines[slow].slows = after * MIB;
            let (seconds, ..) = simulate(128 * MIB, &lines);
            let others = 128.0 * MIB as f64 / 35e6;
            assert!(
                seconds < others + 3.0,
                "{seconds} s, {others} s without connection {slow} that slows after {after} MiB"
            );
        }
    }
}

/// Answers can take much longer than the first one did. Asking again must
/// not make the server start over, whichever connections it is slow for.
#[test]
fn slow_answers_are_waited_for() {
    for seconds in [1, 3, 10, 50] {
        for slow in [&[1, 2, 3][..], &[1, 2], &[3]] {
            let mut lines = [Line::new(4e6); 4];
            for number in slow {
                lines[*number].wait = Duration::from_secs(seconds);
            }
            let (took, requests, wasted) = simulate(64 * MIB, &lines);
            let alone = 64.0 * MIB as f64 / 4e6;
            let case = format!(
                "{slow:?} at {seconds} s: {took} s, {requests} requests, {wasted} bytes for nothing"
            );
            assert!(took < alone + 2.0 * seconds as f64, "{case}");
            assert!(requests < 60 && wasted < 16 * MIB, "{case}");
        }
    }
}

fn new() -> Experience {
    Experience {
        pace: None,
        wait: Duration::ZERO,
    }
}

fn plan(size: u64, limit: usize) -> (Plan, Instant) {
    let now = Instant::now();
    (Plan::new(size, limit, Duration::ZERO, now), now)
}

#[test]
fn what_a_connection_gives_back_joins_what_is_free() {
    let (mut plan, now) = plan(8 * MIB, 4);
    let ids: Vec<_> = (0..3)
        .map(|_| {
            let (id, range) = plan.take(new(), now).unwrap();
            assert_eq!(range.end - range.start, MIB);
            id
        })
        .collect();
    let half = plan.claim(ids[1], 6 * MIB, MIB / 2, false, now);
    assert_eq!(half, 6 * MIB..6 * MIB + MIB / 2);
    for id in [ids[1], ids[0], ids[2]] {
        plan.leave(id);
    }
    let free: Vec<_> = plan.free.into_iter().collect();
    assert_eq!(free, [(0, 6 * MIB), (6 * MIB + MIB / 2, 8 * MIB)]);
}

#[test]
fn a_silent_part_gets_one_more_reader_and_the_first_response_counts() {
    for breaks in [true, false] {
        let (mut plan, start) = plan(MIB, 4);
        let (id, range) = plan.take(new(), start).unwrap();
        assert_eq!(range, 0..MIB);
        assert_eq!(plan.take(new(), start), None);
        let later = start + STALLED;
        assert_eq!(plan.take(new(), later), Some((id, 0..MIB)));
        assert_eq!(plan.take(new(), later + STALLED * 100), None);
        // Both use the same part, so they only differ in what comes when.
        let half = MIB / 2;
        let (wanted, more) = plan.arrived(id, 0..half, false, later);
        assert_eq!((wanted[0].clone(), more), (0..half, true));
        let (wanted, more) = plan.arrived(id, 0..half, false, later);
        assert!(wanted.is_empty() && !more);
        plan.leave(id);
        assert!(plan.free.is_empty());
        if breaks {
            // The one that is left ends too, and the rest is free again.
            plan.leave(id);
            assert_eq!(plan.take(new(), later).unwrap().1, half..MIB);
        } else {
            let (wanted, more) = plan.arrived(id, half..MIB, false, later);
            assert_eq!((wanted[0].clone(), more), (half..MIB, false));
        }
    }
}

/// It never depends on what others have asked for: that may be refused, break
/// or come slowly.
#[test]
fn the_first_connection_goes_on_past_all_others() {
    let end = 8 * MIB;
    let part = end - 2 * TRIAL..end - TRIAL;
    for received in [None, Some(0), Some(9)] {
        let (mut plan, now) = plan(end, 4);
        assert!(plan.go_on(&(0..1), now));
        let (done, range) = plan.take(new(), now).unwrap();
        assert_eq!(range, end - TRIAL..end);
        plan.arrived(done, range, false, now);
        plan.leave(done);
        let (other, range) = plan.take(new(), now).unwrap();
        assert_eq!(range, part);
        let from = part.start + received.unwrap_or(0);
        match received {
            None => plan.leave(other),
            Some(bytes) => {
                plan.arrived(other, part.start..part.start + bytes, false, now);
            }
        }
        let (wanted, more) = plan.arrived(FIRST, 0..part.start, true, now);
        assert_eq!((wanted[0].clone(), more), (0..part.start, true));
        // What is there is not written again, nor is what still comes.
        let (wanted, _) = plan.arrived(FIRST, part.start..end, true, now);
        assert_eq!(wanted[0], from..part.end);
        assert_eq!(wanted.len(), 1);
        if received.is_some() {
            let late = plan.arrived(other, from..part.end, false, now);
            assert_eq!(late, (vec![], false));
        }
    }
}

/// The one that asked, one that helps after a silence, and the first.
#[test]
fn a_part_with_three_readers_is_free_when_all_have_left() {
    let part = 6 * MIB..7 * MIB;
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let (mut plan, now) = plan(8 * MIB, 4);
        assert!(plan.go_on(&(0..1), now));
        plan.parts.get_mut(&plan.first).unwrap().end = part.start;
        plan.free = BTreeMap::from([(part.end, 8 * MIB)]);
        let asked = plan.add(&part, now);
        plan.arrived(asked, part.start..part.start + 9, false, now);
        // The first one comes to it, and is behind when it falls silent.
        plan.arrived(FIRST, 0..part.start + 20, true, now);
        plan.arrived(asked, part.start + 9..part.start + 40, false, now);
        assert_eq!((plan.first, plan.parts[&asked].readers), (asked, 2));
        let later = now + STALLED;
        assert_eq!(plan.join(new(), later).unwrap().0, asked);
        assert_eq!(plan.join(new(), later + STALLED * 9), None);
        let readers = [asked, asked, FIRST];
        for (left, reader) in order.into_iter().enumerate() {
            assert_eq!(plan.parts[&asked].readers, 3 - left);
            plan.leave(readers[reader]);
        }
        assert_eq!(plan.free, BTreeMap::from([(part.start + 40, 8 * MIB)]));
    }
}

#[test]
fn a_new_part_of_the_first_connection_does_not_look_slow() {
    let (mut plan, now) = plan(64 * MIB, 4);
    plan.free = BTreeMap::from([(0, MIB), (32 * MIB, 64 * MIB)]);
    assert!(plan.go_on(&(0..1), now));
    let at = |millis| now + Duration::from_millis(millis);
    plan.arrived(FIRST, 0..MIB, true, at(50));
    // It reads for a second what was there already.
    plan.arrived(FIRST, MIB..32 * MIB, true, at(1000));
    plan.arrived(FIRST, 32 * MIB..33 * MIB, true, at(1050));
    plan.arrived(FIRST, 33 * MIB..34 * MIB, true, at(1100));
    let pace = plan.parts[&plan.first].pace(at(1100)).unwrap();
    assert!(pace > 15.0 * MIB as f64, "{pace}");
}

#[test]
fn others_join_when_there_is_something_to_compare_with() {
    let (mut plan, now) = plan(8 * MIB, 8);
    plan.running = 1;
    assert!(plan.go_on(&(0..1), now));
    assert!(!plan.wanted(now) && plan.wanted(now + LOOK));
    // They can still come before anything else has.
    plan.joined(now);
    assert!(plan.tried && plan.trial.is_none());
    let (mut plan, now) = self::plan(8 * MIB, 8);
    plan.running = 1;
    assert!(plan.go_on(&(0..1), now));
    // What comes with the headers does not count.
    plan.arrived(FIRST, 0..RECORD, true, now);
    assert!(!plan.wanted(now));
    plan.arrived(FIRST, RECORD..2 * RECORD, true, now);
    assert!(plan.wanted(now));
    plan.joined(now + LOOK);
    assert!(plan.trial.is_some());
}

/// Bytes arrive in pieces that do not end where parts do.
#[test]
fn bytes_can_reach_into_the_next_part() {
    let end = 8 * MIB - TRIAL;
    // The other connection was refused, or still waits.
    for refused in [true, false] {
        let (mut plan, now) = plan(8 * MIB, 4);
        assert!(plan.go_on(&(0..1), now));
        let (other, range) = plan.take(new(), now).unwrap();
        assert_eq!(range, end..8 * MIB);
        let (wanted, more) = plan.arrived(FIRST, 0..end - 5, true, now);
        assert_eq!((wanted[0].clone(), more), (0..end - 5, true));
        if refused {
            plan.leave(other);
        }
        let (wanted, more) = plan.arrived(FIRST, end - 5..end + 9, true, now);
        assert_eq!((wanted, more), (vec![end - 5..end, end..end + 9], true));
        let (wanted, _) = plan.arrived(FIRST, end + 9..8 * MIB, true, now);
        assert_eq!(wanted[0], end + 9..8 * MIB);
    }
}

/// It asked for the part that the first connection was at, and gets no bytes
/// of the next one.
#[test]
fn a_second_reader_stays_behind_when_the_first_connection_goes_on() {
    let end = 8 * MIB - TRIAL;
    let (mut plan, now) = plan(8 * MIB, 4);
    assert!(plan.go_on(&(0..1), now));
    let (other, _) = plan.take(new(), now).unwrap();
    plan.arrived(FIRST, 0..6 * MIB, true, now);
    let later = now + STALLED;
    plan.arrived(other, end..end + 1, false, later);
    let (joined, range) = plan.join(new(), later).unwrap();
    assert_eq!(range, 6 * MIB..end);
    plan.leave(other);
    let (wanted, more) = plan.arrived(FIRST, 6 * MIB..end + 5, true, later);
    assert_eq!((wanted, more), (vec![6 * MIB..end, end + 1..end + 5], true));
    assert_ne!(plan.first, joined);
    assert_eq!(plan.parts[&plan.first].readers, 1);
    let late = plan.arrived(joined, 6 * MIB..end, false, later);
    assert_eq!(late, (vec![], false));
    // When it breaks, nobody holds back what it had.
    plan.leave(FIRST);
    assert_eq!(plan.free, BTreeMap::from([(end + 5, 8 * MIB)]));
}

/// Let the only connection fail as often as `plan` allows. Returns after how
/// many seconds it gives up, and the attempts.
fn try_until_given_up(plan: &mut Plan, now: Instant, error: impl Fn(u32) -> Refusal) -> (u64, u32) {
    let mut time = now;
    let mut attempts = 0;
    while !plan.given_up(time) {
        if plan.wanted(time) {
            attempts += 1;
            plan.running = 1;
            plan.failed(error(attempts).into(), false, time);
        }
        time += Duration::from_millis(50);
    }
    ((time - now).as_secs(), attempts)
}

#[test]
fn a_busy_server_is_given_time() {
    let busy = |seconds| {
        let wait = Duration::from_secs(seconds);
        move |_| Refusal::Busy(StatusCode::TOO_MANY_REQUESTS, wait)
    };
    let try_for = |error: &dyn Fn(u32) -> Refusal| {
        let (mut plan, now) = plan(MIB, 1);
        try_until_given_up(&mut plan, now, error)
    };
    let (seconds, attempts) = try_for(&busy(0));
    assert!(
        (20..25).contains(&seconds) && attempts < 12,
        "{seconds} s, {attempts}"
    );
    // One that asks for more time gets it, within limits.
    assert_eq!(try_for(&busy(30)).0, 90);
    let (seconds, attempts) = try_for(&busy(3600));
    assert!(
        (179..=181).contains(&seconds) && attempts == 3,
        "{seconds} s, {attempts}"
    );
    // Others are given up after a few attempts, also when it was busy before.
    let (seconds, attempts) = try_for(&|_| Refusal::Status(StatusCode::FORBIDDEN));
    assert!(
        seconds < 5 && attempts == ATTEMPTS,
        "{seconds} s, {attempts}"
    );
    let (seconds, attempts) = try_for(&|attempt| match attempt {
        1 => Refusal::Busy(StatusCode::TOO_MANY_REQUESTS, Duration::from_secs(60)),
        _ => Refusal::Changed,
    });
    assert!(
        (60..66).contains(&seconds) && attempts == ATTEMPTS,
        "{seconds} s, {attempts}"
    );
}

/// Not only the connection that it told so.
#[test]
fn a_server_that_wants_quiet_is_not_asked_by_others() {
    let (mut plan, now) = plan(8 * MIB, 4);
    let second = Duration::from_secs(1);
    plan.running = 4;
    let busy = |seconds| Refusal::Busy(StatusCode::TOO_MANY_REQUESTS, second * seconds);
    plan.failed(busy(30).into(), false, now);
    // A shorter time that another one is told does not count.
    plan.failed(busy(1).into(), false, now);
    assert!(plan.quiet(now + second * 29) && !plan.quiet(now + second * 30));
    plan.running = 0;
    assert!(!plan.wanted(now + second * 29) && plan.wanted(now + second * 30));
    // It is not given up in the meantime either, so the whole file is not
    // asked for.
    plan.patient = Some(now);
    assert!(!plan.given_up(now + second * 29) && plan.given_up(now + second * 30));
}

#[test]
fn a_time_to_wait_can_be_a_date() {
    let wait = |pairs: &[(&'static str, &str)]| retry_after(&headers(pairs)).map(|w| w.as_secs());
    let (now, later) = (
        ("date", "Sun, 13 Sep 2020 12:26:40 GMT"),
        ("retry-after", "Sun, 13 Sep 2020 12:27:10 GMT"),
    );
    assert_eq!(wait(&[("retry-after", "120")]), Some(120));
    assert_eq!(wait(&[now, later]), Some(30));
    let past = ("retry-after", "Sun, 13 Sep 2020 12:26:00 GMT");
    for without in [&[][..], &[now, past], &[("retry-after", "soon")], &[later]] {
        assert_eq!(wait(without), None, "{without:?}");
    }
}

#[test]
fn another_version_ends_the_sharing_for_good() {
    let (mut plan, now) = plan(MIB, 8);
    plan.running = 8;
    plan.ranged = true;
    plan.failed(Refusal::Changed.into(), false, now);
    assert_eq!((plan.limit, plan.most), (1, 1));
    // Others that fail later do not raise it again, nor does time.
    plan.failed(refused(), false, now);
    plan.recover(now + HOLD * 2);
    assert_eq!((plan.limit, plan.most), (1, 1));
}

/// The first connection alone brings a MiB in half a second. Returns how many
/// connections of `limit` are left after `together` came in the next second.
fn compare(limit: usize, together: u64) -> usize {
    let (mut plan, start) = plan(64 * MIB, limit);
    assert!(plan.go_on(&(0..1), start));
    let at = |millis| start + Duration::from_millis(millis);
    plan.arrived(FIRST, 0..MIB, true, at(500));
    plan.joined(at(500));
    assert_eq!(plan.compare(at(500)), Some(at(500) + TRIED));
    // Too little time has passed, or too little has come.
    plan.done = MIB;
    assert!(plan.compare(at(550)).is_some());
    plan.done = TRIAL - 1;
    assert!(plan.compare(at(1000)).is_some());
    plan.done = together;
    assert_eq!((plan.compare(at(1500)), plan.trial.is_none()), (None, true));
    plan.limit
}

/// Some servers take long to answer, and until then it looks as if the others
/// brought nothing.
#[test]
fn nothing_is_compared_before_the_others_are_answered() {
    let (mut plan, start) = plan(64 * MIB, 16);
    plan.setup = Duration::from_millis(100);
    assert!(plan.go_on(&(0..1), start));
    let at = |millis| start + Duration::from_millis(millis);
    plan.arrived(FIRST, 0..MIB, true, at(500));
    plan.fresh = 1;
    plan.joined(at(500));
    // The first one goes on, half as fast as it was alone.
    for second in 1..3 {
        plan.done = second * MIB;
        assert!(plan.compare(at(500 + second * 1000)).is_some());
    }
    assert_eq!((plan.limit, plan.trial.is_some()), (16, true));
    // One could take forever.
    let end = at(500) + PATIENT;
    plan.compare(end);
    plan.done = 4 * MIB;
    assert_eq!(plan.compare(end + Duration::from_secs(1)), None);
    assert_eq!((plan.limit, plan.trial.is_none()), (1, true));
}

/// It is not left for the first connection, which may be alone soon and would
/// have to read through everything before that.
#[test]
fn a_part_without_an_answer_is_read_by_another_during_the_comparison() {
    let (mut plan, start) = plan(64 * MIB, 8);
    plan.setup = Duration::from_millis(50);
    assert!(plan.go_on(&(0..1), start));
    let (_, waiting) = plan.take(new(), start).unwrap();
    let at = |millis| start + Duration::from_millis(millis);
    plan.arrived(FIRST, 0..MIB, true, at(300));
    plan.joined(at(300));
    let known = Experience {
        pace: Some(1e6),
        wait: Duration::from_millis(50),
    };
    assert_ne!(plan.take(known, at(150)).unwrap().1, waiting);
    assert_eq!(plan.take(known, at(300)).unwrap().1, waiting);
}

#[test]
fn connections_to_begin_with_have_to_pay() {
    // As fast as before, as far as that can be told.
    assert_eq!(compare(16, 2 * MIB), 1);
    assert_eq!(compare(16, 4 * MIB), 1);
    assert_eq!(compare(3, 4 * MIB), 1);
    // Each carries as much as the first.
    assert_eq!(compare(3, 6 * MIB), 3);
    assert_eq!(compare(2, 4 * MIB), 2);
    // On a faster link they do no harm.
    assert_eq!(compare(16, 8 * MIB), 16);
}

/// Two connections were closed for one, but one of them takes very long.
#[test]
fn a_surplus_connection_is_not_waited_for_for_long() {
    let start = Instant::now();
    let mut tuner = Tuner::new(1 << 40, Duration::from_millis(20), start);
    tuner.lower(1, 5e6, start);
    assert!(tuner.wait(true, start + PATIENT / 2));
    assert_eq!(tuner.observe(1, MOST, start + PATIENT / 2), 1);
    assert!(!tuner.wait(true, start + PATIENT));
}

#[test]
fn a_silent_connection_gets_help_beyond_the_limit() {
    let (mut plan, now) = plan(8 * MIB, 1);
    plan.running = 1;
    assert!(plan.go_on(&(0..1), now));
    plan.arrived(FIRST, 0..MIB, true, now);
    assert!(!plan.wanted(now + SILENT / 2));
    let later = now + SILENT;
    assert!(plan.wanted(later));
    plan.running = 2;
    assert_eq!(plan.allowed(later), 2);
    assert_eq!(plan.take(new(), later).unwrap().1, 8 * MIB - TRIAL..8 * MIB);
    // Not where the server has refused more than one.
    plan.most = 1;
    assert_eq!(plan.allowed(later), 1);
}

/// Bytes that are there already are read past.
#[test]
fn the_first_connection_reads_across_a_gap() {
    let (mut plan, now) = plan(8 * MIB, 2);
    plan.free = BTreeMap::from([(4 * MIB, 8 * MIB)]);
    assert_eq!(plan.arrived(FIRST, MIB..2 * MIB, true, now), (vec![], true));
    let (wanted, more) = plan.arrived(FIRST, 7 * MIB / 2..9 * MIB / 2, true, now);
    assert_eq!((wanted[0].clone(), more), (4 * MIB..9 * MIB / 2, true));
}

fn refused() -> Error {
    Refusal::Status(StatusCode::FORBIDDEN).into()
}

#[test]
fn refusals_lower_the_number_of_connections() {
    let (mut plan, now) = plan(MIB, 4);
    plan.running = 4;
    plan.failed(anyhow::anyhow!("broken"), true, now);
    assert_eq!((plan.limit, plan.most), (4, MOST));
    plan.failed(refused(), false, now);
    assert_eq!((plan.limit, plan.most, plan.running), (2, 2, 2));
    assert!(!plan.wanted(now));
    // It may allow more again later, unless it never sent a range.
    plan.recover(now + HOLD);
    assert_eq!(plan.most, 2);
    plan.ranged = true;
    plan.recover(now + HOLD / 2);
    assert_eq!(plan.most, 2);
    plan.recover(now + HOLD);
    assert_eq!(plan.most, 4);
}

#[test]
fn many_refusals_at_once_leave_all_attempts_to_the_last_connection() {
    let (mut plan, now) = plan(MIB, 16);
    plan.running = 16;
    for _ in 0..16 {
        plan.failed(refused(), false, now);
    }
    assert_eq!((plan.limit, plan.running, plan.failures), (1, 0, 1));
    assert!(plan.wanted(now));
    // It waits longer each time.
    plan.running = 1;
    plan.failed(refused(), false, now);
    assert!(!plan.wanted(now) && plan.wanted(now + Duration::from_millis(250)));
    assert!(plan.failures < ATTEMPTS);
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let pair = |(name, value): &(&'static str, &str)| {
        (HeaderName::from_static(name), value.parse().unwrap())
    };
    pairs.iter().map(pair).collect()
}

const HERE: &str = "https://cdn.test/a?id=1";

fn source(pairs: &[(&'static str, &str)]) -> Option<Source> {
    Source::new(
        &ureq::Agent::new_with_defaults(),
        (&HERE.parse().unwrap(), &HERE.parse().unwrap()),
        &headers(pairs),
        100,
        Duration::ZERO,
    )
}

#[test]
fn ranges_need_something_that_tells_versions_apart() {
    let ranges = ("accept-ranges", "bytes");
    let (old, new) = (
        "Sun, 13 Sep 2020 12:26:40 GMT",
        "Sun, 13 Sep 2020 12:26:50 GMT",
    );
    let (date, modified) = (("date", "Sun, 13 Sep 2020 12:28:00 GMT"), "last-modified");
    assert!(source(&[ranges, ("etag", "\"one\"")]).is_some());
    assert!(source(&[ranges, date, (modified, old)]).is_some());
    for unfit in [
        &[("etag", "\"one\"")][..],
        &[("accept-ranges", "none"), ("etag", "\"one\"")],
        &[ranges],
        &[ranges, (modified, old)],
        &[ranges, ("date", new), (modified, old)],
        &[ranges, date, (modified, old), ("etag", "W/\"one\"")],
        &[ranges, ("etag", "\"one\""), ("content-encoding", "gzip")],
        &[
            ranges,
            ("etag", "\"one\""),
            ("transfer-encoding", "chunked"),
        ],
    ] {
        assert!(source(unfit).is_none(), "{unfit:?}");
    }
}

#[test]
fn a_part_has_to_be_what_was_asked_for() {
    let source = source(&[("accept-ranges", "bytes"), ("etag", "\"one\"")]).unwrap();
    let accept = |url: &str, status: u16, pairs: &[(&'static str, &str)]| {
        let status = StatusCode::from_u16(status).unwrap();
        source.accept(&url.parse().unwrap(), status, &headers(pairs), &(20..40))
    };
    let (tag, range, length) = (
        ("etag", "\"one\""),
        ("content-range", "bytes 20-39/100"),
        ("content-length", "20"),
    );
    assert_eq!(accept(HERE, 206, &[tag, range, length]), Ok(40));
    let shorter = [
        tag,
        ("content-range", "bytes 20-29/100"),
        ("content-length", "10"),
    ];
    assert_eq!(accept(HERE, 206, &shorter), Ok(30));
    let unfit =
        |pairs: &[(&'static str, &str)]| matches!(accept(HERE, 206, pairs), Err(Refusal::Unfit(_)));
    assert!(unfit(&[range, length]));
    assert!(unfit(&[tag, length]));
    assert!(unfit(&[tag, range]));
    assert!(unfit(&[tag, range, ("content-length", "100")]));
    assert!(unfit(&[tag, range, length, ("content-encoding", "gzip")]));
    assert!(unfit(&[
        tag,
        range,
        length,
        ("transfer-encoding", "chunked")
    ]));
    assert!(unfit(&[tag, ("content-range", "bytes 19-38/100"), length]));
    assert!(unfit(&[
        tag,
        ("content-range", "bytes 20-40/100"),
        ("content-length", "21")
    ]));
    for other in [
        "https://cdn.test/a?id=2",
        "https://cdn.test/a",
        "https://cdn.test/b?id=1",
        "http://cdn.test/a?id=1",
        "https://example.test/a?id=1",
    ] {
        let moved = accept(other, 206, &[tag, range, length]);
        assert!(matches!(moved, Err(Refusal::Unfit(_))), "{other}");
    }
    let resized = [tag, ("content-range", "bytes 20-39/101"), length];
    let other = ("etag", "\"two\"");
    assert_eq!(accept(HERE, 206, &resized), Err(Refusal::Changed));
    assert_eq!(
        accept(HERE, 206, &[other, range, length]),
        Err(Refusal::Changed)
    );
    assert_eq!(accept(HERE, 200, &[other]), Err(Refusal::Changed));
    assert_eq!(
        accept(HERE, 200, &[tag]),
        Err(Refusal::Status(StatusCode::OK))
    );
    let busy = accept(HERE, 429, &[("retry-after", "7")]);
    let wait = Duration::from_secs(7);
    assert_eq!(
        busy,
        Err(Refusal::Busy(StatusCode::TOO_MANY_REQUESTS, wait))
    );
    // The version of an error page says nothing.
    let status = Refusal::Status(StatusCode::FORBIDDEN);
    assert_eq!(accept(HERE, 403, &[other]), Err(status));
}

/// Nothing may write once the file is no longer the download's own.
#[test]
fn the_stage_takes_no_writes_after_the_end() {
    let file = tempfile::tempfile().unwrap();
    let stage = Stage(RwLock::new(Some(file.as_raw_fd())));
    stage.write(b"part", 4).unwrap();
    stage.end();
    assert!(stage.write(b"late", 0).is_err());
    let mut bytes = [1; 8];
    file.read_exact_at(&mut bytes, 0).unwrap();
    assert_eq!(&bytes, b"\0\0\0\0part");
}

#[test]
fn content_ranges_have_to_be_complete() {
    assert_eq!(content_range("bytes 5-9/100"), Some((5, 10, 100)));
    for value in [
        "bytes 5-9/*",
        "bytes */100",
        "bytes 5-/100",
        "items 5-9/100",
        "",
    ] {
        assert_eq!(content_range(value), None, "{value}");
    }
}

/// The numbers of connections that `Tuner` goes through when `speed` tells
/// what so many reach together, in bytes a second.
fn tune(size: u64, setup: u64, most: usize, speed: impl Fn(usize) -> f64) -> Vec<usize> {
    follow(size, setup, most, usize::MAX, speed)
}

/// The same for a long download, but only for so many hundredths of a second.
fn tune_for(steps: usize, speed: impl FnMut(usize) -> f64) -> Vec<usize> {
    follow(1 << 40, 20, MOST, steps, speed)
}

fn follow(
    size: u64,
    setup: u64,
    most: usize,
    steps: usize,
    mut speed: impl FnMut(usize) -> f64,
) -> Vec<usize> {
    let mut now = Instant::now();
    let mut tuner = Tuner::new(size, Duration::from_millis(setup), now);
    let (mut done, mut limit) = (0.0, tuner.limit());
    let mut limits = vec![limit];
    for _ in 0..steps {
        if done as u64 >= size {
            break;
        }
        now += Duration::from_millis(10);
        done += speed(limit) * 0.01;
        let next = tuner.observe((done as u64).min(size), most, now);
        if next != limit {
            limits.push(next);
        }
        limit = next;
    }
    limits
}

#[test]
fn more_connections_are_opened_while_they_pay() {
    let throttled = |n| n as f64 * 4e6;
    assert_eq!(tune(1 << 30, 20, MOST, throttled), [8, 16, 32]);
    assert_eq!(tune(1 << 30, 600, MOST, throttled), [16, 32]);
    // A link that eight connections fill.
    let filled = |n: usize| n.min(8) as f64 * 4e6;
    assert_eq!(tune(512 * MIB, 20, MOST, filled), [8, 16, 8]);
}

#[test]
fn connections_that_do_not_pay_are_closed() {
    assert_eq!(tune(1 << 30, 20, MOST, |_| 100e6), [8, 16, 8]);
}

/// When a few connections seem to be enough, they are until they lose speed.
#[test]
fn few_connections_are_kept_while_they_are_fast() {
    let start = Instant::now();
    let mut tuner = Tuner::new(1 << 40, Duration::from_millis(20), start);
    tuner.lower(1, 50e6, start);
    let (mut done, mut limits) = (0.0, vec![]);
    for step in 0..900 {
        let speed = if step < 500 { 45e6 } else { 40e6 };
        done += speed * 0.01;
        let now = start + Duration::from_millis(10 * step);
        limits.push(tuner.observe(done as u64, MOST, now));
    }
    assert!(limits[..500].iter().all(|limit| *limit == 1));
    // It takes two whole measurements to notice. The others add nothing either.
    assert_eq!(limits[561], 8);
    assert_eq!(limits[899], 1);
}

/// Two would be enough for that, but it is not known.
#[test]
fn many_connections_need_not_be_faster_than_two_would_be() {
    let start = Instant::now();
    let mut tuner = Tuner::new(1 << 40, Duration::from_millis(20), start);
    tuner.lower(1, 12e6, start);
    let (mut done, mut limit) = (0.0, 1);
    for step in 0..900 {
        done += if limit == 1 { 6e4 } else { 12e4 };
        let now = start + Duration::from_millis(10 * step);
        limit = tuner.observe(done as u64, MOST, now);
        assert!(limit >= 8 || step < 100, "{limit} after step {step}");
    }
}

#[test]
fn silence_changes_nothing() {
    assert_eq!(tune_for(200, |_| 0.0), [8]);
    let mut calls = 0;
    let paused = move |_| {
        calls += 1;
        if calls > 1000 {
            0.0
        } else {
            100e6
        }
    };
    assert_eq!(tune_for(3000, paused), [8, 16, 8]);
}

#[test]
fn small_files_use_as_many_connections_as_they_have_megabytes() {
    assert_eq!(tune(3 * MIB, 600, MOST, |_| 1e6), [3]);
    assert_eq!(tune(12 * MIB, 600, MOST, |_| 30e6), [12]);
    // More only while there is enough left to do.
    assert_eq!(tune(12 * MIB, 20, MOST, |n| n as f64 * 5e5), [8, 12]);
}

#[test]
fn no_more_connections_are_tried_than_the_server_allows() {
    assert_eq!(tune(1 << 30, 20, 6, |n| n as f64 * 4e6), [8, 6]);
}
