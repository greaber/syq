use super::*;

const MIB: u64 = 1 << 20;

/// A connection in virtual time.
struct Line {
    id: usize,
    /// Bytes a second.
    pace: f64,
    /// Brings nothing after this many bytes.
    stalls: u64,
    known: Experience,
    /// Where it reads, from when on.
    at: Option<(u64, Instant)>,
    brought: u64,
}

/// Download `size` bytes over connections of these paces, the first of which
/// has the whole file ahead of it. Returns the seconds that took and the
/// requests for ranges.
fn simulate(size: u64, lines: &[(f64, u64)], wait: Duration) -> (f64, usize) {
    const STEP: Duration = Duration::from_millis(10);
    let start = Instant::now();
    let mut now = start;
    let mut plan = Plan::new(size, lines.len(), wait);
    plan.running = lines.len();
    assert!(plan.go_on(0, now));
    let mut lines: Vec<_> = (lines.iter().enumerate())
        .map(|(number, &(pace, stalls))| Line {
            id: if number == 0 {
                FIRST
            } else {
                AFTER_FIRST + number
            },
            pace,
            stalls,
            known: Experience { pace: None, wait },
            at: None,
            brought: 0,
        })
        .collect();
    lines[0].at = Some((0, now));
    let (mut claims, mut requests) = (Vec::new(), 0);
    while plan.done < size {
        now += STEP;
        assert!(now - start < Duration::from_secs(600), "{plan:?}");
        for line in &mut lines {
            let id = line.id;
            let Some((at, _)) = line.at.filter(|(_, from)| *from <= now) else {
                if line.at.is_none() {
                    if let Some(range) = plan.take(id, line.known, now) {
                        line.at = Some((range.start, now + wait));
                        requests += 1;
                    }
                }
                continue;
            };
            if line.brought >= line.stalls {
                continue;
            }
            let length = ((line.pace * STEP.as_secs_f64()) as u64).min(size - at);
            line.brought += length;
            let (wanted, more) = plan.arrived(id, at..at + length, id == FIRST, now);
            for range in wanted {
                plan.done += range.end - range.start;
                claims.push((range.start, range.end));
            }
            line.at = Some((at + length, now));
            if !more {
                line.known.pace = plan.parts[&id].pace(now);
                plan.give_back(id);
                line.at = None;
                if id == FIRST {
                    line.id = AFTER_FIRST;
                }
            }
        }
    }
    // Every byte was written exactly once.
    claims.sort_unstable();
    assert_eq!(claims.first().unwrap().0, 0);
    assert_eq!(claims.last().unwrap().1, size);
    assert!(claims.windows(2).all(|pair| pair[0].1 == pair[1].0));
    ((now - start).as_secs_f64(), requests)
}

const NEVER: u64 = u64::MAX;

#[test]
fn equal_connections_share_a_file_evenly() {
    let (seconds, requests) = simulate(256 * MIB, &[(4e6, NEVER); 8], Duration::from_millis(100));
    let ideal = 256.0 * MIB as f64 / 32e6;
    assert!(seconds < ideal * 1.15, "{seconds} s, ideally {ideal} s");
    assert!(requests < 100, "{requests} requests");
}

#[test]
fn slow_connections_do_not_hold_up_a_fast_first_one() {
    let mut lines = [(5e4, NEVER); 4];
    lines[0].0 = 10e6;
    let (seconds, _) = simulate(64 * MIB, &lines, Duration::from_millis(100));
    let alone = 64.0 * MIB as f64 / 10e6;
    // The others would need another 14 seconds for what they had taken.
    assert!(seconds < alone + 1.5, "{seconds} s, alone {alone} s");
}

#[test]
fn a_slow_first_connection_is_relieved() {
    let mut lines = [(10e6, NEVER); 4];
    lines[0].0 = 1e5;
    let (seconds, _) = simulate(64 * MIB, &lines, Duration::from_millis(100));
    let ideal = 64.0 * MIB as f64 / 30e6;
    assert!(seconds < ideal * 1.5, "{seconds} s, ideally {ideal} s");
}

#[test]
fn stalled_connections_are_relieved() {
    for stalled in [0, 2] {
        let mut lines = [(10e6, NEVER); 4];
        lines[stalled].1 = 3 * MIB;
        let (seconds, _) = simulate(64 * MIB, &lines, Duration::from_millis(100));
        assert!(
            seconds < 6.0,
            "{seconds} s with connection {stalled} stalled"
        );
    }
}

#[test]
fn what_a_connection_gives_back_joins_what_is_free() {
    let now = Instant::now();
    let mut plan = Plan::new(8 * MIB, 4, Duration::ZERO);
    let known = Experience {
        pace: None,
        wait: Duration::ZERO,
    };
    for id in 1..=3 {
        let range = plan.take(id, known, now).unwrap();
        assert_eq!(range.end - range.start, MIB);
    }
    assert_eq!(
        plan.claim(2, 6 * MIB, MIB / 2, now),
        6 * MIB..6 * MIB + MIB / 2
    );
    for id in [2, 1, 3] {
        plan.give_back(id);
    }
    let free: Vec<_> = plan.free.into_iter().collect();
    assert_eq!(free, [(0, 6 * MIB), (6 * MIB + MIB / 2, 8 * MIB)]);
}

/// Ranges that were asked for may all be refused.
#[test]
fn the_first_connection_waits_for_no_range_before_one_has_arrived() {
    let now = Instant::now();
    let known = Experience {
        pace: None,
        wait: Duration::ZERO,
    };
    for arrived in [false, true] {
        let mut plan = Plan::new(8 * MIB, 4, Duration::ZERO);
        assert!(plan.go_on(0, now));
        plan.claim(FIRST, 0, MIB, now);
        assert_eq!(plan.take(2, known, now), Some(7 * MIB..8 * MIB));
        assert_eq!(plan.take(3, known, now), Some(6 * MIB..7 * MIB));
        if arrived {
            plan.claim(2, 7 * MIB, MIB / 2, now);
        }
        plan.claim(FIRST, MIB, 5 * MIB, now);
        assert_eq!(plan.go_on(6 * MIB, now), !arrived);
        // What still comes after all is not written twice.
        let late = plan.claim(3, 6 * MIB, MIB, now);
        assert_eq!(late.is_empty(), !arrived);
        if !arrived {
            assert_eq!(plan.claim(FIRST, 6 * MIB, 2 * MIB, now), 6 * MIB..8 * MIB);
        }
    }
}

/// Bytes arrive in pieces that do not end where parts do.
#[test]
fn bytes_can_reach_into_what_is_free_behind_a_part() {
    let now = Instant::now();
    let known = Experience {
        pace: None,
        wait: Duration::ZERO,
    };
    let mut plan = Plan::new(8 * MIB, 4, Duration::ZERO);
    assert!(plan.go_on(0, now));
    assert_eq!(plan.take(2, known, now), Some(7 * MIB..8 * MIB));
    let (wanted, more) = plan.arrived(FIRST, 0..7 * MIB - 5, true, now);
    assert_eq!(wanted.as_slice(), std::slice::from_ref(&(0..7 * MIB - 5)));
    assert!(more);
    // The other connection was refused, or still waits.
    for refused in [true, false] {
        let mut plan = Plan {
            free: plan.free.clone(),
            parts: BTreeMap::from([
                (FIRST, Part::new(&(7 * MIB - 5..7 * MIB), now)),
                (2, Part::new(&(7 * MIB..8 * MIB), now)),
            ]),
            ..Plan::new(8 * MIB, 4, Duration::ZERO)
        };
        if refused {
            plan.give_back(2);
        }
        let (wanted, more) = plan.arrived(FIRST, 7 * MIB - 5..7 * MIB + 9, true, now);
        assert_eq!(wanted, [7 * MIB - 5..7 * MIB, 7 * MIB..7 * MIB + 9]);
        assert!(more);
        let (wanted, more) = plan.arrived(FIRST, 7 * MIB + 9..8 * MIB, true, now);
        let rest = 7 * MIB + 9..8 * MIB;
        assert_eq!(wanted.as_slice(), std::slice::from_ref(&rest));
        assert!(!more);
    }
}

#[test]
fn another_version_ends_the_sharing() {
    let mut plan = Plan::new(MIB, 8, Duration::ZERO);
    plan.running = 8;
    plan.failed(Refusal::Changed.into(), false, Instant::now());
    assert_eq!((plan.limit, plan.most), (1, 1));
}

/// What the first connection has read past, others have. It only goes on to
/// what is free behind that when nobody else can.
#[test]
fn the_first_connection_reads_across_a_gap_only_alone() {
    let now = Instant::now();
    let mut plan = Plan::new(8 * MIB, 2, Duration::ZERO);
    plan.free = BTreeMap::from([(4 * MIB, 8 * MIB)]);
    plan.ranged = true;
    assert!(!plan.go_on(MIB, now));
    plan.most = 1;
    assert!(plan.go_on(MIB, now));
    assert!(plan.claim(FIRST, MIB, MIB, now).is_empty());
    assert_eq!(
        plan.claim(FIRST, 7 * MIB / 2, MIB, now),
        4 * MIB..9 * MIB / 2
    );
}

fn refused() -> Error {
    Refusal::Status(StatusCode::SERVICE_UNAVAILABLE).into()
}

#[test]
fn refusals_lower_the_number_of_connections() {
    let now = Instant::now();
    let mut plan = Plan::new(MIB, 4, Duration::ZERO);
    plan.running = 4;
    plan.failed(anyhow::anyhow!("broken"), true, now);
    assert_eq!((plan.limit, plan.most), (4, MOST));
    plan.failed(refused(), false, now);
    assert_eq!((plan.limit, plan.most, plan.running), (2, 2, 2));
    assert!(!plan.wanted(now));
}

#[test]
fn many_refusals_at_once_leave_all_attempts_to_the_last_connection() {
    let now = Instant::now();
    let mut plan = Plan::new(MIB, 16, Duration::ZERO);
    plan.running = 16;
    for _ in 0..16 {
        plan.failed(refused(), false, now);
    }
    assert_eq!((plan.limit, plan.running, plan.failures), (1, 0, 1));
    assert!(plan.wanted(now) && !plan.restart());
    // It waits longer each time, and then asks for the whole file.
    plan.running = 1;
    plan.failed(refused(), false, now);
    assert!(!plan.wanted(now) && plan.wanted(now + Duration::from_millis(250)));
    assert!(plan.restart());
    // A network that is down is no reason to read everything again.
    plan.running = 1;
    plan.failed(anyhow::anyhow!("unreachable"), false, now);
    assert!(!plan.restart() && plan.failures < ATTEMPTS);
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let pair = |(name, value): &(&'static str, &str)| {
        (HeaderName::from_static(name), value.parse().unwrap())
    };
    pairs.iter().map(pair).collect()
}

fn source(pairs: &[(&'static str, &str)]) -> Option<Source> {
    let (named, place) = (
        "https://example.test/file",
        "https://cdn.test/a?signature=1",
    );
    Source::new(
        &ureq::Agent::new_with_defaults(),
        &named.parse().unwrap(),
        &place.parse().unwrap(),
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
    let here = "https://cdn.test/a?signature=2";
    let (tag, range, length) = (
        ("etag", "\"one\""),
        ("content-range", "bytes 20-39/100"),
        ("content-length", "20"),
    );
    assert_eq!(accept(here, 206, &[tag, range, length]), Ok(40));
    let shorter = [
        tag,
        ("content-range", "bytes 20-29/100"),
        ("content-length", "10"),
    ];
    assert_eq!(accept(here, 206, &shorter), Ok(30));
    let unfit =
        |pairs: &[(&'static str, &str)]| matches!(accept(here, 206, pairs), Err(Refusal::Unfit(_)));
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
        "https://cdn.test/b",
        "http://cdn.test/a",
        "https://example.test/a",
    ] {
        let moved = accept(other, 206, &[tag, range, length]);
        assert!(matches!(moved, Err(Refusal::Unfit(_))), "{other}");
    }
    let resized = [tag, ("content-range", "bytes 20-39/101"), length];
    let other = ("etag", "\"two\"");
    assert_eq!(accept(here, 206, &resized), Err(Refusal::Changed));
    assert_eq!(
        accept(here, 206, &[other, range, length]),
        Err(Refusal::Changed)
    );
    assert_eq!(accept(here, 200, &[other]), Err(Refusal::Changed));
    assert_eq!(
        accept(here, 200, &[tag]),
        Err(Refusal::Status(StatusCode::OK))
    );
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
    let mut now = Instant::now();
    let mut tuner = Tuner::new(size, Duration::from_millis(setup), now);
    let (mut done, mut limit) = (0.0, tuner.limit());
    let mut limits = vec![limit];
    while (done as u64) < size {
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
    assert_eq!(tune(1 << 30, 20, MOST, throttled), [4, 8, 16, 32]);
    assert_eq!(tune(1 << 30, 600, MOST, throttled), [16, 32]);
    // A link that eight connections fill.
    let filled = |n: usize| n.min(8) as f64 * 4e6;
    assert_eq!(tune(512 * MIB, 20, MOST, filled), [4, 8, 16, 8]);
}

#[test]
fn connections_that_do_not_pay_are_closed() {
    assert_eq!(tune(1 << 30, 20, MOST, |_| 100e6), [4, 8, 4]);
}

#[test]
fn small_files_use_few_connections() {
    assert_eq!(tune(3 * MIB, 600, MOST, |_| 1e6), [1]);
    assert_eq!(tune(32 * MIB, 600, MOST, |_| 30e6), [4]);
    // Unless each connection turns out to be slow.
    assert_eq!(tune(12 * MIB, 20, MOST, |n| n as f64 * 5e5), [1, 2, 4, 6]);
}

#[test]
fn no_more_connections_are_tried_than_the_server_allows() {
    assert_eq!(tune(1 << 30, 20, 6, |n| n as f64 * 4e6), [4, 6]);
}
