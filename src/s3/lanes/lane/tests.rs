use super::*;

const ROUND: Duration = Duration::from_millis(150);
const SERVES: Duration = Duration::from_millis(22);

/// Several answers that are read together say as much as if each had been read by itself.
#[test]
fn tells_how_long_the_service_works_from_answers_that_come_together() {
    let begun = Instant::now();
    // Eight requests arrive there at once, when it has nothing else to do.
    let done = |n: u32| begun + ROUND + SERVES * n;
    assert_eq!(worked(1, done(1), begun, begun, ROUND), SERVES);
    assert_eq!(worked(8, done(8), begun, begun, ROUND), SERVES);
    // The first three were read before, and the others were waiting for their turn then.
    assert_eq!(worked(5, done(8), begun, done(3), ROUND), SERVES);
    // After these, it had nothing to do for a second.
    let (sent, later) = (
        done(8) + Duration::from_secs(1),
        Duration::from_secs(1) + ROUND,
    );
    let now = done(8) + later + SERVES * 2;
    assert_eq!(worked(2, now, sent, done(8), ROUND), SERVES);
    // By now, the way there is shorter than it was.
    assert_eq!(
        worked(1, begun + ROUND / 2, begun, begun, ROUND),
        Duration::ZERO
    );
}

#[test]
fn a_connection_gets_what_arrives_while_the_first_answer_is_on_its_way() {
    assert_eq!(depth(ROUND, 0.022), 9);
    // The service itself takes longer than the way there.
    assert_eq!(depth(ROUND, 0.219), 3);
    assert_eq!([depth(ROUND, 0.29), depth(ROUND, 0.31)], [3, 1]);
    assert_eq!(depth(Duration::from_millis(1), 0.022), 1);
    assert_eq!(depth(ROUND, 0.0), DEEPEST);
}

#[test]
fn handshakes_are_bounded_by_how_they_go() {
    const ROUND: Duration = Duration::from_millis(300);
    let mut openings = Openings::new(500);
    assert_eq!(openings.begin(10_000, 1e9), 500);
    assert_eq!(openings.begin(10_000, 1e9), 0, "all of them are under way");
    // Each that is on time makes room for two.
    for _ in 0..500 {
        openings.end(Some(ROUND));
    }
    assert_eq!(openings.begin(10_000, 1e9), 1_000);
    // Many that are late at the same time tell only once that there were too many.
    openings.reduced = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
    for _ in 0..1_000 {
        openings.end(Some(ROUND * 4));
    }
    assert_eq!(openings.begin(10_000, 1e9), 700);
    // One that failed says nothing about that.
    openings.end(None);
    assert_eq!(openings.begin(10_000, 1e9), 1);
}

#[test]
fn connections_follow_each_other_at_a_steady_rate() {
    let mut openings = Openings::new(100_000);
    assert_eq!(openings.begin(10_000, 0.001), EARLY);
    openings.at = Instant::now()
        .checked_sub(Duration::from_millis(20))
        .unwrap();
    let more = openings.begin(10_000, 3.0);
    assert!((60..=120).contains(&more), "{more} in 20 ms");
    // What is not used is not kept for long.
    openings.at = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
    assert_eq!(openings.begin(10_000, 3.0), 120);
}

#[test]
fn a_service_that_takes_its_time_is_not_near() {
    let ms = Duration::from_millis;
    let enough =
        |away, serves, guess| enough_at_first(ms(away), ms(serves), None, guess, Some(1e-4));
    assert_eq!([enough(1, 0, false), enough(1, 2, false)], [BESIDE; 2]);
    assert_eq!([enough(1, 80, false), enough(150, 0, false)], [USUAL; 2]);
    assert_eq!(
        [enough(1, 150, false), enough(150, 150, false)],
        [usize::MAX; 2]
    );
    // Before it is known how many files there are.
    assert_eq!([enough(5, 0, true), enough(80, 0, true)], [EARLY, 240]);
    // A small machine takes long for each handshake. Without any, nobody knows.
    for each in [Some(2e-3), None] {
        assert_eq!(enough_at_first(ms(1), ms(80), None, false, each), BESIDE);
        assert_eq!(enough_at_first(ms(20), ms(80), None, false, each), USUAL);
    }
    // One with eight processors is soon done with each of them, but all together keep it busy for so long
    // that other requests wait. What is done for files shows it then.
    let first = |quickest| enough_at_first(ms(1), ms(20), quickest, false, Some(2e-4));
    assert_eq!([first(None), first(Some(ms(1)))], [BESIDE; 2]);
    assert_eq!(first(Some(ms(14))), USUAL);
}

/// With a single connection that may carry requests, a copy once stood still for ever: the
/// connection was a spare one until then, and was looked for among those only.
#[test]
fn a_spare_connection_that_begins_to_carry_requests_waits_with_the_others() {
    let waiting = Waiting::default();
    let connections: Vec<_> = (0..4).map(|n| Rc::new(Watch::new(n))).collect();
    for watch in &connections {
        assert!(!waiting.add(watch, false));
        assert!(!waiting.add(watch, false), "it waits already");
    }
    // Two of them carry some now, and have nothing to do again.
    assert!(waiting.add(&connections[1], true) && waiting.add(&connections[3], true));
    assert!(!waiting.add(&connections[3], true));
    let woken = RefCell::new(Vec::new());
    let wake = |watch: &Watch| woken.borrow_mut().push(watch.socket);
    assert_eq!(waiting.take(Listed::Idle, 1, wake), 1);
    assert_eq!(woken.take(), [3]);
    assert_eq!(connections[3].listed.get(), Listed::No);
    assert_eq!(waiting.count(Listed::Idle), (1, 0));
    // Nobody is woken twice.
    waiting.take(Listed::Spare, 4, wake);
    assert_eq!(woken.take(), [0, 2]);
    connections[1].ended.set(true);
    assert_eq!(waiting.count(Listed::Idle), (0, 1));
    assert_eq!(waiting.count(Listed::Spare), (0, 0));
}
