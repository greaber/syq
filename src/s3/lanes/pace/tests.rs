use super::*;

const TICK: f64 = 0.02;

/// A service some way off. It works on the requests of each connection one after another,
/// and refuses those beyond `limit` a second at a time, except for short bursts. What a new
/// connection can send in its first round trip is less than it could work on.
struct Service<L: Fn(f64) -> f64> {
    limit: L,
    /// How long a request takes it, and the round trip to it.
    serves: f64,
    round: f64,
    /// It closes a connection with each refusal.
    closes: bool,
    /// What the path to it can carry, in requests a second.
    path: f64,
    time: f64,
    credit: f64,
    ready: f64,
    opening: Vec<(f64, f64)>,
    /// Since when so many connections have carried requests.
    at_work: Vec<Since>,
    /// Refusals, and the answers on connections that have carried requests since a time.
    coming: Vec<(f64, f64, Vec<Since>)>,
}
/// A time, and how many since then.
type Since = (f64, f64);

fn service<L: Fn(f64) -> f64>(limit: L, closes: bool) -> Service<L> {
    Service {
        limit,
        serves: 0.022,
        round: 0.15,
        closes,
        path: f64::INFINITY,
        time: 0.0,
        credit: 0.0,
        ready: 0.0,
        opening: Vec::new(),
        at_work: Vec::new(),
        coming: Vec::new(),
    }
}

impl<L: Fn(f64) -> f64> Service<L> {
    fn goes_on(&mut self, pace: &Pace) -> Observed {
        self.time += TICK;
        let (now, wanted) = (self.time, pace.open() as f64);
        let opening: f64 = self.opening.iter().map(|(_, n)| n).sum();
        if wanted > self.ready + opening {
            let more = wanted - self.ready - opening;
            self.opening.push((now + 2.0 * self.round, more));
        }
        self.ready = self.ready.min(wanted);
        let open = self.opening.iter().filter(|(at, _)| *at <= now);
        self.ready += open.map(|(_, n)| n).sum::<f64>();
        self.opening.retain(|(at, _)| *at > now);
        let limit = (self.limit)(now);
        let busy = self.ready.min(pace.allowed() as f64);
        let mut others = busy;
        self.at_work.retain_mut(|(_, n)| {
            *n = n.min(others);
            others -= *n;
            *n > 0.0
        });
        if others > 0.0 {
            self.at_work.push((now, others));
        }
        // That of a connection that has just begun, and of others.
        let speed = |since: f64| match now - since < self.round {
            true => (3.0 / self.round).min(1.0 / self.serves),
            false => 1.0 / self.serves,
        };
        let is_warm = |since: f64| now - since > 1.5 * (self.round + self.serves);
        let at_work = || self.at_work.iter().copied();
        let could: f64 = at_work().map(|(since, n)| n * speed(since)).sum();
        let warm = at_work().filter(|(since, _)| is_warm(*since));
        let warm: f64 = warm.map(|(_, n)| n).sum();
        let asked = could.min(self.path) * TICK;
        self.credit = (self.credit + limit * TICK).min(limit / 4.0);
        let answered = asked.min(self.credit);
        self.credit -= answered;
        let refused = asked - answered;
        let share = |(since, n): (f64, f64)| (since, answered * n * speed(since) / could.max(1e-9));
        let each = at_work().map(share).collect();
        if self.closes {
            self.ready = (self.ready - refused.min(self.ready * 0.9)).max(1.0);
        }
        self.coming.push((now + self.round, refused, each));
        let mut observed = Observed {
            ready: self.ready.round() as u64,
            warm: warm.round() as u64,
            answer: Duration::from_secs_f64(self.round + (busy / self.path).max(self.serves)),
            open: Duration::from_secs_f64(2.0 * self.round),
            serves: Some(Duration::from_secs_f64(self.serves)),
            ..Default::default()
        };
        let (mut answered, mut of_warm) = (0.0, 0.0);
        self.coming.retain(|(at, refused, each)| {
            if *at <= now {
                observed.refused += refused.round() as u64;
                answered += each.iter().map(|(_, n)| n).sum::<f64>();
                let warm = each.iter().filter(|(since, _)| is_warm(*since));
                of_warm += warm.map(|(_, n)| n).sum::<f64>();
            }
            *at > now
        });
        observed.answered = answered.round() as u64;
        observed.warm_answered = of_warm.round() as u64;
        observed
    }
}

/// What came of `seconds` with this service: the share that it answered of what it would
/// have, the share that it refused once the first seconds were over, and the most
/// connections.
fn copies<L: Fn(f64) -> f64>(
    service: &mut Service<L>,
    pace: &mut Pace,
    seconds: f64,
) -> (f64, f64, usize) {
    let (mut answered, mut refused, mut could, mut most) = (0.0, 0.0, 0.0, 0);
    while service.time < seconds {
        let observed = service.goes_on(pace);
        answered += observed.answered as f64;
        if service.time > 4.0 {
            refused += observed.refused as f64;
        }
        could += (service.limit)(service.time).min(service.path) * TICK;
        most = most.max(pace.turn(Duration::from_secs_f64(TICK), observed));
    }
    (answered / could, refused / answered, most)
}

#[test]
fn stays_just_below_what_a_service_allows() {
    for closes in [false, true] {
        for limit in [300.0, 4_000.0, 30_000.0, 200_000.0] {
            let mut service = service(|_| limit, closes);
            let (used, refused, _) = copies(&mut service, &mut Pace::new(256, 16_384), 60.0);
            assert!(
                used > 0.8 && refused < 0.025,
                "{limit} a second, closes {closes}: {used:.3} used, {refused:.4} refused"
            );
        }
    }
}

/// Google lets the rate double every 20 minutes. Two hours later that is 64 times as much.
#[test]
fn follows_a_service_that_allows_more_and_more() {
    let mut service = service(|time| 1_000.0 * (time / 1200.0).exp2(), false);
    let (used, refused, _) = copies(&mut service, &mut Pace::new(256, 16_384), 7200.0);
    assert!(
        used > 0.9 && refused < 0.02,
        "{used:.3} used, {refused:.4} refused"
    );
}

/// As when somebody else starts a large copy from the same account.
#[test]
fn makes_do_with_less_when_a_service_allows_less() {
    let limit = |time| if time < 30.0 { 20_000.0 } else { 2_000.0 };
    let mut service = service(limit, true);
    let mut pace = Pace::new(256, 16_384);
    copies(&mut service, &mut pace, 30.0);
    let before = pace.allowed();
    let (_, refused, _) = copies(&mut service, &mut pace, 60.0);
    assert!(
        pace.allowed() < before / 5 && refused < 0.1,
        "{before} to {}, {refused:.4} refused",
        pace.allowed()
    );
}

#[test]
fn stops_where_more_connections_bring_nothing() {
    let mut service = service(|_| f64::INFINITY, false);
    service.path = 25_000.0;
    let mut pace = Pace::new(256, 16_384);
    let (used, refused, most) = copies(&mut service, &mut pace, 60.0);
    assert!(
        used > 0.9 && refused == 0.0 && most <= 2_048 && pace.allowed() < 1_200,
        "{used:.3} used, {most} connections at most, {} at last",
        pace.allowed()
    );
}

/// Each time it doubles takes little more than a round trip.
#[test]
fn rises_to_the_most_where_nothing_speaks_against_it() {
    let mut service = service(|_| 1e9, false);
    let mut pace = Pace::new(1_024, 16_384);
    while pace.allowed() < 16_384 {
        let observed = service.goes_on(&pace);
        pace.turn(Duration::from_secs_f64(TICK), observed);
        assert!(service.time < 1.7, "{} by now", pace.allowed());
    }
    while service.time < 8.0 {
        let observed = service.goes_on(&pace);
        pace.turn(Duration::from_secs_f64(TICK), observed);
    }
    assert_eq!((pace.allowed(), pace.open()), (16_384, 16_384));
    // The system may turn out to have no room for that many.
    pace.limit(1_000);
    let observed = service.goes_on(&pace);
    assert_eq!(pace.turn(Duration::from_secs(5), observed), 1_000);
}
