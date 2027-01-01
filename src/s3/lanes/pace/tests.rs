use super::*;
use std::collections::VecDeque;

const TURN: f64 = 0.02;

/// A service some way off. It works on the requests of each connection one after another. If there
/// are more than `limit` a second altogether, it refuses the others when it gets to them, but it
/// takes a `burst` at first.
struct Service<L: Fn(f64) -> f64> {
    limit: L,
    burst: f64,
    /// It refuses this share in any case.
    stray: f64,
    /// It closes a connection with each refusal. Nobody reads what else was sent there.
    closes: bool,
    /// How long a request takes it, and the round trip to it.
    serves: f64,
    round: f64,
    /// What the path to it can carry, in requests a second.
    path: f64,
    time: f64,
    credit: f64,
    ready: f64,
    opening: Vec<Since>,
    /// Since when so many connections have carried requests.
    at_work: Vec<Since>,
    /// By the round that they were sent in: requests on their way there, those that wait there, and
    /// answers on their way back.
    there: VecDeque<(f64, usize, f64)>,
    waiting: VecDeque<(usize, f64)>,
    back: VecDeque<Back>,
    on_the_way: f64,
    answers: [Back; ROUNDS],
}
/// A time, and how many since then.
type Since = (f64, f64);
#[derive(Clone, Copy, Default)]
struct Back {
    at: f64,
    round: usize,
    answered: f64,
    refused: f64,
    /// Those that were answered on connections that had carried requests for a while.
    warm: f64,
}

fn service<L: Fn(f64) -> f64>(limit: L) -> Service<L> {
    Service {
        burst: limit(0.0) / 4.0,
        credit: limit(0.0) / 4.0,
        limit,
        stray: 0.0,
        closes: false,
        serves: 0.022,
        round: 0.15,
        path: f64::INFINITY,
        time: 0.0,
        ready: 0.0,
        opening: Vec::new(),
        at_work: Vec::new(),
        there: VecDeque::new(),
        waiting: VecDeque::new(),
        back: VecDeque::new(),
        on_the_way: 0.0,
        answers: Default::default(),
    }
}

impl<L: Fn(f64) -> f64> Service<L> {
    fn depth(&self) -> f64 {
        ((self.round / self.serves).ceil() + 2.0).clamp(2.0, 16.0)
    }

    /// Go on for so many seconds, with up to `left` requests to send. Returns how many of them are
    /// done then or on their way.
    fn step(&mut self, step: f64, pace: &Pace, left: f64) -> f64 {
        self.time += step;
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
        // What a new connection can send in its first round trip is little.
        let room = self.at_work.iter().map(|(since, n)| {
            n * match now - since < self.round {
                true => self.depth().min(3.0),
                false => self.depth(),
            }
        });
        let room = room.sum::<f64>().min(pace.requests() as f64) - self.on_the_way;
        let sent = room.min(left).max(0.0);
        self.there
            .push_back((now + self.round / 2.0, pace.round() % ROUNDS, sent));
        self.on_the_way += sent;
        while let Some((_, round, n)) = self.there.pop_front_if(|(at, ..)| *at <= now) {
            self.waiting.push_back((round, n));
        }

        let waiting: f64 = self.waiting.iter().map(|(_, n)| n).sum();
        let done = (waiting.min(busy) * step / self.serves)
            .min(waiting)
            .min(self.path * step);
        self.credit = (self.credit + (self.limit)(now) * step).min(self.burst);
        let answered = (done * (1.0 - self.stray)).min(self.credit);
        self.credit -= answered;
        let warm = self.warm() / busy.max(1.0);
        let mut rest = done;
        while let Some((round, n)) = self.waiting.front_mut().filter(|_| rest > 1e-9) {
            let some = n.min(rest);
            let answered = some * answered / done;
            self.back.push_back(Back {
                at: now + self.round / 2.0,
                round: *round,
                answered,
                refused: some - answered,
                warm: answered * warm,
            });
            (*n, rest) = (*n - some, rest - some);
            self.waiting.pop_front_if(|(_, n)| *n <= 1e-9);
        }
        let mut again = 0.0;
        if self.closes && busy > 0.0 {
            let closed = (done - answered).min(busy * 0.9);
            self.ready -= closed;
            for (_, n) in &mut self.waiting {
                again += *n * closed / busy;
                *n *= 1.0 - closed / busy;
            }
            self.on_the_way -= again;
        }

        while let Some(back) = self.back.pop_front_if(|back| back.at <= now) {
            self.on_the_way -= back.answered + back.refused;
            let all = &mut self.answers[back.round];
            all.answered += back.answered;
            all.refused += back.refused;
            all.warm += back.warm;
            again += back.refused;
        }
        sent - again
    }

    fn warm(&self) -> f64 {
        let is_warm = |since: f64| self.time - since > 1.5 * (self.round + self.serves);
        let warm = self.at_work.iter().filter(|(since, _)| is_warm(*since));
        warm.map(|(_, n)| n).sum()
    }

    /// Answers so far, those of them on warm connections, and refusals.
    fn came(&self) -> (f64, f64, f64) {
        self.answers.iter().fold((0.0, 0.0, 0.0), |sum, round| {
            (
                sum.0 + round.answered,
                sum.1 + round.warm,
                sum.2 + round.refused,
            )
        })
    }

    /// The same until the next turn, and take it. Returns how many connections there may be.
    fn turn(&mut self, pace: &mut Pace, left: &mut f64) -> usize {
        // So short that little comes and goes in the meantime.
        let steps = (8.0 * TURN / self.serves.min(self.round)).ceil().max(4.0);
        let (_, before, _) = self.came();
        for _ in 0..steps as usize {
            *left -= self.step(TURN / steps, pace, *left);
        }
        let (_, warm_answered, _) = self.came();
        let busy = self.ready.min(pace.allowed() as f64);
        let answer = self.round + (busy / self.path).max(self.serves);
        let observed = Observed {
            rounds: self.answers.map(|round| Tally {
                answered: round.answered as u64,
                refused: round.refused as u64,
            }),
            on_the_way: self.on_the_way.round() as u64,
            ready: self.ready.round() as u64,
            warm: self.warm().round() as u64,
            warm_answered: (warm_answered - before).round() as u64,
            answer: Duration::from_secs_f64(answer),
            open: Duration::from_secs_f64(2.0 * self.round),
            serves: Some(Duration::from_secs_f64(self.serves)),
            depth: self.depth() as usize,
            short: false,
            computes: 0.0,
        };
        pace.turn(Duration::from_secs_f64(TURN), observed)
    }

    /// What came of `seconds` with this service: the share that it answered of what it would
    /// have, the share that it refused once the first seconds were over, and the most
    /// connections.
    fn copies(&mut self, pace: &mut Pace, seconds: f64) -> (f64, f64, usize) {
        let (began, start) = (self.came(), self.time);
        let (mut could, mut most, mut early) = (0.0, 0, began);
        let mut files = f64::INFINITY;
        while self.time < seconds {
            could += (self.limit)(self.time).min(self.path) * TURN * (1.0 - self.stray);
            most = most.max(self.turn(pace, &mut files));
            if self.time < start + 4.0 {
                early = self.came();
            }
        }
        let (answered, _, refused) = self.came();
        let all = answered - began.0;
        (all / could, (refused - early.2) / all, most)
    }
}

/// Wherever it is, whatever it does with refusals, and even if it refuses a few in any case.
#[test]
fn uses_what_a_service_allows() {
    for (round, serves) in [(0.3, 0.03), (0.15, 0.005), (0.001, 0.15)] {
        for (closes, stray) in [(false, 0.0), (true, 0.0), (false, 0.01)] {
            for limit in [300.0, 30_000.0] {
                let mut service = service(|_| limit);
                (service.round, service.serves) = (round, serves);
                (service.closes, service.stray) = (closes, stray);
                let mut pace = Pace::new(2_048, 16_384);
                service.copies(&mut pace, 10.0);
                let (used, refused, _) = service.copies(&mut pace, 40.0);
                assert!(
                    used > 0.92 && refused < 0.03 + stray,
                    "{limit} a second, {round} s away, {serves} s each, closes {closes}, refuses \
                     {stray}: {used:.3} used, {refused:.4} refused, {}",
                    pace.state()
                );
            }
        }
    }
}

/// AWS takes 3,500 uploads a second under a prefix, and some thousands more at first. It closes
/// connections with refusals.
#[test]
fn takes_little_longer_than_a_service_wants() {
    for files in [20_000.0, 100_000.0] {
        let mut service = service(|_| 3_500.0);
        (service.round, service.serves, service.closes) = (0.16, 0.03, true);
        (service.burst, service.credit) = (4_000.0, 4_000.0);
        let (mut pace, mut left) = (Pace::new(2_048, 16_384), files);
        let best = 3.5 * service.round + (files - service.burst) / 3_500.0;
        while service.came().0 < files - 1.0 {
            service.turn(&mut pace, &mut left);
            assert!(service.time < 1.1 * best, "{left} of {files} left");
        }
        let (.., refused) = service.came();
        assert!(refused < 8_000.0, "{refused:.0} refused");
    }
}

/// Google lets the rate double every 20 minutes. Two hours later that is 64 times as much.
#[test]
fn follows_a_service_that_allows_more_and_more() {
    let mut service = service(|time| 1_000.0 * (time / 1200.0).exp2());
    let (used, refused, _) = service.copies(&mut Pace::new(256, 16_384), 7200.0);
    assert!(
        used > 0.9 && refused < 0.02,
        "{used:.3} used, {refused:.4} refused"
    );
}

/// As when somebody else starts a large copy from the same account.
#[test]
fn makes_do_with_less_when_a_service_allows_less() {
    let mut service = service(|time| if time < 30.0 { 20_000.0 } else { 2_000.0 });
    service.closes = true;
    let mut pace = Pace::new(256, 16_384);
    service.copies(&mut pace, 30.0);
    let before = pace.requests();
    let (_, refused, _) = service.copies(&mut pace, 60.0);
    assert!(
        pace.requests() < before / 5 && refused < 0.1,
        "{before} to {}, {refused:.4} refused",
        pace.requests()
    );
}

#[test]
fn stops_where_more_connections_bring_nothing() {
    let mut service = service(|_| f64::INFINITY);
    service.path = 25_000.0;
    let mut pace = Pace::new(256, 16_384);
    let (used, refused, most) = service.copies(&mut pace, 60.0);
    assert!(
        used > 0.9 && refused == 0.0 && most <= 2_048 && pace.allowed() < 1_200,
        "{used:.3} used, {most} connections at most, {} at last",
        pace.allowed()
    );
}

/// Each time it doubles takes little more than a round trip.
#[test]
fn rises_to_the_most_where_nothing_speaks_against_it() {
    let mut service = service(|_| 1e9);
    let mut pace = Pace::new(1_024, 16_384);
    let mut files = f64::INFINITY;
    while pace.allowed() < 16_384 {
        service.turn(&mut pace, &mut files);
        assert!(service.time < 1.7, "{} by now", pace.allowed());
    }
    while service.time < 8.0 {
        service.turn(&mut pace, &mut files);
    }
    assert_eq!((pace.allowed(), pace.open()), (16_384, 16_384));
    assert_eq!(pace.requests(), usize::MAX);
    // The system may turn out to have no room for that many.
    pace.at_most(1_000);
    assert_eq!(service.turn(&mut pace, &mut files), 1_000);
}
