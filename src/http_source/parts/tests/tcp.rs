//! Downloads in virtual time over a model of TCP: connections get up to speed
//! step by step, share a link with a queue, and can each be limited. It is
//! only roughly like the real thing, but it shows how many sizes and links a
//! rule helps, and which it hurts, where a few measurements would not.
use super::*;

const STEP: f64 = 0.002;
const SEGMENT: f64 = 1448.0;
/// The most that can be on its way.
const RECEIVE_WINDOW: f64 = 3e6;

#[derive(Clone, Copy, Debug)]
struct Link {
    round_trip: f64,
    /// Bytes a second, of all connections and of each.
    rate: f64,
    each: f64,
    /// The bytes of each response that come before that limit applies. nginx
    /// sends what the limit allows in the first second at once.
    burst: f64,
    /// The share of packets that are lost on the way.
    loss: f64,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    /// Needs something to read.
    Idle,
    /// Waits for an answer until then.
    Asked(f64),
    Reading,
    /// Closed, with so many bytes still on their way.
    Closed(f64),
}

struct Connection {
    state: State,
    window: f64,
    doubles: bool,
    /// When the window last shrank, what it was before, and by how much.
    changed: f64,
    before: f64,
    lost: f64,
    /// When the current response began, and what it has brought.
    answered: f64,
    sent: f64,
    /// The packets lost so far, as far as they are not whole ones.
    lossy: f64,
}
impl Connection {
    fn new(state: State) -> Self {
        Self {
            state,
            window: 10.0 * SEGMENT,
            doubles: true,
            changed: 0.0,
            before: 0.0,
            lost: 0.0,
            answered: 0.0,
            sent: 0.0,
            lossy: 0.0,
        }
    }
    /// Bytes a second that the server allows this connection.
    fn allowed(&self, link: &Link, now: f64) -> f64 {
        let until = link.burst + link.each * (now - self.answered);
        if link.burst > 0.0 {
            ((until - self.sent) / STEP).max(0.0)
        } else {
            link.each
        }
    }
    fn shrink(&mut self, to: f64, now: f64) {
        (self.before, self.window) = (self.window, self.window * to);
        self.lost = self.before - self.window;
        (self.doubles, self.changed) = (false, now);
    }
}

/// What each connection brings in a step that ends at `now`.
fn step(link: &Link, queue: &mut f64, all: &mut [&mut Connection], now: f64) -> Vec<f64> {
    let round_trip = link.round_trip + *queue / link.rate;
    let wanted: Vec<_> = (all.iter())
        .map(|c| match c.state {
            State::Reading => (c.window.min(RECEIVE_WINDOW) / round_trip).min(c.allowed(link, now)),
            State::Closed(left) => left / link.round_trip,
            _ => 0.0,
        })
        .collect();
    let sum: f64 = wanted.iter().sum();
    let share = if *queue > 0.0 {
        link.rate / sum.max(link.rate)
    } else {
        (link.rate / sum).min(1.0)
    };
    let room = (link.rate * link.round_trip).max(3e5);
    *queue = (*queue + (sum - link.rate) * STEP).max(0.0);
    let full = *queue > room;
    *queue = queue.min(room);
    let slower = *queue / link.rate > (link.round_trip / 8.0).clamp(0.004, 0.016);
    let bring = |(c, wanted): (&mut &mut Connection, &f64)| {
        let bytes = wanted * share * STEP;
        match &mut c.state {
            State::Reading => {}
            State::Closed(left) => {
                *left -= bytes;
                return 0.0;
            }
            _ => return 0.0,
        }
        let limited = c.window / round_trip > c.allowed(link, now) * 1.2;
        c.sent += bytes;
        c.lossy += bytes / SEGMENT * link.loss;
        let lost = c.lossy >= 1.0;
        c.lossy -= f64::from(u8::from(lost));
        if lost || full && c.changed + 2.0 * round_trip < now {
            c.shrink(0.7, now);
        } else if c.doubles && slower && c.window > 16.0 * SEGMENT {
            c.shrink(1.0, now);
        } else if c.doubles && !limited {
            c.window += bytes;
        } else if !limited {
            // As CUBIC does, but no slower than Reno.
            let time = now - c.changed - (c.lost / SEGMENT / 0.4).cbrt();
            let cubic = c.before + 0.4 * time.powi(3) * SEGMENT;
            let reno = c.window + 0.53 * SEGMENT * STEP / round_trip;
            c.window = cubic.min(c.window * 1.5).max(reno);
        }
        bytes
    };
    all.iter_mut().zip(&wanted).map(bring).collect()
}

/// The seconds that one connection takes for `size` bytes.
fn single(link: &Link, size: u64) -> f64 {
    let mut now = 3.0 * link.round_trip;
    let (mut queue, mut done) = (0.0, RECORD as f64);
    let mut one = Connection::new(State::Reading);
    one.answered = now;
    while done < size as f64 {
        now += STEP;
        done += step(link, &mut queue, &mut [&mut one], now)[0];
    }
    now
}

/// The seconds that `Plan` and `Tuner` take for that, and the bytes that come
/// for nothing.
fn several(link: &Link, size: u64) -> (f64, u64) {
    struct Reader {
        connection: Connection,
        new: bool,
        /// It has yet to get its first answer.
        fresh: bool,
        whole: bool,
        known: Experience,
        id: usize,
        range: Range<u64>,
        asked: f64,
        used: u64,
        /// Bytes in the buffer, and since when.
        buffer: f64,
        since: f64,
    }
    let zero = Instant::now();
    let seconds = Duration::from_secs_f64;
    let setup = 3.0 * link.round_trip;
    let reader = |now: f64, whole: bool| Reader {
        connection: Connection::new(if whole { State::Reading } else { State::Idle }),
        new: true,
        fresh: !whole,
        whole,
        known: Experience {
            pace: None,
            wait: seconds(setup),
        },
        id: FIRST,
        range: 0..size,
        asked: now,
        used: 0,
        buffer: 0.0,
        since: now,
    };
    let (mut now, mut queue) = (setup, 0.0);
    let start = zero + seconds(now);
    let mut tuner = Tuner::new(size, seconds(setup), start);
    let mut plan = Plan::new(size, tuner.limit(), seconds(setup), start);
    plan.running = 1;
    assert!(plan.go_on(&(0..1), start));
    let mut readers = vec![reader(now, true)];
    let mut closed: Vec<Connection> = Vec::new();
    // The first bytes come together with the headers.
    plan.arrived(FIRST, 0..RECORD, true, start);
    plan.done = RECORD;
    (readers[0].range.start, readers[0].used) = (RECORD, RECORD);
    let (mut came, mut claims) = (RECORD as f64, vec![(0, RECORD)]);
    while plan.done < size {
        now += STEP;
        let time = zero + seconds(now);
        assert!(now < 1000.0, "{link:?}, {size} bytes: {plan:?}");
        plan.fresh = readers.iter().filter(|reader| reader.fresh).count();
        plan.compare(time);
        if plan.trial.is_none() && (plan.ranged || plan.limit == 1) {
            tuner.lower(plan.limit, plan.reached, time);
            let leave = plan.running > plan.limit;
            if !leave && plan.fresh == 0 || !tuner.wait(leave, time) {
                plan.limit = tuner.observe(plan.done, plan.most, time);
            }
        }
        while plan.wanted(time) {
            plan.running += 1;
            readers.push(reader(now, false));
        }
        readers.retain(|reader| {
            let leaves =
                reader.connection.state == State::Idle && plan.running > plan.allowed(time);
            plan.running -= usize::from(leaves);
            !leaves
        });
        for reader in &mut readers {
            match reader.connection.state {
                State::Idle => {
                    let Some((id, range)) = plan.take(reader.known, time) else {
                        continue;
                    };
                    let wait = if reader.new {
                        setup
                    } else {
                        link.round_trip + queue / link.rate
                    };
                    reader.connection.state = State::Asked(now + wait);
                    (reader.id, reader.range, reader.asked) = (id, range, now);
                    (reader.used, reader.buffer) = (0, 0.0);
                }
                State::Asked(until) if now >= until => {
                    reader.connection.state = State::Reading;
                    (reader.connection.answered, reader.connection.sent) = (now, 0.0);
                    plan.joined(time);
                    (reader.new, reader.fresh, reader.since) = (false, false, now);
                }
                _ => {}
            }
        }
        let open = readers.iter_mut().map(|reader| &mut reader.connection);
        let mut all: Vec<_> = open.chain(&mut closed).collect();
        let brought = step(link, &mut queue, &mut all, now);
        closed.retain(|connection| !matches!(connection.state, State::Closed(left) if left < 1.0));
        for (reader, bytes) in readers.iter_mut().zip(brought) {
            reader.buffer += bytes;
            came += bytes;
            let left = reader.range.end - reader.range.start;
            let filled = (reader.buffer as u64).min(left);
            let wait = if reader.whole { FLUSH } else { POLL };
            let flush = filled >= CHUNK as u64
                || filled == left
                || now - reader.since >= wait.as_secs_f64();
            if reader.connection.state != State::Reading || filled == 0 || !flush {
                continue;
            }
            let at = reader.range.start;
            let (wanted, more) = plan.arrived(reader.id, at..at + filled, reader.whole, time);
            let used: u64 = wanted.iter().map(|range| range.end - range.start).sum();
            plan.done += used;
            claims.extend(wanted.into_iter().map(|range| (range.start, range.end)));
            reader.used += used;
            reader.range.start += filled;
            (reader.buffer, reader.since) = (reader.buffer - filled as f64, now);
            if more && filled < left {
                continue;
            }
            plan.leave(reader.id);
            let cut = filled < left;
            let pace = reader.used as f64 / (now - reader.asked);
            reader.known = Experience {
                pace: Some(pace).filter(|pace| *pace > 0.0).or(reader.known.pace),
                wait: seconds(if cut {
                    setup
                } else {
                    link.round_trip + queue / link.rate
                }),
            };
            reader.connection.state = State::Idle;
            reader.whole = false;
            if cut {
                let lost = reader.connection.window.min(link.each * link.round_trip);
                came += lost;
                closed.push(Connection::new(State::Closed(lost)));
                (reader.connection, reader.new) = (Connection::new(State::Idle), true);
            }
        }
    }
    // Every byte was written exactly once.
    claims.sort_unstable();
    assert_eq!((claims[0].0, claims[claims.len() - 1].1), (0, size));
    assert!(claims.windows(2).all(|pair| pair[0].1 == pair[1].0));
    (now, came as u64 - size)
}

const SIZES: [u64; 12] = [2, 3, 6, 10, 16, 20, 24, 32, 48, 64, 100, 200];
const ROUND_TRIPS: [f64; 7] = [0.005, 0.015, 0.03, 0.06, 0.1, 0.2, 0.28];

/// What several connections take, measured by one.
#[derive(Default)]
struct Comparison {
    cases: f64,
    logarithms: f64,
    worst: (f64, String),
    twice: f64,
}
impl Comparison {
    /// Add all links of these megabits a second that one connection could
    /// `fill`, or all others.
    fn of(rates: &[f64], each: f64, fill: bool) -> Self {
        let mut all = Self::default();
        for (rate, round_trip) in rates.iter().flat_map(|r| ROUND_TRIPS.map(|t| (*r, t))) {
            let link = Link {
                round_trip,
                rate: rate * 125e3,
                each: each * 125e3,
                burst: 0.0,
                loss: 0.0,
            };
            let fills = link.rate <= link.each.min(RECEIVE_WINDOW / round_trip);
            for size in SIZES.map(|size| size * MIB) {
                if fills != fill || size as f64 / link.rate > 60.0 {
                    continue;
                }
                let (seconds, twice) = several(&link, size);
                let ratio = seconds / single(&link, size);
                all.cases += 1.0;
                all.logarithms += ratio.ln();
                all.twice += twice as f64 / size as f64;
                if ratio > all.worst.0 {
                    let at = format!("{} MiB, {rate} Mbit/s, {round_trip} s", size / MIB);
                    all.worst = (ratio, at);
                }
            }
        }
        all
    }
    fn assert(&self, average: f64, worst: f64, twice: f64) {
        let time = f64::exp(self.logarithms / self.cases);
        let (slowest, at) = &self.worst;
        let more = self.twice / self.cases;
        assert!(
            time < average && *slowest < worst && more < twice,
            "{time:.3} on average, {slowest:.2} for {at}, {:.1}% twice",
            more * 100.0
        );
    }
}

/// There, several can only do harm.
#[test]
fn a_link_that_one_connection_fills_is_about_as_fast_with_several() {
    for rates in [&[2.0, 5.0, 10.0, 20.0][..], &[50.0, 100.0], &[300.0, 900.0]] {
        Comparison::of(rates, 1e9, true).assert(1.04, 1.2, 0.04);
    }
}

#[test]
fn a_link_that_is_too_long_for_one_connection_is_faster_with_several() {
    Comparison::of(&[300.0, 900.0], 1e9, false).assert(0.9, 1.2, 0.1);
}

/// What is seen of the first connection before others join it is very little
/// near such a server, or much more than comes later.
#[test]
fn a_low_limit_near_the_server_is_overcome() {
    let each = [64e3, 256e3, 512e3, 2e6];
    let bursts = each.map(|each| [(each, 0.0), (each, each), (each, 1e6)]);
    for (each, burst) in bursts.concat() {
        for round_trip in [0.0005, 0.001, 0.005, 0.02] {
            let link = Link {
                round_trip,
                rate: 125e6,
                each,
                burst,
                loss: 0.0,
            };
            let (seconds, _) = several(&link, 16 * MIB);
            let share = seconds / single(&link, 16 * MIB);
            let case = format!("{each} bytes a second each, burst {burst}, {round_trip} s");
            assert!(share < 0.3, "{case}: {share:.2}, {seconds:.2} s");
        }
    }
}

/// The first connection fills the link at the beginning, so that more seem to
/// be useless. Then packets are lost, or the server begins to limit it.
#[test]
fn a_first_connection_that_becomes_slow_gets_help() {
    let mib = MIB as f64;
    for (milliseconds, rate, each, burst, loss, size) in [
        (20.0, 100.0, 1e6, 0.0, 0.005, 32),
        (20.0, 100.0, 1e6, 0.0, 0.002, 32),
        (30.0, 50.0, 1e6, 0.0, 0.005, 20),
        (30.0, 50.0, 5.0, 1.0, 0.0, 24),
        (30.0, 100.0, 10.0, 1.0, 0.0, 64),
        (30.0, 200.0, 20.0, 2.0, 0.0, 100),
    ] {
        let link = Link {
            round_trip: milliseconds / 1e3,
            rate: rate * 125e3,
            each: each * 125e3,
            burst: burst * mib,
            loss,
        };
        let (seconds, _) = several(&link, size * MIB);
        let share = seconds / single(&link, size * MIB);
        assert!(share < 0.3, "{link:?}: {share:.2}, {seconds:.2} s");
    }
}

/// One connection is allowed a large part of the link, but not all of it.
#[test]
fn a_connection_that_is_limited_to_half_the_link_is_not_enough() {
    for rate in [20.0, 50.0, 100.0] {
        let link = Link {
            round_trip: 0.03,
            rate: rate * 125e3,
            each: rate * 0.45 * 125e3,
            burst: 0.0,
            loss: 0.0,
        };
        let (seconds, _) = several(&link, 24 * MIB);
        let share = seconds / single(&link, 24 * MIB);
        assert!(share < 0.6, "{link:?}: {share:.2}, {seconds:.2} s");
    }
}

#[test]
fn a_limit_for_each_connection_is_soon_overcome() {
    Comparison::of(&[300.0, 900.0], 10.0, false).assert(0.2, 1.05, 0.1);
    Comparison::of(&[300.0, 900.0], 40.0, false).assert(0.35, 1.05, 0.1);
}
