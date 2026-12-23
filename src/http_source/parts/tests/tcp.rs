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
    /// When the window last shrank, and what it was before.
    changed: f64,
    before: f64,
}
impl Connection {
    fn new(state: State) -> Self {
        Self {
            state,
            window: 10.0 * SEGMENT,
            doubles: true,
            changed: 0.0,
            before: 0.0,
        }
    }
    fn shrink(&mut self, to: f64, now: f64) {
        (self.before, self.window) = (self.window, self.window * to);
        (self.doubles, self.changed) = (false, now);
    }
}

/// What each connection brings in a step that ends at `now`.
fn step(link: &Link, queue: &mut f64, all: &mut [&mut Connection], now: f64) -> Vec<f64> {
    let round_trip = link.round_trip + *queue / link.rate;
    let wanted: Vec<_> = (all.iter())
        .map(|c| match c.state {
            State::Reading => (c.window.min(RECEIVE_WINDOW) / round_trip).min(link.each),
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
        let limited = c.window / round_trip > link.each * 1.2;
        if full && c.changed + 2.0 * round_trip < now {
            c.shrink(0.7, now);
        } else if c.doubles && slower && c.window > 16.0 * SEGMENT {
            c.shrink(1.0, now);
        } else if c.doubles && !limited {
            c.window += bytes;
        } else if !limited {
            // As CUBIC does, but no slower than Reno.
            let lost = if c.window < c.before {
                c.before * 0.3
            } else {
                0.0
            };
            let time = now - c.changed - (lost / SEGMENT / 0.4).cbrt();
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
    let (mut queue, mut done, mut one) = (0.0, 0.0, Connection::new(State::Reading));
    while done < size as f64 {
        now += STEP;
        done += step(link, &mut queue, &mut [&mut one], now)[0];
    }
    now
}

/// The seconds that `Plan` and `Tuner` take for that.
fn several(link: &Link, size: u64) -> f64 {
    struct Reader {
        connection: Connection,
        new: bool,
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
    while plan.done < size {
        now += STEP;
        let time = zero + seconds(now);
        assert!(now < 1000.0, "{link:?}, {size} bytes: {plan:?}");
        if plan.ranged || plan.limit == 1 {
            plan.limit = tuner.observe(plan.done, plan.most, time);
        }
        while plan.wanted(time) {
            plan.running += 1;
            readers.push(reader(now, false));
        }
        readers.retain(|reader| {
            let leaves = reader.connection.state == State::Idle && plan.running > plan.limit;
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
                    (reader.new, reader.since) = (false, now);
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
            let left = reader.range.end - reader.range.start;
            let filled = (reader.buffer as u64).min(left);
            let flush = filled >= CHUNK as u64 || filled == left || now - reader.since >= 0.1;
            if reader.connection.state != State::Reading || filled == 0 || !flush {
                continue;
            }
            let at = reader.range.start;
            let (wanted, more) = plan.arrived(reader.id, at..at + filled, reader.whole, time);
            let used: u64 = wanted.iter().map(|range| range.end - range.start).sum();
            plan.done += used;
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
                wait: seconds(if cut { setup } else { link.round_trip }),
            };
            reader.connection.state = State::Idle;
            reader.whole = false;
            if cut {
                let lost = reader.connection.window.min(link.each * link.round_trip);
                closed.push(Connection::new(State::Closed(lost)));
                (reader.connection, reader.new) = (Connection::new(State::Idle), true);
            }
        }
    }
    now
}

const SIZES: [u64; 12] = [1, 3, 6, 10, 16, 20, 24, 32, 48, 64, 100, 200];
const ROUND_TRIPS: [f64; 7] = [0.005, 0.015, 0.03, 0.06, 0.1, 0.2, 0.28];

/// How long several connections take on average and at worst, measured by one,
/// on all links of these megabits a second that one takes a while to use.
fn compare(rates: &[f64], each: f64) -> (f64, f64, String) {
    let (mut sum, mut count, mut worst) = (0.0, 0.0, (0.0, String::new()));
    for rate in rates {
        for round_trip in ROUND_TRIPS {
            for size in SIZES {
                let link = Link {
                    round_trip,
                    rate: rate * 125e3,
                    each: each * 125e3,
                };
                if size as f64 * 8.4 / rate > 12.0 {
                    continue;
                }
                let ratio = several(&link, size * MIB) / single(&link, size * MIB);
                sum += ratio.ln();
                count += 1.0;
                if ratio > worst.0 {
                    worst = (ratio, format!("{size} MiB, {rate} Mbit/s, {round_trip} s"));
                }
            }
        }
    }
    (f64::exp(sum / count), worst.0, worst.1)
}

#[test]
fn a_link_that_one_connection_fills_is_as_fast_with_several() {
    let (average, worst, at) = compare(&[50.0, 100.0, 300.0, 900.0], 1e9);
    assert!(
        average < 1.0 && worst < 1.3,
        "{average:.2} on average, {worst:.2} for {at}"
    );
}

#[test]
fn a_limit_for_each_connection_is_soon_overcome() {
    for (each, most) in [(10.0, 0.2), (40.0, 0.35)] {
        let (average, worst, at) = compare(&[300.0, 900.0], each);
        let result = format!("{average:.2} on average, {worst:.2} for {at}");
        assert!(
            average < most && worst < 1.1,
            "{each} Mbit/s for each: {result}"
        );
    }
}
