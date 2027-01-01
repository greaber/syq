//! How fast to send.
//!
//! One controller paces everything one end of a copy sends to the other,
//! over all of its connections. It keeps a model of the path, in the manner
//! of BBR: the rate at which data arrives at the far end when the path is
//! full, and the round trip when it is not. It sends at that rate, and every
//! few round trips sends faster for one to see whether more fits.
//!
//! It knows more than kernel BBR does, because the receiver reports when
//! packets arrived by its own clock:
//!
//! - Delays on the way back do not blur the measured rate.
//! - A queue shows as packets taking longer to arrive, before any is lost.
//! - Packets sent back to back arrive spread out by the slowest link. So the
//!   first burst already shows about how much the path carries, and the start
//!   takes two or three round trips instead of doubling up to it.
//!
//! Loss alone does not slow it down: some paths lose packets however slowly
//! they are sent. It learns how much a path loses anyway and sends that much
//! more to make up for it. When more is lost, it falls back to what arrives,
//! and sends less still for a round trip. Only what is lost even then, with no
//! queue on the way, is the path's own. A rate limiter's drops are not, nor
//! are those that others cause: if copies that share a path made up for each
//! other's drops, all of them would send ever more.
//!
//! Sharing a full queue with TCP needs more, because TCP takes whatever
//! others leave. While others keep the queue from emptying, it sends what as
//! many TCP connections as syq would otherwise open would, if they used Cubic.
//!
//! BBR does not give way to that, and would soon have nearly all of the path.
//! So where others show and the queue is not longer than BBR would make it, a copy
//! does as one BBR connection would, however much of the path it has. It goes on
//! asking for more for as long as more gets through, since what is lost there is
//! mostly not its doing. But unlike BBR it sends less once a lot is lost, or many
//! copies at once would all send ever more.
//!
//! On busy wireless networks, packets have to wait for their turn, often for longer than
//! a round trip takes otherwise. They pass for packets in a queue then. But from a queue, packets
//! arrive no faster than over the link, and those that waited for their turn arrive together,
//! again and again (`Turns`). Where that shows, only the quickest packets tell how long the queue
//! is, and more is under way, as also where only acknowledgements have to wait (`Bunches`).

use super::connection::ACK_EVERY;
use super::packet::Ack;
use super::{Time, MILLISECOND, SECOND};
use std::collections::VecDeque;
use std::time::Duration;

/// What the first round trip carries: what sixteen new TCP connections would
/// send together. It is more if an earlier copy has found out how fast the path is.
const FIRST_WINDOW: u64 = 160 * PACKET;
/// But no more than this. A receiver may have little memory, and the path may have become
/// slower.
pub(super) const MOST_AT_FIRST: u64 = 8 << 20;
/// And at least this, however slow it was.
const LEAST_AT_FIRST: u64 = 16 * PACKET;
/// What a server believes of what its client says of a round trip.
const ROUND_TRIPS: [Duration; 2] = [Duration::from_micros(100), Duration::from_secs(5)];
/// What one connection sends of it at once, and the most it sends at once of
/// the pulses that follow.
const FIRST_QUANTUM: u64 = ACK_EVERY as u64 * PACKET;
/// Until the path's capacity is known, packets go out in pulses, to see how
/// they spread out. A rate limiter passes the start of a pulse at full speed,
/// so only the later half counts, and a pulse should be long.
const PULSES: std::ops::RangeInclusive<u64> = 4 * FIRST_QUANTUM..=512 << 10;
/// Enough to double each round trip, as in BBR.
const START_GAIN: f64 = 2.77;
/// The most to grow in one step when pulses show that the path carries more:
/// after the first window, and later, when a mistake would cost more.
const FIRST_LEAP: f64 = 16.0;
const LEAP: f64 = 4.0;
const DRAIN_GAIN: f64 = 0.5;
/// Round trips after which it should have worked. If not, the path's own round
/// trip is probably longer than it was.
const DRAIN_ROUNDS: u64 = 3;
/// How much faster than measured to send when looking for more. It shrinks
/// while there is none and grows while there is.
const UP_GAINS: std::ops::RangeInclusive<f64> = 1.1..=2.0;
/// What to add to that in a round trip, however slow it is.
const FAIR_STEP: f64 = 16.0 * PACKET as f64;
/// Round trips at the measured rate between looking for more.
const CRUISE_ROUNDS: u64 = 6;
/// Round trips a rate measurement counts for. While packets queue, that is
/// round trips without the queue: when a path becomes much slower, its queue
/// can make each of them last for seconds.
const RATE_ROUNDS: u64 = 10;
/// Loss beyond what the path always loses that means it is overfull.
const LOSS_MARGIN: f64 = 0.02;
/// Compensate for no more loss than this.
const MAX_LOSS_FLOOR: f64 = 0.5;
/// Loss worth checking that sending less does not cure.
const CHECKED_LOSS: f64 = 0.01;
/// How many TCP connections to compete like: as many as a copy starts with,
/// or fewer where each would find room for fewer packets than this.
const RIVAL_CONNECTIONS: usize = 16;
const SMALL_WINDOW: f64 = 12.0;
/// How much of its window an imitated connection adds in a round trip until
/// it loses a packet.
const GROWTH: f64 = 0.1;
/// How much of the measured rate to send at while checking how much of the
/// loss stays.
const CHECK_GAIN: f64 = 0.75;
/// The round of a cycle of competing that checks the loss as `Phase::Check`
/// does.
const CHECK_ROUND: u64 = 7;
/// A path is crowded if packets queue for more than this part of the time.
const CROWDED: f64 = 0.5;
/// But others with BBR do not make a round trip this many times as long.
const LONG_QUEUE: Time = 4;
/// How much faster to send at least when looking for more there, as in BBR.
const CROWDED_GAIN: f64 = 1.25;
/// How much of what it sends may be lost there until it sends less.
const CROWDED_LOSS: f64 = 0.1;
/// And by how much less at most in a round trip. Others that begin may flood the
/// path, but not for long.
const CROWDED_STEP: f64 = 0.1;
/// Others show when less of ours arrives at times although packets queue all the
/// while. So compare the last rounds in which they did for nearly all of the time.
const NEARLY_ALL: f64 = 0.9;
const QUEUED_ROUNDS: usize = 8;
/// If less than this part of the most arrived in some of them, others are taken to
/// be there for so many rounds.
const LESS: f64 = 0.75;
const OTHERS_ROUNDS: u64 = 64;
/// Where less than this arrives in a round, chance decides how much that is.
const ENOUGH: u64 = 16 * PACKET;
/// Refresh the shortest round trip when nothing near it was seen this long.
const ROUND_TRIP_AGE: Time = 10 * SECOND;
const LOOK_TIME: Time = 200 * MILLISECOND;
const MIN_RATE: f64 = 16.0 * 1024.0;
/// The most one connection sends in one go: what a UDP segmentation offload
/// call takes, headers included.
const MAX_QUANTUM: u64 = 65_000;
const PACKET: u64 = 1500;
/// Acknowledgements come in bunches, which this time covers. Where packets wait for their turn
/// for longer than that, allow for as much as comes at once both ways, each for no more than
/// arrives in `MOST_BUNCHED`, as in BBR.
const BUNCH_TIME: Time = 5 * MILLISECOND;
const MOST_BUNCHED: Time = 100 * MILLISECOND;
/// Those that waited arrive at least so many times as fast as they left, and as the path carries
/// them. From a queue, they would only if this copy had hardly any of the link before and then all
/// of it at once.
const TOGETHER: Time = 5;
/// They do for the third time within so long.
const OFTEN: Time = 2 * SECOND;
/// Never have more than this in flight, which bounds the memory it takes:
/// 10 Gbit/s for a fifth of a second.
pub(super) const MOST_IN_FLIGHT: u64 = 256 << 20;
const SENSING_BURST: u64 = 16 * PACKET;
/// How much of the first window has to arrive after the first of it did, to tell how fast the
/// path is.
const LEAST_OF_FLIGHT: u64 = FIRST_WINDOW / 3;
/// Who wakes up late makes up at once for at least so much time and so many packets. Less
/// would not be enough where a round trip is short, or on a slow path.
const LEAST_LATE: Time = 5 * MILLISECOND;
const LATE_PACKETS: u64 = 32;

/// Something seems to hold packets back if the link would carry this many times
/// what arrives, and sending more only loses packets, without a queue.
const HELD_BACK: f64 = 3.0;

/// How many packets the usual share of lost ones is taken over.
const RECENT: u32 = 4096;
/// Traffic may cost money, so repeats of packets that may not be lost take
/// little of it: this many bytes, and one part in this many of all others.
const REPEATS: u64 = 32 << 20;
const REPEATS_SHARE: u64 = 16;

/// What the controller needs to know about a packet once it is settled.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Stamp {
    pub(super) at: Time,
    /// Bytes delivered when it was sent, and when that was: on this end's
    /// clock and, unless zero, the receiver's.
    delivered: u64,
    delivered_at: Time,
    arrived_at: Time,
    /// When the packet that was the newest delivered by then had been sent.
    sent_from: Time,
    /// The writers had nothing more to send around then.
    starved: bool,
    /// It was sent in the later half of a pulse, or outside of one.
    settled: bool,
}

/// Whether these may be round trips on the same path. They differ a little from time to time.
pub fn takes_as_long(one: Duration, other: Duration) -> bool {
    one.abs_diff(other) <= one.min(other) / 4 + Duration::from_millis(2)
}

/// How fast a path is, for a later copy to begin with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Speed {
    /// What to begin with, in bytes per second.
    pub rate: f64,
    /// How fast data did arrive. If that is less, there was too little of it to find out
    /// more, and the path may well be this much faster.
    pub proven: f64,
    /// Without a queue. Another path takes another time, most likely.
    pub round_trip: Duration,
    /// A queue on the way is too short for many packets at once.
    pub smooth: bool,
}

impl Speed {
    #[cfg(test)]
    pub(super) fn known(rate: f64, round_trip: Time) -> Self {
        Self {
            rate,
            proven: rate,
            round_trip: Duration::from_nanos(round_trip),
            smooth: false,
        }
    }

    /// Whether a copy begins without pulses of several connections together. They tell how
    /// fast the path is, but where a queue on the way is short, it drops a part of each. If
    /// this is no guess, they tell nothing new.
    fn begins_smoothly(&self) -> bool {
        self.smooth || !self.is_guess()
    }

    fn is_guess(&self) -> bool {
        self.proven < self.rate
    }

    /// Whether this may be the same path, as a round trip takes about as long.
    pub fn is_of(&self, round_trip: Duration) -> bool {
        takes_as_long(self.round_trip, round_trip)
    }

    /// What to send in the first `round_trip`.
    fn window(&self, round_trip: Time) -> u64 {
        let window = self.rate * round_trip as f64 / SECOND as f64;
        let least = if self.is_guess() {
            FIRST_WINDOW
        } else {
            LEAST_AT_FIRST
        };
        (window as u64).clamp(least, MOST_AT_FIRST)
    }

    /// Whether this is still the best that is known after a later copy has found out `now`.
    /// That one may have had no need to go as fast. What is no guess gives way to a guess only
    /// once data has arrived faster.
    pub fn outlasts(&self, now: &Speed) -> bool {
        let is_better = if self.is_guess() {
            self.rate > now.rate
        } else {
            now.proven < 1.25 * self.rate
        };
        now.is_guess() && self.is_of(now.round_trip) && is_better
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    /// Growing until the path is full.
    Start,
    /// Letting the queue from growing too far empty, since `began`.
    Drain { began: Time },
    /// Holding the measured rate until this round.
    Cruise { until: u64 },
    /// Sending less for a round, to see whether the loss stays.
    Check { round: u64 },
    /// Keeping up with others that fill the queue, since `began`, in cycles of
    /// which this one started in round `cycle`.
    Compete { began: Time, cycle: u64 },
    /// Sending faster than measured since `began`.
    Up { began: Time },
    /// Waiting to see how the packets sent between these times fared.
    Settle { began: Time, ended: Time },
    /// Keeping little in flight to see the round trip without a queue, since
    /// no more than that was. It had measured this rate by then.
    Look {
        since: Option<Time>,
        shortest: Time,
        rate: f64,
    },
}

pub(super) struct Controller {
    /// The latest time it was told.
    latest: Time,
    phase: Phase,
    // What is in the network.
    inflight: u64,
    delivered: u64,
    delivered_at: Time,
    arrived_at: Time,
    sent_from: Time,
    /// Measurements are not of the path until this much is delivered.
    starved_until: u64,
    /// The most recently sent packet among those just acknowledged.
    newest: Option<Stamp>,

    // The path.
    min_round_trip: Time,
    /// When a round trip close to the shortest was last seen.
    near_shortest_at: Time,
    round_trip: Time,
    deviation: Time,
    measured_round_trip: bool,
    trip: ShortestTrip,
    rates: MaxRate,
    bunches: Bunches,
    /// Whether packets, and acknowledgements on their way back, wait for their turn, and when
    /// that last showed.
    turns: [Turns; 2],
    waited_at: [Option<Time>; 2],
    /// What the path carried when it turned out to carry less than the
    /// highest rate measured.
    ceiling: f64,
    loss_floor: f64,
    /// How far above that the loss measured while growing may turn out.
    loss_doubt: f64,
    loss_known: bool,
    /// Packets whose fate became known lately, and how many of them were lost.
    recent: u32,
    recent_lost: u32,
    /// Bytes that may still go to repeats.
    repeats: u64,
    /// Cruises until the next check of the loss floor, and how many to leave
    /// between checks while it holds up.
    check_in: u32,
    check_every: u32,
    /// More was lost lately than the floor explains.
    check_wanted: bool,
    /// What the checks since the last conclusion found.
    checked: Tally,
    /// Since when packets have been queueing.
    queued_since: Option<Time>,
    queueing: Queueing,
    rivals: Rivals,

    // Rounds: one ends when a packet sent since it began is acknowledged.
    round: u64,
    round_began: Time,
    round_starved: bool,
    /// What had been delivered when the round began, and how fast data
    /// arrived in the last two.
    round_delivered: u64,
    round_rates: [f64; 2],
    /// How the packets sent in the last rounds fared, oldest first. A round's
    /// losses are only complete once later rounds' packets have arrived.
    tallies: VecDeque<Tally>,

    // Growing.
    /// The highest rate sent at so far, which the measurements lag behind.
    grown: f64,
    bursts: Bursts,
    /// When one that says something about the link was last sent or seen.
    burst_at: Time,
    /// There is only a little to send, so it is worth more to send that soon than to find out
    /// what the path carries for good. Then the first answers alone may tell how fast to go on.
    hurried: bool,
    first_flight: FirstFlight,
    arrivals: Arrivals,
    /// Data has arrived that `arrivals` does not know of.
    arrivals_due: bool,
    /// The fastest that any arrived while growing. With too little to send, the path may
    /// carry more, but no less.
    proven: f64,
    full_rate: f64,
    full_rounds: u32,

    // Looking for more.
    up_gain: f64,
    /// How much faster it went, and from where.
    up_tried: f64,
    up_from: f64,
    up_best: f64,
    up_tally: Tally,
    /// Something seems to have held the last attempt back.
    held: bool,

    /// When it last answered anything.
    heard_at: Time,
    /// The path stopped answering. Losses of packets sent before it answers
    /// again say nothing about its capacity.
    outage: bool,
    outage_over: Time,

    next_send: Time,
    /// When the last pulse began for which it pauses until then, and how much that was.
    paused_for: Option<(Time, u64)>,
    /// Since when there has been data to send, and room for it in flight, all the time.
    could_send_since: Time,
    /// When the current pulse began, bytes of it sent so far, and in all.
    pulse_began: Time,
    pulse_sent: u64,
    pulse: u64,
    /// Pause after whatever one connection sends at once.
    smooth: bool,
    /// Since a queue on the way turned out too short for more, now or earlier.
    short_queue: bool,
    /// The other end did not get what it was told of the path.
    news_lost: bool,
    /// What the other end does not know of the path yet, or not for sure.
    to_tell: Option<Speed>,
    /// What goes out in the first round trip.
    first_window: u64,
    /// That went out, or showed that it is too much.
    tried: bool,
}

/// Bytes delivered and lost of the packets sent since a moment.
#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    since: Time,
    kind: TallyKind,
    delivered: u64,
    lost: u64,
    /// The shortest trip among them.
    trip: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum TallyKind {
    Cruise,
    Check,
    /// Others cause loss too, so it says nothing about what the path carries.
    Contested,
    #[default]
    Other,
}

impl Tally {
    fn new(since: Time, kind: TallyKind) -> Self {
        Self {
            since,
            kind,
            ..Self::default()
        }
    }

    fn loss(&self) -> Option<Loss> {
        Loss::of(self.lost, self.delivered)
    }
}

impl Controller {
    /// One that has found out how fast its path is.
    #[cfg(test)]
    pub(super) fn cruising(round_trip: Time, bytes_per_second: f64) -> Self {
        let mut path = Self::new(0, Some(round_trip), None);
        (path.tried, path.phase) = (true, Phase::Cruise { until: 6 });
        path.round_rates = [bytes_per_second; 2];
        path.rates.add(0, 0, bytes_per_second);
        path
    }

    /// A controller for a path whose round trip was measured as `round_trip`
    /// if it was at all. An earlier copy may have found out its `speed`.
    pub(super) fn new(now: Time, round_trip: Option<Time>, speed: Option<Speed>) -> Self {
        let known = speed
            .zip(round_trip)
            .filter(|(speed, time)| speed.is_of(Duration::from_nanos(*time)));
        let first_window = known.map_or(FIRST_WINDOW, |(speed, time)| speed.window(time));
        let smooth = known.is_some_and(|(speed, _)| speed.begins_smoothly());
        let assumed = round_trip.unwrap_or(100 * MILLISECOND).max(1);
        Self {
            latest: now,
            phase: Phase::Start,
            inflight: 0,
            delivered: 0,
            delivered_at: now,
            arrived_at: 0,
            sent_from: now,
            starved_until: 0,
            newest: None,
            min_round_trip: assumed,
            near_shortest_at: now,
            round_trip: assumed,
            deviation: assumed / 2,
            measured_round_trip: round_trip.is_some(),
            trip: ShortestTrip::default(),
            rates: MaxRate::default(),
            bunches: Bunches::default(),
            turns: Default::default(),
            waited_at: [None; 2],
            ceiling: f64::INFINITY,
            loss_floor: 0.0,
            loss_doubt: 0.0,
            loss_known: false,
            recent: 0,
            recent_lost: 0,
            repeats: REPEATS,
            check_in: 0,
            check_every: 1,
            check_wanted: false,
            checked: Tally::default(),
            queued_since: None,
            queueing: Queueing::new(now),
            rivals: Rivals::default(),
            round: 0,
            round_began: now,
            round_starved: false,
            round_delivered: 0,
            round_rates: [0.0; 2],
            tallies: VecDeque::from([Tally::new(now, TallyKind::Other)]),
            grown: 0.0,
            bursts: Bursts::default(),
            burst_at: now,
            hurried: false,
            first_flight: FirstFlight::default(),
            arrivals: Arrivals::default(),
            arrivals_due: false,
            proven: 0.0,
            full_rate: 0.0,
            full_rounds: 0,
            up_gain: 1.25,
            up_tried: 1.25,
            up_from: 0.0,
            up_best: 0.0,
            up_tally: Tally::default(),
            held: false,
            heard_at: now,
            outage: false,
            outage_over: 0,
            next_send: now,
            paused_for: None,
            could_send_since: Time::MAX,
            pulse_began: now,
            pulse_sent: 0,
            pulse: if smooth {
                0
            } else {
                FIRST_WINDOW.min(first_window)
            },
            smooth,
            short_queue: known.is_some_and(|(speed, _)| speed.smooth),
            news_lost: false,
            to_tell: None,
            first_window,
            tried: false,
        }
    }

    /// An earlier copy has found out this `speed`, as the other end says. It knows how long
    /// a round trip takes.
    pub(super) fn begin_with(&mut self, speed: Speed) {
        // An answer to another connection may be on its way already.
        let is_new = self.delivered == 0 && self.untried() && self.first_window == FIRST_WINDOW;
        if !is_new {
            return;
        }
        if !self.measured_round_trip {
            let [least, most] = ROUND_TRIPS;
            self.min_round_trip = speed.round_trip.clamp(least, most).as_nanos() as Time;
            self.round_trip = self.min_round_trip;
            self.deviation = self.round_trip / 2;
        }
        self.first_window = speed.window(self.min_round_trip);
        self.smooth = speed.begins_smoothly();
        self.short_queue = speed.smooth;
        self.pulse = if self.smooth {
            0
        } else {
            FIRST_WINDOW.min(self.first_window)
        };
    }

    /// All that there is to send is known, and no more than `MOST_AT_FIRST`.
    pub(super) fn hurry(&mut self) {
        self.hurried = true;
    }

    /// Whether anything that was sent has arrived.
    pub(super) fn gets_through(&self) -> bool {
        self.delivered > 0
    }

    /// How much may be on its way in the first round trip.
    pub(super) fn first_window(&self) -> u64 {
        self.first_window
    }

    pub(super) fn tell(&mut self, speed: Option<Speed>) {
        self.to_tell = speed;
    }

    pub(super) fn to_tell(&self) -> Option<Speed> {
        self.to_tell
    }

    /// Whether the other end should hear how fast the path is, since it has turned out to be
    /// so fast and no faster, or since that has changed.
    pub(super) fn has_news(&mut self) -> bool {
        let Some(speed) = self.speed().filter(|speed| !speed.is_guess()) else {
            return false;
        };
        let told = self.to_tell.map_or(0.0, |told| told.rate);
        let is_news = (speed.rate - told).abs() > told / 4.0;
        if is_news {
            self.to_tell = Some(speed);
        }
        std::mem::take(&mut self.news_lost) || is_news
    }

    /// A packet that may have told it did not get there.
    pub(super) fn tell_again(&mut self) {
        self.news_lost = self.to_tell.is_some();
    }

    /// How fast a copy would go on from here, if anything is known of that.
    pub(super) fn speed(&self) -> Option<Speed> {
        let measured = self.measured_rate();
        if self.outage || !self.measured_round_trip || measured <= 0.0 {
            return None;
        }
        let (rate, proven) = if self.phase == Phase::Start {
            let proven = measured.max(self.proven);
            let grown = if self.takes_turns() {
                2.0 * proven
            } else {
                self.grown_from(proven)
            };
            (grown.max(proven), proven)
        } else {
            (measured, measured)
        };
        Some(Speed {
            rate,
            proven,
            round_trip: Duration::from_nanos(self.min_round_trip),
            smooth: self.short_queue,
        })
    }

    pub(super) fn min_round_trip(&self) -> Time {
        self.min_round_trip
    }

    pub(super) fn round_trip(&self) -> Time {
        self.round_trip
    }

    /// The usual and the shortest round trip, if one was ever measured.
    pub(super) fn known_round_trips(&self) -> Option<(Time, Time)> {
        self.measured_round_trip
            .then_some((self.round_trip, self.min_round_trip))
    }

    pub(super) fn round_trip_deviation(&self) -> Time {
        self.deviation
    }

    /// Bytes per second the path is taken to carry.
    pub(super) fn measured_rate(&self) -> f64 {
        self.rates.max().min(self.ceiling)
    }

    /// Whether something on the way seems to let through only a small part of
    /// what the link carries, as a network does that limits UDP.
    pub(super) fn is_held_back(&self) -> bool {
        self.held
    }

    /// A single stream may have too few bursts to estimate the link
    /// speed. Look for heavy losses without a growing queue. Occasional
    /// losses alone are common on paths where TCP fares worse. Count lost
    /// packets, not eager duplicates. This does not affect worker policy.
    pub(super) fn compare_link(&self) -> bool {
        self.is_held_back()
            || (self.recent >= 256
                && self.recent_lost * 10 >= self.recent
                && !self.is_crowded()
                && self.queue() <= self.small_queue())
    }

    /// Bytes per second to send now.
    pub(super) fn rate(&self) -> f64 {
        if self.untried() {
            return self.first_rate();
        }
        let measured = self.measured_rate();
        let arriving = match self.phase {
            // How much of the loss is there anyway is not known yet.
            Phase::Start => return self.start_rate(measured).max(MIN_RATE),
            Phase::Drain { .. } => DRAIN_GAIN * measured,
            Phase::Cruise { .. } | Phase::Look { .. } => measured,
            Phase::Check { .. } => return (CHECK_GAIN * measured).max(MIN_RATE),
            Phase::Compete { cycle, .. } => {
                if self.round - cycle == CHECK_ROUND {
                    return (CHECK_GAIN * measured).max(MIN_RATE);
                }
                // Enough to keep the window full.
                let window = self.rivals.window() * PACKET as f64;
                let rate = 1.2 * window * SECOND as f64 / self.round_trip as f64;
                return rate.max(MIN_RATE);
            }
            Phase::Up { .. } => self.up_gain_now() * measured,
            Phase::Settle { .. } if self.queue() > self.small_queue() => 0.75 * measured,
            Phase::Settle { .. } => measured,
        };
        (arriving / (1.0 - self.own_loss())).max(MIN_RATE)
    }

    fn arrived_lately(&self) -> f64 {
        self.round_rates[0].max(self.round_rates[1])
    }

    /// Whether packets queue most of the time, and others show.
    fn is_crowded(&self) -> bool {
        self.round < self.queueing.others_until && self.queueing.usual > CROWDED
    }

    /// Whether to hold on to a crowded path as BBR does.
    fn holds_on(&self) -> bool {
        // BBR does not fill a queue that is much longer than the path.
        let is_long = self.round_trip > LONG_QUEUE * self.min_round_trip;
        self.is_crowded() && !is_long
    }

    /// What the path loses anyway. In a crowd that cannot be told from what is
    /// lost because all together send too much, and making up for that would
    /// have all send ever more.
    fn own_loss(&self) -> f64 {
        if self.holds_on() {
            0.0
        } else {
            self.loss_floor
        }
    }

    /// How much may be lost without it being too much for the path.
    fn bearable_loss(&self) -> f64 {
        let margin = if self.holds_on() {
            CROWDED_LOSS
        } else {
            LOSS_MARGIN
        };
        self.own_loss() + margin
    }

    /// The rate at which the first window arrives if nothing holds it up.
    fn first_rate(&self) -> f64 {
        self.first_window as f64 * SECOND as f64 / self.min_round_trip as f64
    }

    /// Whether the writers have not yet filled even the first window, so that
    /// nothing is known of what the path carries.
    fn untried(&self) -> bool {
        self.phase == Phase::Start && !self.tried
    }

    /// Whether about as much has arrived as went out at first.
    fn is_confirmed(&self) -> bool {
        self.measured_rate() > 0.4 * self.first_rate()
    }

    /// The first window did not get through as it should have. If that was so large as an
    /// earlier copy had found it, the path is slower by now, and what went out says nothing.
    fn give_up_first_window(&mut self) {
        if self.untried() && self.first_window > FIRST_WINDOW && !self.is_confirmed() {
            self.grown = 0.0;
        }
        self.tried = true;
    }

    fn start_rate(&self, measured: f64) -> f64 {
        if self.takes_turns() {
            // What is measured may be too much already.
            return 2.0 * measured;
        }
        let first = self.first_rate().min(self.usual_first_rate());
        let grown = self.grown_from(measured.max(first));
        let most = self.link().map_or(f64::INFINITY, |link| 0.95 * link);
        grown.max(self.grown.min(most))
    }

    /// How much the path carries, as far as what was sent together tells.
    fn link(&self) -> Option<f64> {
        self.bursts.rate().or(self.first_flight.link)
    }

    /// The same for a path of which nothing is known.
    fn usual_first_rate(&self) -> f64 {
        FIRST_WINDOW as f64 * SECOND as f64 / self.min_round_trip as f64
    }

    /// The next rate to try after this one has been `measured`.
    fn grown_from(&self, measured: f64) -> f64 {
        let leap = if measured > 2.0 * self.usual_first_rate() {
            LEAP
        } else {
            FIRST_LEAP
        };
        // Pulses can still flatter the path. So first go only half way, and all the way
        // once that much is seen to arrive.
        let far_from = |link: f64| (leap * measured).min(0.5 * link);
        match (self.link(), self.first_flight.least) {
            (Some(link), _) if measured < 0.3 * link => far_from(link),
            (Some(link), _) => (START_GAIN * measured).min(0.95 * link),
            (None, Some(least)) if measured < 0.3 * least => {
                far_from(least).max(START_GAIN * measured)
            }
            _ => START_GAIN * measured,
        }
    }

    /// How much faster than measured to send when looking for more. Who has
    /// little of a shared path grows faster than who has much, which is what
    /// makes their shares even.
    fn up_gain_now(&self) -> f64 {
        let link = self.bursts.rate().unwrap_or(0.0);
        let step = (link / 32.0).min(FAIR_STEP * SECOND as f64 / self.min_round_trip as f64);
        self.up_gain + step / self.measured_rate().max(MIN_RATE)
    }

    /// The most to have in flight.
    pub(super) fn cap(&self) -> u64 {
        self.wanted_in_flight().min(MOST_IN_FLIGHT)
    }

    fn wanted_in_flight(&self) -> u64 {
        if self.untried() {
            return self.first_window;
        }
        let mut pipe = self.pipe() as f64;
        if self.holds_on() {
            // Others' packets queue, however few there are from here.
            pipe *= self.round_trip as f64 / self.min_round_trip as f64;
        }
        let most = match self.phase {
            Phase::Start => 1.25 * self.rate() * self.min_round_trip as f64 / SECOND as f64,
            Phase::Look { .. } => return (pipe / 2.0) as u64 + 4 * PACKET,
            Phase::Up { .. } => pipe * (2.0f64).max(self.up_gain_now() * 1.5),
            Phase::Compete { .. } => self.rivals.window() * PACKET as f64,
            _ => pipe * 2.0,
        };
        let in_time = |time: Time| self.rate() * time as f64 / SECOND as f64;
        let mut slack = in_time(BUNCH_TIME);
        let bunched = self.waited_at.iter().any(|at| self.waits(*at));
        if bunched && self.phase != Phase::Start {
            // Both can wait for so long.
            slack = slack.max(2.0 * self.bunches.most().min(in_time(MOST_BUNCHED)));
        }
        ((most + slack) as u64 + 2 * self.usual_quantum()).max(FIRST_WINDOW / 4)
    }

    /// How much unread data a receiver should have room for so that its
    /// window never holds back one connection carrying everything, while
    /// data before the newest is sent again.
    pub(super) fn window_demand(&self) -> u64 {
        2 * self.cap()
    }

    /// How much to send at once, in packets of this `size`.
    pub(super) fn quantum(&mut self, now: Time, size: usize) -> u64 {
        let now = self.in_order(now);
        if self.pulsing() {
            // More packets than are acknowledged together would not tell how fast they arrived.
            return FIRST_QUANTUM.min(u64::from(ACK_EVERY) * size as u64);
        }
        // Shorter bursts than this say nothing about the link they arrive
        // over, which matters once something queues for it, or drops packets
        // before that.
        let matters = self.queued_since.is_some() || self.bursts.rate().is_none();
        if matters && now > self.burst_at + 8 * self.round_trip {
            // It may well be lost, where a queue is short.
            self.burst_at = now;
            return SENSING_BURST.max(self.usual_quantum());
        }
        self.usual_quantum()
    }

    fn usual_quantum(&self) -> u64 {
        // What takes a millisecond, or a part of that when the queue is full:
        // it has room for a few packets now and then, but not for many.
        let parts = match self.phase {
            Phase::Compete { .. } => 8.0,
            _ => 1.0,
        };
        ((self.rate() / 1000.0 / parts) as u64).clamp(PACKET, MAX_QUANTUM)
    }

    /// How many times to send every packet, where there is nothing better to
    /// do, so that all but one in a thousand arrive without waiting for word
    /// of a loss.
    pub(super) fn copies(&self) -> u8 {
        let lost = f64::from(self.recent_lost) / f64::from(self.recent.max(1));
        let enough = |copies: &u8| lost.powi(i32::from(*copies)) <= 0.001;
        (1..4).find(enough).unwrap_or(4)
    }

    /// How long after one copy to send the next. Losses come in runs, which
    /// should not take both.
    pub(super) fn repeat_after(&self) -> Time {
        (self.min_round_trip / 16).clamp(MILLISECOND, 10 * MILLISECOND)
    }

    /// Set `size` bytes aside for a repeat, if there are any left for that.
    pub(super) fn afford(&mut self, size: u32) -> bool {
        let left = self.repeats.checked_sub(size.into());
        self.repeats = left.unwrap_or(self.repeats);
        left.is_some()
    }

    /// What the path holds without a queue, in bytes.
    fn pipe(&self) -> u64 {
        let sent = self.measured_rate() / (1.0 - self.own_loss());
        (sent * self.min_round_trip as f64 / SECOND as f64) as u64
    }

    /// Whether packets wait for their turn.
    pub(super) fn takes_turns(&self) -> bool {
        self.waits(self.waited_at[0])
    }

    fn waits(&self, waited_at: Option<Time>) -> bool {
        waited_at.is_some_and(|at| self.latest < at + ROUND_TRIP_AGE)
    }

    /// How long packets queue.
    fn queue(&self) -> Time {
        if self.takes_turns() {
            // Some come just in time for their turn.
            self.trip.queue_in_rounds()
        } else {
            self.trip.queue()
        }
    }

    /// A queue too short to act on.
    fn small_queue(&self) -> Time {
        (self.min_round_trip / 16).clamp(MILLISECOND, 5 * MILLISECOND)
    }

    /// What it is doing, for traces of simulated runs.
    #[cfg(test)]
    pub(super) fn describe(&self) -> String {
        format!(
            "{:7.2} MB/s measured {:7.2} link {:7.2} cap {:7} inflight {:7} queue {:5.1}ms {:3.0}% rtt {:5.1}/{:5.1}ms floor {:4.1}% round {} {:?}",
            self.rate() / 1e6,
            self.measured_rate() / 1e6,
            self.bursts.rate().unwrap_or(0.0) / 1e6,
            self.cap(),
            self.inflight,
            self.queue() as f64 / 1e6,
            self.queueing.usual * 100.0,
            self.round_trip as f64 / 1e6,
            self.min_round_trip as f64 / 1e6,
            self.loss_floor * 100.0,
            self.round,
            self.phase,
        )
    }

    // Pacing.

    /// When the next data may go out. `None` when something must be
    /// acknowledged first.
    pub(super) fn may_send_at(&self) -> Option<Time> {
        (self.inflight + PACKET <= self.cap()).then_some(self.next_send)
    }

    /// Whether a sender may send data now, if it has any.
    pub(super) fn may_send_now(&mut self, now: Time, has_data: bool) -> bool {
        let now = self.in_order(now);
        self.note(has_data);
        // Timers can be late, by tens of milliseconds where a computer is busy or shared. Who
        // could have sent meanwhile makes up for that. Idle time is not saved for a burst.
        let lost = now.saturating_sub(self.could_send_since);
        let late = lost.min(self.most_late()).max(2 * MILLISECOND);
        self.next_send = self.next_send.max(now.saturating_sub(late));
        self.may_send_at().is_some_and(|at| at <= now)
    }

    /// Note whether somebody could send now, which holds until the next look.
    fn note(&mut self, has_data: bool) {
        self.could_send_since = if has_data && self.may_send_at().is_some() {
            self.could_send_since.min(self.latest)
        } else {
            Time::MAX
        };
    }

    /// How much lost time to make up for at once. A queue on the way should have room for that.
    /// But the acknowledgement of the last few packets waits for the receiver's timer, which may
    /// be late as well, so some time is lost again after them. It must be more than that, or
    /// the gaps between packets would never close.
    fn most_late(&self) -> Time {
        let packets = (LATE_PACKETS * PACKET) as f64 / self.rate() * SECOND as f64;
        let least = LEAST_LATE.max(packets as Time);
        (self.min_round_trip / 8).max(least)
    }

    /// Whether time counts as lost from now on until the next look.
    #[cfg(test)]
    pub(super) fn is_due(&self) -> bool {
        self.could_send_since != Time::MAX
    }

    /// How much of the in-flight allowance is left.
    pub(super) fn allowance(&self) -> u64 {
        self.cap().saturating_sub(self.inflight)
    }

    /// Whether the path's capacity is not known yet, or not to be trusted. If an earlier copy
    /// has found that it carries less than one pulse in a round trip, packets go one by one
    /// in the first one.
    fn pulsing(&self) -> bool {
        let is_slow = self.smooth && self.first_window < FIRST_WINDOW && self.untried();
        self.phase == Phase::Start
            && !is_slow
            && self
                .link()
                .is_none_or(|link| self.measured_rate() < 0.3 * link)
    }

    /// Threads read the clock before they wait for their turn here, so one may
    /// bring a time that another was ahead of.
    fn in_order(&mut self, now: Time) -> Time {
        self.latest = self.latest.max(now);
        self.latest
    }

    /// So much was sent, and there is more to send or not.
    pub(super) fn paced(&mut self, bytes: u64, has_data: bool) {
        self.note(has_data);
        if self.pulse_sent == 0 {
            self.pulse_began = self.next_send;
        }
        self.pulse_sent += bytes;
        if self.phase == Phase::Start {
            self.grown = self.grown.max(self.rate());
        }
        if self.pulsing() && self.pulse_sent < self.pulse {
            return;
        }
        // Pause for what the whole pulse should have taken.
        let sent = std::mem::take(&mut self.pulse_sent);
        self.next_send = self.pulse_began + self.time_for(sent);
        self.paused_for = Some((self.pulse_began, sent)).filter(|_| self.phase == Phase::Start);
        if self.smooth {
            self.pulse = 0;
        } else if !self.untried() {
            let round = self.rate() * self.min_round_trip as f64 / SECOND as f64;
            self.pulse = (round as u64 / 4).clamp(*PULSES.start(), *PULSES.end());
        }
    }

    /// How long this many bytes take at the present rate.
    fn time_for(&self, bytes: u64) -> Time {
        (bytes as f64 / self.rate() * SECOND as f64) as Time
    }

    /// The path has just turned out to be faster while this pauses for what a pulse would have
    /// taken before.
    fn shorten_pause(&mut self) {
        let is_growing = self.hurried && self.phase == Phase::Start;
        let Some((began, sent)) = self.paused_for.filter(|_| is_growing) else {
            return;
        };
        self.next_send = self.next_send.min(began + self.time_for(sent));
    }

    /// The writers had nothing to send although the path had room.
    pub(super) fn starved(&mut self) {
        self.starved_until = (self.delivered + self.inflight).max(1);
        self.round_starved = true;
    }

    // Packets.

    pub(super) fn sent(&mut self, now: Time, size: u32) -> Stamp {
        let now = self.in_order(now);
        if self.inflight == 0 {
            // Nothing was in the network, so measure from here.
            self.queueing.until = now;
            self.sent_from = now;
            self.delivered_at = now;
            self.arrived_at = 0;
            self.arrivals = Arrivals::default();
        }
        self.inflight += u64::from(size);
        self.repeats = (self.repeats + u64::from(size) / REPEATS_SHARE).min(REPEATS);
        Stamp {
            at: now,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            arrived_at: self.arrived_at,
            sent_from: self.sent_from,
            starved: self.starved_until > 0,
            settled: !self.pulsing() || self.smooth || self.pulse_sent >= self.pulse * 2 / 5,
        }
    }

    pub(super) fn acknowledged(&mut self, stamp: &Stamp, size: u32) {
        self.count(false);
        let size = u64::from(size);
        self.inflight = self.inflight.saturating_sub(size);
        self.delivered += size;
        for tally in self.tallies_of(stamp) {
            tally.delivered += size;
        }
        if stamp.at >= self.rivals.since {
            self.rivals.arrived += 1.0;
        }
        if self.newest.is_none_or(|newest| newest.at <= stamp.at) {
            self.newest = Some(*stamp);
        }
    }

    pub(super) fn lost(&mut self, stamp: &Stamp, size: u32) {
        let size = u64::from(size);
        self.inflight = self.inflight.saturating_sub(size);
        if stamp.at < self.outage_over || self.outage {
            return;
        }
        self.count(true);
        if stamp.at >= self.rivals.since {
            self.rivals.lost += 1.0;
        }
        for tally in self.tallies_of(stamp) {
            tally.lost += size;
        }
    }

    fn count(&mut self, lost: bool) {
        self.recent += 1;
        self.recent_lost += u32::from(lost);
        if self.recent >= RECENT {
            self.recent /= 2;
            self.recent_lost /= 2;
        }
    }

    fn tallies_of(&mut self, stamp: &Stamp) -> impl Iterator<Item = &mut Tally> {
        let up = self.sent_in_up(stamp).then_some(&mut self.up_tally);
        let at = stamp.at;
        let round = self.tallies.iter_mut().rev().find(|t| t.since <= at);
        up.into_iter().chain(round)
    }

    /// A packet counted as lost had only been late.
    pub(super) fn arrived_after_all(&mut self, stamp: &Stamp, size: u32) {
        let size = u64::from(size);
        self.delivered += size;
        for tally in self.tallies_of(stamp) {
            tally.delivered += size;
            tally.lost = tally.lost.saturating_sub(size);
        }
    }

    /// A packet's connection is gone, and with it any word of its fate.
    pub(super) fn abandoned(&mut self, size: u32) {
        self.inflight = self.inflight.saturating_sub(size.into());
    }

    /// An acknowledgement arrived for a packet sent at `at`.
    pub(super) fn heard(&mut self, now: Time, at: Time, round_trip: Time, ack: &Ack) {
        let now = self.in_order(now);
        self.heard_at = now;
        self.arrived_at = self.arrived_at.max(ack.arrival);
        let trip = ack.arrival.wrapping_sub(at) as i64;
        self.trip.add(now, trip);
        if let Some(tally) = self.tallies.iter_mut().rev().find(|t| t.since <= at) {
            tally.trip = Some(tally.trip.map_or(trip, |shortest| shortest.min(trip)));
        }
        let round_trip = round_trip.max(1);
        if self.measured_round_trip {
            let off = self.round_trip.abs_diff(round_trip);
            self.deviation = (3 * self.deviation + off) / 4;
            self.round_trip = (7 * self.round_trip + round_trip) / 8;
        } else {
            // The next packets were to wait for the round trip assumed until now.
            // The real one has just passed.
            self.next_send = self.next_send.min(now);
            self.measured_round_trip = true;
            self.min_round_trip = round_trip;
            self.round_trip = round_trip;
            self.deviation = round_trip / 2;
        }
        self.min_round_trip = self.min_round_trip.min(round_trip);
        let near = self.min_round_trip + (self.min_round_trip / 16).max(MILLISECOND / 2);
        if round_trip <= near {
            self.near_shortest_at = now;
        }
        if let Phase::Look { shortest, .. } = &mut self.phase {
            *shortest = (*shortest).min(round_trip);
        }
    }

    /// Look whether packets wait for their turn, there or back, now that `ack` arrived. It is for
    /// so many `bytes` since the one before it, the first and the newest of which were sent then.
    pub(super) fn look_for_turns(&mut self, now: Time, sent: [Time; 2], bytes: u64, ack: &Ack) {
        if bytes == 0 {
            // It makes up for one that got lost, and knows no times of what arrived since.
            return;
        }
        let now = self.in_order(now);
        // Waits that are short for this path do no harm. Where it is slow, a few packets take as
        // long.
        let rate = self.measured_rate().max(MIN_RATE);
        let few = 4.0 * PACKET as f64 / rate;
        let much = BUNCH_TIME.max(self.min_round_trip / 4);
        let much = much.max((few * SECOND as f64) as Time);
        let [there, back] = &mut self.turns;
        let began = ack.arrival.saturating_sub(ack.spread_ns.into());
        let these = Together {
            left: [sent[0].min(sent[1]), sent[1]],
            arrived: [began, ack.arrival],
            bytes,
        };
        if there.add(these, much, rate, self.round_trip) {
            self.waited_at[0] = Some(now);
        }
        // Not to hear of them because this end is late has the same effect.
        let answered = ack.arrival.saturating_add(u64::from(ack.delay_us) * 1000);
        let this = Together {
            left: [answered; 2],
            arrived: [now; 2],
            bytes,
        };
        if back.add(this, much, rate, self.round_trip) {
            self.waited_at[1] = Some(now);
        }
    }

    /// `bytes` of one burst, sent back to back, arrived over `spread` after
    /// the first of it did.
    pub(super) fn burst_arrived(&mut self, now: Time, stamp: &Stamp, bytes: u64, spread: Time) {
        if stamp.settled {
            self.burst_at = now;
            self.bursts.add(bytes, spread);
        }
    }

    /// Nothing one connection asked has been answered for a while. If the
    /// others hear nothing either, the path is down.
    pub(super) fn unanswered(&mut self, now: Time) {
        let now = self.in_order(now);
        self.outage |= now > self.heard_at + 2 * self.round_trip;
    }

    /// When a connection last heard something.
    pub(super) fn heard_at(&self) -> Time {
        self.heard_at
    }

    /// Whether no connection has heard anything for `long`.
    pub(super) fn is_silent(&self, now: Time, long: Time) -> bool {
        now >= self.heard_at + long
    }

    /// Update the model after an acknowledgement and any losses it showed.
    pub(super) fn settle(&mut self, now: Time) {
        let now = self.in_order(now);
        let Some(newest) = self.newest.take() else {
            return;
        };
        if self.outage {
            self.recover(now);
        }
        self.measure(now, &newest);
        if self.hurried && newest.delivered == 0 {
            (self.first_flight).add(newest.at, self.arrived_at, self.delivered);
        }
        self.bunches
            .add(self.round, now, self.delivered, self.measured_rate());
        // Loss may have halved it.
        self.tried |= self.is_confirmed();
        self.delivered_at = now;
        self.sent_from = newest.at;
        if self.starved_until > 0 && self.delivered > self.starved_until {
            self.starved_until = 0;
        }
        self.queueing
            .goes_on(now, self.queue() > self.small_queue());
        if newest.at >= self.round_began {
            self.end_round(now);
        }
        if self.queue() <= self.small_queue() {
            self.queued_since = None;
        } else {
            let since = *self.queued_since.get_or_insert(now);
            let while_queued = now.saturating_sub(RATE_ROUNDS * self.min_round_trip);
            if since <= while_queued {
                self.rates.expire_before(while_queued);
            }
        }
        self.advance(now, &newest);
        self.shorten_pause();
    }

    /// The path answers again after an outage. It may be a different one, so
    /// grow into it from half of what the old one carried.
    fn recover(&mut self, now: Time) {
        self.outage = false;
        self.outage_over = now;
        let half = self.measured_rate() / 2.0;
        self.rates = MaxRate::default();
        self.rates.add(self.round, now, half);
        self.proven = 0.0;
        self.ceiling = f64::INFINITY;
        self.bursts = Bursts::default();
        self.first_flight = FirstFlight::default();
        self.queueing = Queueing::new(now);
        self.full_rate = 0.0;
        self.full_rounds = 0;
        self.grown = 0.0;
        self.enter(now, Phase::Start);
    }

    fn enter(&mut self, now: Time, phase: Phase) {
        self.phase = phase;
        self.tallies.push_back(self.new_tally(now));
    }

    fn new_tally(&self, now: Time) -> Tally {
        let kind = match self.phase {
            Phase::Cruise { .. } => TallyKind::Cruise,
            Phase::Check { .. } => TallyKind::Check,
            Phase::Compete { cycle, .. } => match self.round - cycle {
                CHECK_ROUND => TallyKind::Check,
                _ => TallyKind::Contested,
            },
            _ => TallyKind::Other,
        };
        Tally::new(now, kind)
    }

    fn measure(&mut self, now: Time, newest: &Stamp) {
        self.arrivals_due |= self.phase == Phase::Start;
        let sending = newest.at - newest.sent_from;
        let arriving = if newest.arrived_at > 0 && self.arrived_at > newest.arrived_at {
            self.arrived_at - newest.arrived_at
        } else {
            now - newest.delivered_at
        };
        let interval = sending.max(arriving);
        if interval < self.min_round_trip / 2 || interval == 0 {
            return;
        }
        let bytes = self.delivered - newest.delivered;
        let rate = bytes as f64 * SECOND as f64 / interval as f64;
        // With too little to send, less than the path carries arrives.
        if newest.starved && rate <= self.rates.max() {
            return;
        }
        self.rates.add(self.round, now, rate);
        if self.sent_in_up(newest) {
            self.up_best = self.up_best.max(rate);
        }
    }

    /// Every acknowledgement that has arrived so far was taken into account.
    /// Before that, some connections' data could count as having arrived
    /// later than it did.
    pub(super) fn caught_up(&mut self) {
        // Those that waited for their turn arrive together, so over a short time they seem to
        // come at a multiple of the rate.
        if !std::mem::take(&mut self.arrivals_due) || self.takes_turns() {
            return;
        }
        // Growing waits a round trip for every step already. Do not wait
        // another for the rate over a whole one.
        let window = (self.min_round_trip / 8).clamp(5 * MILLISECOND, 25 * MILLISECOND);
        if let Some(rate) = self.arrivals.add(self.arrived_at, self.delivered, window) {
            self.proven = self.proven.max(rate);
            // As in `measure`.
            if self.starved_until == 0 || rate > self.rates.max() {
                self.rates.add(self.round, self.latest, rate);
            }
        }
    }

    fn sent_in_up(&self, stamp: &Stamp) -> bool {
        match self.phase {
            Phase::Up { began } => stamp.at >= began,
            Phase::Settle { began, ended } => (began..=ended).contains(&stamp.at),
            _ => false,
        }
    }

    fn end_round(&mut self, now: Time) {
        self.round += 1;
        let began = std::mem::replace(&mut self.round_began, now);
        let before = std::mem::replace(&mut self.round_delivered, self.delivered);
        let arrived = self.delivered - before;
        let rate = arrived as f64 * SECOND as f64 / (now - began).max(1) as f64;
        self.round_rates = [rate, self.round_rates[0]];
        self.queueing.end_round(self.round, now - began, arrived);
        self.trip.begin_round(now);
        self.rates.expire(self.round);
        if self.rates.max() <= self.ceiling {
            self.ceiling = f64::INFINITY;
        }
        if self.first_window > FIRST_WINDOW && self.round >= 2 && !self.round_starved {
            self.give_up_first_window();
        }
        if self.phase == Phase::Start && !self.round_starved {
            if self.rates.max() >= self.full_rate * 1.25 {
                self.full_rate = self.rates.max();
                self.full_rounds = 0;
            } else {
                self.full_rounds += 1;
            }
        }
        self.round_starved = self.starved_until > 0;
        if let Phase::Compete { cycle, .. } = &mut self.phase {
            if self.round > *cycle + CHECK_ROUND {
                *cycle = self.round;
            }
        }
        self.tallies.push_back(self.new_tally(now));
        self.judge_tallies(began);
    }

    /// Learn from every tally of packets sent before `settled`.
    fn judge_tallies(&mut self, settled: Time) {
        let rate = self.measured_rate();
        while self
            .tallies
            .get(1)
            .is_some_and(|next| next.since <= settled)
        {
            let mut tally = self.tallies.pop_front().expect("a tally");
            if tally.kind == TallyKind::Check {
                // The loss is the path's own only if others left room.
                let queue = tally.trip.map_or(0, |trip| self.trip.beyond_shortest(trip));
                if queue > self.small_queue() {
                    self.check_wanted = false;
                    continue;
                }
                // Several checks may be needed for enough packets.
                tally.delivered += self.checked.delivered;
                tally.lost += self.checked.lost;
                self.checked = tally;
            }
            let Some(loss) = tally.loss() else {
                // Too few packets to tell loss from chance count with the next.
                let next = &mut self.tallies[0];
                if next.kind == tally.kind && tally.kind != TallyKind::Check {
                    next.since = tally.since;
                    next.delivered += tally.delivered;
                    next.lost += tally.lost;
                }
                continue;
            };
            if self.round <= 2 && self.phase == Phase::Start {
                // The first window may have been too much for a small queue.
                continue;
            }
            let floor = if !self.loss_known || self.phase == Phase::Start {
                let most = loss.ratio + 2.0 * loss.error;
                if self.loss_known && most > self.loss_floor + self.loss_doubt {
                    continue;
                }
                self.loss_known = true;
                self.loss_doubt = 2.0 * loss.error;
                loss.ratio
            } else if tally.kind == TallyKind::Check {
                // What is lost although there was room to spare is not our
                // doing. Nothing else shows that: when others share the path,
                // each would take the others' overflow for the path's own
                // loss, and all would send ever more to make up for it.
                self.check_wanted = false;
                self.checked = Tally::default();
                let off = (loss.ratio - self.loss_floor).abs();
                if off > 2.0 * loss.error + LOSS_MARGIN / 2.0 {
                    self.check_every = 1;
                    loss.ratio
                } else {
                    self.check_every = (self.check_every * 2).min(8);
                    self.loss_floor + (loss.ratio - self.loss_floor) / 4.0
                }
            } else if tally.kind == TallyKind::Other {
                continue;
            } else {
                let bearable = self.bearable_loss();
                if loss.exceeds(bearable) && self.holds_on() {
                    // Give up no more of it than that takes.
                    let less = (loss.ratio - bearable).min(CROWDED_STEP);
                    self.ceiling = self.ceiling.min(rate * (1.0 - less));
                } else if loss.exceeds(bearable) {
                    // More is lost than the path always loses. Send what
                    // arrived lately, and see whether the loss stays.
                    self.slow_down();
                    self.check_wanted = true;
                }
                self.loss_floor.min((self.loss_floor + loss.ratio) / 2.0)
            };
            self.loss_floor = floor.min(MAX_LOSS_FLOOR);
        }
    }

    fn advance(&mut self, now: Time, newest: &Stamp) {
        match self.phase {
            Phase::Start => {
                let queue = (self.min_round_trip / 8).clamp(4 * MILLISECOND, 16 * MILLISECOND);
                let overfull = self
                    .tallies
                    .iter()
                    .filter_map(Tally::loss)
                    .any(|loss| loss.exceeds(self.loss_floor + self.loss_doubt + 0.05));
                let known = self.untried() && self.first_window > FIRST_WINDOW;
                if overfull && (!self.smooth || known) {
                    // Perhaps only the pulses were too much. Their loss does
                    // not count against what is sent without them.
                    self.short_queue |= !self.smooth;
                    self.smooth = true;
                    self.give_up_first_window();
                    self.tallies.clear();
                    self.enter(now, Phase::Start);
                } else if self.full_rounds >= 3
                    || self.queue() > queue
                    || (overfull && self.loss_known)
                {
                    self.enter(now, Phase::Drain { began: now });
                } else if self
                    .bursts
                    .rate()
                    .is_some_and(|link| self.measured_rate() > 0.85 * link)
                {
                    // Where the bursts said the path would be full. They may
                    // have said too little, so see whether more fits.
                    self.go_up(now);
                }
            }
            Phase::Drain { began } => {
                if self.inflight <= self.pipe() {
                    self.cruise(now);
                } else if now >= began + DRAIN_ROUNDS * self.round_trip {
                    self.look(now);
                }
            }
            Phase::Cruise { until } => {
                if now >= self.near_shortest_at + ROUND_TRIP_AGE {
                    self.look(now);
                } else if self.share(now).is_some_and(|share| share < 0.85) && !self.holds_on() {
                    let link = self.bursts.rate().unwrap_or(0.0);
                    let room = link * self.round_trip as f64 / SECOND as f64;
                    self.rivals = Rivals::new(now, self.inflight.max(self.pipe()), room as u64);
                    let cycle = self.round;
                    self.enter(now, Phase::Compete { began: now, cycle });
                } else if self.check_wanted {
                    self.check(now);
                } else if self.round >= until && self.starved_until == 0 {
                    self.go_up(now);
                }
            }
            Phase::Check { round } => {
                if self.round > round {
                    self.enter(
                        now,
                        Phase::Cruise {
                            until: self.round + CRUISE_ROUNDS - 1,
                        },
                    );
                }
            }
            Phase::Compete { began, .. } => {
                self.rivals.update(now, self.round_trip, self.loss_floor);
                if self.holds_on() {
                    // They do not give way as TCP does.
                    self.go_up(now);
                } else if now >= began.max(self.near_shortest_at) + ROUND_TRIP_AGE {
                    self.look(now);
                } else if self.share(now).is_none_or(|share| share > 0.95) {
                    self.slow_down();
                    self.enter(now, Phase::Drain { began: now });
                }
            }
            Phase::Up { began } => {
                let is_queueing = || {
                    let most = self.small_queue() + self.min_round_trip / 4;
                    self.queue() > most && !self.holds_on()
                };
                if now >= began + self.min_round_trip || self.up_overfull() || is_queueing() {
                    self.enter(now, Phase::Settle { began, ended: now });
                }
            }
            Phase::Settle { ended, .. } => {
                // A little longer, for the last losses to show.
                if newest.at >= ended + self.min_round_trip / 8 {
                    self.judge_up(now);
                }
            }
            Phase::Look {
                since,
                shortest,
                rate,
            } => match since {
                None if self.inflight <= self.cap() => {
                    self.phase = Phase::Look {
                        since: Some(now),
                        shortest: Time::MAX,
                        rate: self.measured_rate(),
                    };
                }
                // One round trip as long as it takes now. In a long queue it took seconds.
                Some(since)
                    if now >= since + LOOK_TIME.max(self.round_trip) && shortest != Time::MAX =>
                {
                    self.min_round_trip = shortest;
                    self.near_shortest_at = now;
                    if self.takes_turns() && self.queue() <= MOST_BUNCHED {
                        // The path still carries that. It would take long to find out again.
                        self.rates.add(self.round, now, rate);
                    }
                    self.cruise(now);
                }
                _ => {}
            },
        }
    }

    /// How much of what passes the slowest link is ours, while packets queue
    /// for it. `None` when they do not, or have not for long, or if they wait for their turn,
    /// since nothing shows how fast the link is then.
    fn share(&self, now: Time) -> Option<f64> {
        let since = self.queued_since.filter(|_| !self.takes_turns())?;
        let link = self.bursts.rate()?;
        (now >= since + self.round_trip).then(|| self.arrived_lately() / link)
    }

    fn look(&mut self, now: Time) {
        self.enter(
            now,
            Phase::Look {
                since: None,
                shortest: Time::MAX,
                rate: 0.0,
            },
        );
    }

    fn cruise(&mut self, now: Time) {
        if self.loss_floor > CHECKED_LOSS {
            if self.check_in == 0 {
                self.check(now);
                return;
            }
            self.check_in -= 1;
        }
        self.enter(
            now,
            Phase::Cruise {
                until: self.round + CRUISE_ROUNDS,
            },
        );
    }

    /// Send no faster than data arrived lately.
    fn slow_down(&mut self) {
        let arrived = self.arrived_lately();
        if arrived > 0.0 {
            self.ceiling = self.measured_rate().min(arrived);
        }
    }

    fn check(&mut self, now: Time) {
        self.check_wanted = false;
        self.check_in = self.check_every;
        self.enter(now, Phase::Check { round: self.round });
    }

    fn go_up(&mut self, now: Time) {
        if self.holds_on() {
            self.up_gain = self.up_gain.max(CROWDED_GAIN);
        }
        self.up_from = self.measured_rate();
        self.up_tried = self.up_gain_now();
        self.up_best = 0.0;
        if self.inflight < 2 * PACKET {
            // With one packet in a round trip, the next would only leave when this is over, and
            // the copy would never get faster.
            self.next_send = self.next_send.min(now);
        }
        self.enter(now, Phase::Up { began: now });
        self.up_tally = Tally::new(now, TallyKind::Other);
    }

    fn up_overfull(&self) -> bool {
        let loss = self.up_tally.loss();
        loss.is_some_and(|loss| loss.exceeds(self.bearable_loss()))
    }

    /// Everything sent faster has been settled. See what came of it.
    fn judge_up(&mut self, now: Time) {
        let overfull = self.up_overfull();
        if !overfull {
            self.ceiling = self.ceiling.max(self.up_best);
        }
        let link = self.bursts.rate().unwrap_or(0.0);
        self.held = overfull
            && self.queue() <= self.small_queue()
            && !self.is_crowded()
            && link > HELD_BACK * self.measured_rate();
        let more = 1.0 + (self.up_tried - 1.0) * 0.4;
        // In a crowd packets queue anyway. It gets more there if others get less.
        let has_room = self.holds_on() || self.queue() <= self.small_queue();
        if self.up_best > self.up_from * more && !overfull && has_room {
            self.up_gain = (1.0 + (self.up_gain - 1.0) * 2.0).min(*UP_GAINS.end());
            self.go_up(now);
        } else {
            self.up_gain = (1.0 + (self.up_gain - 1.0) * 0.6).max(*UP_GAINS.start());
            self.cruise(now);
        }
    }
}

/// How much of the time packets queue, and whether others show meanwhile.
#[derive(Default)]
struct Queueing {
    /// For how long they did in this round, as far as is known `until` then.
    time: Time,
    until: Time,
    /// In which part of the last rounds they did, most of all in the latest.
    usual: f64,
    /// How fast ours arrived in the last rounds in which they always did, and
    /// which rounds those were.
    rates: VecDeque<(u64, f64)>,
    /// Until this round others are taken to be there.
    others_until: u64,
}

impl Queueing {
    fn new(now: Time) -> Self {
        Self {
            until: now,
            ..Self::default()
        }
    }

    /// They did since the last time, or not.
    fn goes_on(&mut self, now: Time, is_queueing: bool) {
        if is_queueing {
            self.time += now - self.until;
        }
        self.until = now;
    }

    /// So much of ours `arrived` in this `round`. While packets queue, ours arrive as
    /// fast as any can, however many are sent, unless there are others between them.
    fn end_round(&mut self, round: u64, length: Time, arrived: u64) {
        let length = length.max(1) as f64;
        let part = std::mem::take(&mut self.time) as f64 / length;
        self.usual = (3.0 * self.usual + part.min(1.0)) / 4.0;
        if part <= NEARLY_ALL || arrived < ENOUGH {
            return;
        }
        self.rates.push_back((round, arrived as f64 / length));
        // The path may carry something else by now.
        self.rates.retain(|(then, _)| then + OTHERS_ROUNDS > round);
        if self.rates.len() > QUEUED_ROUNDS {
            self.rates.pop_front();
        }
        let rates = self.rates.iter().map(|(_, rate)| *rate);
        let most = rates.clone().fold(0.0, f64::max);
        // A single one can be off because a burst was dropped.
        if rates.filter(|rate| *rate < LESS * most).count() > 1 {
            self.others_until = round + OTHERS_ROUNDS;
        }
    }
}

/// What a number of TCP connections with Cubic congestion control would have
/// in flight in our place.
#[derive(Default)]
struct Rivals {
    /// Each one's window in packets, its window when it last lost a packet,
    /// and when that was.
    windows: Vec<(f64, f64, Time)>,
    /// None has lost a packet sent `since` then.
    growing: bool,
    since: Time,
    updated: Time,
    /// Packets sent since then that arrived and that were lost, as far as the
    /// connections have not felt it.
    arrived: f64,
    lost: f64,
    /// Picks which connection a loss hits.
    random: u64,
}

impl Rivals {
    /// With `inflight` of the `room` that the path and its queue have.
    fn new(now: Time, inflight: u64, room: u64) -> Self {
        let count = room as f64 / PACKET as f64 / SMALL_WINDOW;
        let count = count.clamp(1.0, RIVAL_CONNECTIONS as f64).floor();
        let each = (inflight as f64 / PACKET as f64 / count).max(2.0);
        Self {
            windows: vec![(each, each, 0); count as usize],
            growing: true,
            since: now,
            updated: now,
            arrived: 0.0,
            lost: 0.0,
            random: inflight | 1,
        }
    }

    fn window(&self) -> f64 {
        self.windows.iter().map(|connection| connection.0).sum()
    }

    /// Losses that the path always has, `floor` of all packets, are not felt.
    fn update(&mut self, now: Time, round_trip: Time, floor: f64) {
        let elapsed = (now - self.updated).min(round_trip);
        self.updated = now;
        let settled = std::mem::take(&mut self.arrived) + self.lost;
        self.lost = (self.lost - floor * settled).max(-2.0);
        let felt = self.lost.max(0.0).floor();
        self.lost -= felt;
        for _ in 0..(felt as usize).min(4 * RIVAL_CONNECTIONS) {
            // A loss hits a connection about as often as it sends.
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            let mut at = (self.random >> 11) as f64 / (1u64 << 53) as f64 * self.window();
            for connection in &mut self.windows {
                at -= connection.0;
                if at < 0.0 {
                    if self.growing || now > connection.2 + round_trip {
                        *connection = ((connection.0 * 0.7).max(2.0), connection.0, now);
                    }
                    break;
                }
            }
            self.growing = false;
        }
        for (window, peak, reduced_at) in &mut self.windows {
            if self.growing {
                // Far gentler than a new connection, which would double: the
                // path is full, and its queue may be short.
                *window *= 1.0 + GROWTH * elapsed as f64 / round_trip as f64;
                *peak = *window;
                *reduced_at = now;
                continue;
            }
            let since = (now - *reduced_at) as f64 / SECOND as f64;
            let regrown = (*peak * 0.3 / 0.4).cbrt();
            let cubic = 0.4 * (since - regrown).powi(3) + *peak;
            let round_trips = (now - *reduced_at) as f64 / round_trip as f64;
            let reno = *peak * 0.7 + 0.53 * round_trips;
            *window = window.max(cubic.max(reno).min(*window * 1.5));
        }
    }
}

/// A loss ratio and how much of it could be chance.
struct Loss {
    ratio: f64,
    error: f64,
}

impl Loss {
    /// `None` when too few packets are settled to say.
    fn of(lost: u64, delivered: u64) -> Option<Self> {
        let packets = (lost + delivered) as f64 / PACKET as f64;
        if packets < 40.0 {
            return None;
        }
        let ratio = lost as f64 / (lost + delivered) as f64;
        Some(Self {
            ratio,
            error: (ratio * (1.0 - ratio) / packets).sqrt(),
        })
    }

    /// Whether the true ratio is almost certainly above `limit`.
    fn exceeds(&self, limit: f64) -> bool {
        self.ratio - 2.0 * self.error > limit
    }
}

/// How much was acknowledged at once beyond what the measured rate explains, as BBR in
/// Linux measures it.
#[derive(Default)]
struct Bunches {
    /// Since when more is acknowledged than that explains, and how much had been before.
    since: Time,
    before: u64,
    /// How much has been so far.
    delivered: u64,
    /// The most beyond that in the last rounds, from this one on, and in those before.
    round: u64,
    most: [f64; 2],
}

impl Bunches {
    fn add(&mut self, round: u64, now: Time, delivered: u64, rate: f64) {
        let explained = |since: Time| rate * (now - since) as f64 / SECOND as f64;
        // If the rate has fallen since, it would never explain what came before.
        let is_old = now >= self.since + MOST_BUNCHED;
        if is_old || (self.delivered - self.before) as f64 <= explained(self.since) {
            (self.since, self.before) = (now, self.delivered);
        }
        self.delivered = delivered;
        if round >= self.round + RATE_ROUNDS / 2 {
            (self.round, self.most) = (round, [0.0, self.most[0]]);
        }
        let more = (delivered - self.before) as f64 - explained(self.since);
        self.most[0] = self.most[0].max(more);
    }

    fn most(&self) -> f64 {
        self.most[0].max(self.most[1])
    }
}

/// The highest of the rates measured over the last rounds, and lower ones
/// measured since.
#[derive(Default)]
struct MaxRate(VecDeque<(u64, Time, f64)>);

impl MaxRate {
    fn add(&mut self, round: u64, at: Time, rate: f64) {
        while self.0.back().is_some_and(|last| last.2 <= rate) {
            self.0.pop_back();
        }
        self.0.push_back((round, at, rate));
    }

    fn expire(&mut self, round: u64) {
        while self.0.len() > 1 && self.0[0].0 + RATE_ROUNDS < round {
            self.0.pop_front();
        }
    }

    fn expire_before(&mut self, time: Time) {
        while self.0.len() > 1 && self.0[0].1 < time {
            self.0.pop_front();
        }
    }

    fn max(&self) -> f64 {
        self.0.front().map_or(0.0, |first| first.2)
    }
}

/// How fast bursts arrived.
#[derive(Default)]
struct Bursts {
    /// How many bytes of each arrived after its first packet, and in how many
    /// seconds.
    recent: VecDeque<(f64, f64)>,
    rate: Option<f64>,
}

impl Bursts {
    fn add(&mut self, bytes: u64, spread: Time) {
        if self.recent.len() == 31 {
            self.recent.pop_front();
        }
        self.recent
            .push_back((bytes as f64, spread as f64 / SECOND as f64));
        if self.recent.len() >= 3 {
            let rates = self.recent.iter().map(|(bytes, time)| bytes / time);
            let mut rates: Vec<f64> = rates.collect();
            rates.sort_by(f64::total_cmp);
            self.rate = Some(rates[rates.len() / 3]);
        }
    }

    /// What most of them exceeded, once there are enough to tell. Packets that
    /// were held up and then released together make some look too fast.
    fn rate(&self) -> Option<f64> {
        self.rate
    }
}

/// How fast what was sent before the first answer arrived, as a whole. Over a fast path, the
/// other end takes all of it at once, and acknowledges several bursts together. Then none of
/// these tell anything by themselves.
#[derive(Default)]
struct FirstFlight {
    /// When the newest packet of the first acknowledgement left and arrived, and how much had
    /// arrived by then.
    from: Option<(Time, Time, u64)>,
    /// The path carries at least this much.
    least: Option<f64>,
    /// And no more, as it took much longer to arrive than to send.
    link: Option<f64>,
}

impl FirstFlight {
    /// A packet that had left at `sent` arrived `at` that time, with so much `delivered`.
    fn add(&mut self, sent: Time, at: Time, delivered: u64) {
        let (left, from, before) = *self.from.get_or_insert((sent, at, delivered));
        let (time, bytes) = (at.saturating_sub(from), delivered - before);
        // A few packets can arrive together that were sent apart.
        if from == 0 || time == 0 || bytes < LEAST_OF_FLIGHT {
            return;
        }
        let rate = bytes as f64 * SECOND as f64 / time as f64;
        let is_slowed = time > 2 * sent.saturating_sub(left);
        (self.least, self.link) = (Some(rate), Some(rate).filter(|_| is_slowed));
    }
}

/// How long to measure how fast data arrives. What waited for its turn comes together, and
/// would seem faster over a shorter time.
const INCOMING_WINDOW: Time = 25 * MILLISECOND;

/// What one end sees of the way from the other one. That end knows more, but a copy that it
/// has sent most of at once is over before it could say so.
#[derive(Default)]
pub(super) struct Incoming {
    arrivals: Arrivals,
    /// The fastest that any arrived.
    proven: f64,
    /// What the other end has said.
    pub(super) told: Option<Speed>,
}

impl Incoming {
    /// So many bytes have arrived by now. They must not be fewer than those before.
    pub(super) fn add(&mut self, now: Time, received: u64) {
        if let Some(rate) = self.arrivals.add(now, received, INCOMING_WINDOW) {
            self.proven = self.proven.max(rate);
        }
    }

    /// How fast the other end could go on, where a round trip takes this long.
    pub(super) fn speed(&self, round_trip: Time) -> Option<Speed> {
        let round_trip = Duration::from_nanos(round_trip);
        if let Some(told) = self.told {
            return Some(Speed { round_trip, ..told });
        }
        (self.proven > 0.0).then_some(Speed {
            rate: START_GAIN * self.proven,
            proven: self.proven,
            round_trip,
            smooth: false,
        })
    }
}

/// How much had been delivered by when, on the receiver's clock.
#[derive(Default)]
struct Arrivals(VecDeque<(Time, u64)>);

impl Arrivals {
    /// Note that `delivered` bytes had arrived `at`, and return the rate over
    /// the last `window` or a little more.
    fn add(&mut self, at: Time, delivered: u64, window: Time) -> Option<f64> {
        if at == 0 || self.0.back().is_some_and(|last| last.0 >= at) {
            return None;
        }
        self.0.push_back((at, delivered));
        while self.0.get(1).is_some_and(|next| next.0 + window <= at) {
            self.0.pop_front();
        }
        let (from, before) = self.0[0];
        (from + window <= at)
            .then(|| (delivered - before) as f64 * SECOND as f64 / (at - from) as f64)
    }
}

/// Whether packets wait for their turn on their way. Those that do leave one after the other but
/// arrive together.
#[derive(Default)]
struct Turns {
    /// The last that did.
    together: Option<Together>,
    /// When some had waited the last two times.
    waited: [Option<Time>; 2],
}

/// Packets, when the first and the last of them left and arrived, and how many bytes they are.
#[derive(Clone, Copy)]
struct Together {
    left: [Time; 2],
    arrived: [Time; 2],
    bytes: u64,
}

impl Turns {
    /// These arrived. They waited, together with those before, if they left over `much` time, and
    /// the path takes as long to carry them. Returns whether that happens often.
    fn add(&mut self, these: Together, much: Time, rate: f64, round_trip: Time) -> bool {
        let at = these.arrived[1];
        let mut together = these;
        if let Some(others) = self.together {
            let all = others.with(these);
            if all.arrived_within(much.max(all.time())) {
                together = all;
            } else if (1..OFTEN).contains(&others.arrived[0].saturating_sub(at)) {
                // Another connection only now hears of earlier ones.
                return false;
            }
        }
        // More that left meanwhile may still join them.
        self.together = Some(together).filter(|all| all.arrived_within(much.max(all.time())));
        let carried = (together.bytes as f64 / rate * SECOND as f64) as Time;
        let time = together.time().min(carried);
        if time < much || !together.arrived_within(time) {
            return false;
        }
        // More of those that waited until then may come for a while.
        self.together = None;
        let [latest, earlier] = self.waited;
        let is_within =
            |time: Time, since: Option<Time>| since.is_some_and(|since| at.abs_diff(since) < time);
        if is_within(round_trip.max(much), latest) {
            return false;
        }
        self.waited = [Some(at), latest];
        is_within(OFTEN, earlier)
    }
}

impl Together {
    fn with(self, these: Self) -> Self {
        let both =
            |[from, to]: [Time; 2], [first, last]: [Time; 2]| [from.min(first), to.max(last)];
        Self {
            left: both(self.left, these.left),
            arrived: both(self.arrived, these.arrived),
            bytes: self.bytes + these.bytes,
        }
    }

    /// Over how long they left.
    fn time(&self) -> Time {
        self.left[1] - self.left[0]
    }

    /// Whether they arrived `TOGETHER` times as fast as in this time.
    fn arrived_within(&self, time: Time) -> bool {
        self.arrived[1] - self.arrived[0] <= time / TOGETHER
    }
}

/// How long packets take to arrive. The two ends' clocks differ by an unknown
/// amount, so only differences between trips mean anything.
#[derive(Default)]
struct ShortestTrip {
    /// The shortest over the last five to ten seconds.
    current: Option<(Time, i64)>,
    previous: Option<i64>,
    recent: VecDeque<i64>,
    /// The shortest in this round and in the one before. A queue can make a round last for
    /// seconds, so they count for no longer than `LOOK_TIME` each.
    rounds: [Option<i64>; 2],
    since: Time,
}

impl ShortestTrip {
    fn add(&mut self, now: Time, trip: i64) {
        match &mut self.current {
            Some((began, shortest)) if now < *began + 5 * SECOND => {
                *shortest = (*shortest).min(trip);
            }
            current => {
                self.previous = current.map(|(_, shortest)| shortest);
                *current = Some((now, trip));
            }
        }
        if self.recent.len() == 8 {
            self.recent.pop_front();
        }
        self.recent.push_back(trip);
        if now >= self.since + LOOK_TIME {
            self.begin_round(now);
        }
        let shortest = self.rounds[0].map_or(trip, |shortest| shortest.min(trip));
        self.rounds[0] = Some(shortest);
    }

    fn begin_round(&mut self, now: Time) {
        let is_old = now >= self.since + 2 * LOOK_TIME;
        self.rounds = [None, self.rounds[0].filter(|_| !is_old)];
        self.since = now;
    }

    /// How much longer than the shortest trip even the quickest of the last
    /// few took: the time spent in a queue.
    fn queue(&self) -> Time {
        let quickest = self.recent.iter().min();
        quickest.map_or(0, |trip| self.beyond_shortest(*trip))
    }

    /// The same for the quickest in this round and in the one before.
    fn queue_in_rounds(&self) -> Time {
        let quickest = self.rounds.iter().flatten().min();
        quickest.map_or(0, |trip| self.beyond_shortest(*trip))
    }

    /// How much longer than the shortest trip this one took.
    fn beyond_shortest(&self, trip: i64) -> Time {
        let Some((_, shortest)) = self.current else {
            return 0;
        };
        let base = self.previous.map_or(shortest, |other| other.min(shortest));
        (trip - base).max(0) as Time
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy at `rate` packets a second on a path with others on which packets
    /// always queue, and in how many milliseconds bursts of eleven arrived.
    fn crowded(rate: f64, bursts: &[Time]) -> Controller {
        let mut path = Controller::cruising(100 * MILLISECOND, rate * PACKET as f64);
        (path.queueing.usual, path.queueing.others_until) = (1.0, 64);
        for spread in bursts {
            path.bursts.add(10 * PACKET, spread * MILLISECOND);
        }
        path
    }

    /// Of a path with a round trip of 100 ms, on which half as much arrived if it is a
    /// `guess`.
    fn known(megabytes: f64, guess: bool) -> Speed {
        let mut speed = Speed::known(megabytes * 1e6, 100 * MILLISECOND);
        speed.proven /= if guess { 2.0 } else { 1.0 };
        speed
    }

    #[test]
    fn a_copy_begins_as_fast_as_an_earlier_one_went_on() {
        let first = |round_trip: Option<Time>, speed| {
            let path = Controller::new(0, round_trip.map(|time| time * MILLISECOND), speed);
            path.wanted_in_flight()
        };
        assert_eq!(first(Some(100), None), FIRST_WINDOW);
        assert_eq!(first(Some(100), Some(known(20.0, false))), 2_000_000);
        // A slow path takes less than another one would get. If it may be faster than that,
        // it gets as much.
        assert_eq!(first(Some(100), Some(known(1.0, false))), 100_000);
        assert_eq!(first(Some(100), Some(known(1.0, true))), FIRST_WINDOW);
        assert_eq!(first(Some(100), Some(known(0.0, false))), LEAST_AT_FIRST);
        assert_eq!(first(Some(100), Some(known(1e9, true))), MOST_AT_FIRST);
        // A round trip takes a little longer or less from time to time.
        assert_eq!(first(Some(120), Some(known(20.0, false))), 2_400_000);
        // This is another path, or that is not known yet.
        for other in [Some(20), Some(60), Some(200), None] {
            assert_eq!(first(other, Some(known(20.0, false))), FIRST_WINDOW);
        }
        // It goes without pulses, unless they can still tell something. What was too much for
        // a queue on the way at once still is.
        let is_smooth = |speed| {
            let path = Controller::new(0, Some(100 * MILLISECOND), Some(speed));
            assert_eq!(path.smooth, path.pulse == 0);
            path.smooth
        };
        let guess = known(20.0, true);
        assert!(is_smooth(known(20.0, false)) && !is_smooth(guess));
        assert!(is_smooth(Speed {
            smooth: true,
            ..guess
        }));
    }

    #[test]
    fn a_copy_that_had_little_to_send_does_not_change_what_is_known() {
        let (fast, slow) = (known(100.0, false), known(10.0, false));
        assert!(fast.outlasts(&known(10.0, true)));
        // Fifty megabytes per second arrived. That is more than what was known.
        let guess = known(100.0, true);
        assert!(!slow.outlasts(&guess));
        // Here it is not. A guess says nothing against it, or copies would change between
        // the two again and again.
        assert!(known(45.0, false).outlasts(&guess));
        assert!(guess.outlasts(&known(90.0, true)) && !guess.outlasts(&known(110.0, true)));
        // Whoever has found it out is right, and so is who is elsewhere.
        assert!(!fast.outlasts(&slow) && !guess.outlasts(&slow));
        let elsewhere = Speed {
            round_trip: Duration::from_millis(30),
            ..known(10.0, true)
        };
        assert!(!fast.outlasts(&elsewhere));
    }

    #[test]
    fn a_server_begins_with_what_its_client_says() {
        let mut path = Controller::new(0, None, None);
        path.begin_with(known(20.0, false));
        assert_eq!(path.wanted_in_flight(), 2_000_000);
        assert_eq!(path.round_trip, 100 * MILLISECOND);
        // The first thing that it says counts.
        path.begin_with(known(50.0, false));
        assert_eq!(path.wanted_in_flight(), 2_000_000);
        // And only until some data is known to have arrived.
        let mut path = Controller::new(0, None, None);
        let stamp = path.sent(0, 1000);
        path.acknowledged(&stamp, 1000);
        path.begin_with(known(20.0, false));
        assert_eq!(path.wanted_in_flight(), FIRST_WINDOW);
        // Whatever it says, this stays within bounds.
        let mut path = Controller::new(0, None, None);
        path.begin_with(Speed {
            rate: u64::MAX as f64,
            round_trip: Duration::from_nanos(u64::MAX),
            ..known(1.0, false)
        });
        assert_eq!(path.wanted_in_flight(), MOST_AT_FIRST);
        assert_eq!(path.round_trip, 5 * SECOND);
    }

    #[test]
    fn a_server_says_how_fast_the_path_is_once_it_knows_and_when_that_changes() {
        let mut path = Controller::cruising(100 * MILLISECOND, 1000.0 * PACKET as f64);
        let rate = |path: &Controller| path.to_tell().map(|speed| speed.rate);
        path.phase = Phase::Start;
        assert!(!path.has_news() && path.to_tell().is_none());
        path.phase = Phase::Cruise { until: 6 };
        assert!(path.has_news() && !path.has_news());
        assert_eq!(rate(&path), Some(1000.0 * PACKET as f64));
        for (rate, is_news) in [(1200.0, false), (800.0, false), (1300.0, true)] {
            path.rates = Default::default();
            path.rates.add(0, 0, rate * PACKET as f64);
            path.round_rates = [rate * PACKET as f64; 2];
            assert_eq!(path.has_news(), is_news, "{rate}");
        }
    }

    #[test]
    fn a_client_sees_how_fast_data_comes_until_the_server_says_it() {
        let mut incoming = Incoming::default();
        let round_trip = 100 * MILLISECOND;
        assert_eq!(incoming.speed(round_trip), None);
        // Forty milliseconds at ten megabytes per second, and then little.
        for n in 0..40 {
            incoming.add(n * MILLISECOND, n * 10_000);
        }
        for n in 40..400 {
            incoming.add(n * MILLISECOND, 400_000 + n);
        }
        let speed = incoming.speed(round_trip).unwrap();
        assert!(speed.is_guess() && speed.round_trip == Duration::from_millis(100));
        assert!(
            (speed.rate / (START_GAIN * 1e7) - 1.0).abs() < 0.1,
            "{speed:?}"
        );
        let told = Speed {
            round_trip: Duration::from_millis(170),
            ..known(50.0, false)
        };
        incoming.told = Some(told);
        // It knows better how fast, but this end how far.
        assert_eq!(incoming.speed(round_trip), Some(known(50.0, false)));
    }

    #[test]
    fn a_copy_holds_on_to_a_crowded_path() {
        // The path carries ten thousand packets a second.
        for rate in [1000.0, 4500.0, 9500.0] {
            let mut path = crowded(rate, &[1; 31]);
            assert!(path.holds_on());
            // There is room in flight for others' packets, too.
            let cap = path.cap();
            path.round_trip = 300 * MILLISECOND;
            assert!(path.holds_on() && path.cap() > 2 * cap);
            // A path that has become much longer looks as if they queued.
            path.round_trip = 500 * MILLISECOND;
            assert!(!path.holds_on());
            path = crowded(rate, &[1; 31]);
            path.queueing.usual = 0.4;
            assert!(!path.holds_on());
            path = crowded(rate, &[1; 31]);
            path.queueing.others_until = 0;
            assert!(!path.holds_on());
        }
    }

    #[test]
    fn one_stream_can_suggest_a_comparison_without_changing_worker_policy() {
        let mut path = Controller::new(0, Some(40 * MILLISECOND), None);
        for n in 0..512 {
            path.count(n % 30 == 0);
        }
        assert!(!path.compare_link(), "modest random loss");
        for n in 0..512 {
            path.count(n % 5 == 0);
        }
        assert!(path.compare_link());
        assert!(!path.is_held_back());
        for _ in 0..1024 {
            path.count(false);
        }
        assert!(!path.compare_link());
    }

    #[test]
    fn heavy_loss_takes_little_of_a_crowded_path_at_once() {
        // Of all that was sent in two parts of a round, most was lost.
        let mut path = crowded(1000.0, &[1; 31]);
        path.loss_known = true;
        path.tallies.clear();
        for (since, kind) in [
            (1, TallyKind::Cruise),
            (2, TallyKind::Contested),
            (3, TallyKind::Other),
        ] {
            let mut tally = Tally::new(since, kind);
            (tally.delivered, tally.lost) = (100 * PACKET, 200 * PACKET);
            path.tallies.push_back(tally);
        }
        path.judge_tallies(3);
        assert_eq!(path.tallies.len(), 1);
        assert_eq!(path.measured_rate(), 900.0 * PACKET as f64);
    }

    /// Of packets at `rate` a millisecond, one left and arrived at these times, in milliseconds.
    /// Do some seem to wait for their turn again and again?
    fn add(turns: &mut Turns, left: f64, arrived: f64, rate: f64) -> bool {
        let [left, arrived] = [left, arrived].map(|at| [(at * MILLISECOND as f64) as Time; 2]);
        let bytes = PACKET;
        let these = Together {
            left,
            arrived,
            bytes,
        };
        let rate = rate * 1000.0 * PACKET as f64;
        turns.add(these, 5 * MILLISECOND, rate, 10 * MILLISECOND)
    }

    /// Whether packets seem to wait for their turn again and again. One leaves every millisecond,
    /// over ten seconds, and `ways` says how many milliseconds each takes, and word of it.
    fn take_turns(ways: impl Fn(f64) -> [f64; 2]) -> bool {
        let packets = (0..10_000).map(|at| {
            let [there, back] = ways(at.into());
            let arrival = f64::from(at) + there;
            [arrival + back, f64::from(at), arrival]
        });
        let mut packets: Vec<[f64; 3]> = packets.collect();
        packets.sort_by(|one, other| one[0].total_cmp(&other[0]));
        let mut turns = Turns::default();
        let mut waits = packets
            .iter()
            .map(|[_, left, arrival]| add(&mut turns, *left, *arrival, 1.0));
        waits.any(|waits| waits)
    }

    #[test]
    fn packets_that_wait_for_their_turn_arrive_together() {
        assert!(!take_turns(|_| [10.0; 2]));
        // Every so often, all that leave within 30 ms arrive together.
        let every = |time: f64| move |at: f64| [10.0 + (30.0 - at % time).max(0.0), 10.0];
        for time in [30.0, 100.0, 900.0] {
            assert!(take_turns(every(time)), "{time}");
        }
        // But not only now and then, or all at once and never again.
        assert!(!take_turns(every(1100.0)));
        assert!(!take_turns(|at| [10.0 + (300.0 - at).max(0.0), 10.0]));
        // A queue gets shorter no faster than packets leave. Here others make it 100 ms longer
        // at once and then leave the link to these packets, which take so much of it.
        let queue = |part: f64| {
            let shorter = move |at: f64| (100.0 - at % 200.0 * (1.0 - part)).max(0.0);
            move |at: f64| [10.0 + shorter(at), 10.0]
        };
        assert!(!take_turns(queue(0.25)));
        assert!(take_turns(queue(0.1)));
    }

    #[test]
    fn connections_on_ways_of_different_length_do_not_wait() {
        for longer in [6.0, 20.0, 100.0] {
            assert!(
                !take_turns(|at| [10.0 + at % 2.0 * longer, 10.0]),
                "{longer}"
            );
            // Then word of those that arrived earlier comes among that of later ones.
            for back in [0.0, 6.0, 40.0] {
                let ways = |at: f64| [10.0 + at % 2.0 * longer, 10.0 + at % 3.0 * back];
                assert!(!take_turns(ways), "{longer}, {back}");
            }
        }
        let there = [5.0, 13.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0];
        let back = [5.0, 11.0, 20.0, 20.0, 20.0, 20.0, 20.0, 20.0];
        let ways = |at: f64| [there, back].map(|way| way[at as usize % 8]);
        assert!(!take_turns(ways));
    }

    #[test]
    fn late_word_of_an_earlier_packet_does_not_hide_that_others_waited() {
        let mut turns = Turns::default();
        let mut often = false;
        for wait in 0..3 {
            let arrival = 100.0 + 200.0 * f64::from(wait);
            for n in 0..16 {
                // Another connection hears only then of one that arrived 10 ms before.
                let earlier = if n % 2 == 1 { 10.0 } else { 0.0 };
                let left = arrival - f64::from(16 - n);
                often |= add(&mut turns, left, arrival - earlier, 1.0);
            }
        }
        assert!(often);
    }

    #[test]
    fn one_packet_that_catches_up_with_others_did_not_wait() {
        let mut turns = Turns::default();
        // A hundred leave at once, and arrive over ten milliseconds. The next one leaves then.
        for round in 0..100 {
            let began = 50.0 * f64::from(round);
            for n in 0..100 {
                let arrival = began + 10.0 + 0.1 * f64::from(n);
                assert!(!add(&mut turns, began, arrival, 10.0));
            }
            assert!(!add(&mut turns, began + 10.0, began + 20.0, 10.0));
        }
    }

    #[test]
    fn what_waited_before_a_short_silence_counts() {
        // So much later, some wait for the third time, and nothing arrives meanwhile.
        for (silence, waits) in [(200, true), (2000, false), (10_000, false)] {
            let mut path = crowded(1000.0, &[]);
            for began in [0, 200, 200 + silence] {
                let began = began * MILLISECOND;
                path.recover(began);
                // Fifty leave over as many milliseconds, and arrive when the last does.
                let send = |at| path.sent(began + at * MILLISECOND, PACKET as u32);
                let sent: Vec<_> = (0..50).map(send).collect();
                let arrival = began + 60 * MILLISECOND;
                let ack = Ack {
                    arrival,
                    ..Ack::default()
                };
                for stamp in sent {
                    path.acknowledged(&stamp, PACKET as u32);
                    path.heard(arrival, stamp.at, arrival - stamp.at, &ack);
                    path.look_for_turns(arrival, [stamp.at; 2], PACKET, &ack);
                }
            }
            assert_eq!(path.takes_turns(), waits, "{silence} ms");
        }
    }

    #[test]
    fn one_acknowledgement_shows_that_packets_waited() {
        for (spread, waits) in [(MILLISECOND, true), (49 * MILLISECOND, false)] {
            let mut path = crowded(1000.0, &[]);
            for wait in 0..4 {
                // It is for fifty that left over as many milliseconds. The first is mistaken about
                // when they arrived.
                let began = wait * 200 * MILLISECOND;
                let arrival = if wait == 0 { Time::MAX } else { began };
                let send = |at| path.sent(began + at * MILLISECOND, PACKET as u32);
                let sent: Vec<_> = (0..50).map(send).collect();
                for stamp in &sent {
                    path.acknowledged(stamp, PACKET as u32);
                }
                let ack = Ack {
                    arrival,
                    spread_ns: spread as u32,
                    ..Ack::default()
                };
                path.look_for_turns(began, [sent[0].at, sent[49].at], 50 * PACKET, &ack);
            }
            assert_eq!(path.takes_turns(), waits);
            // That is long ago.
            path.sent(11 * SECOND, PACKET as u32);
            assert!(!path.takes_turns());
        }
    }

    #[test]
    fn what_connections_report_about_one_wait_adds_up() {
        let mut path = crowded(1000.0, &[]);
        for wait in 1..4 {
            // Eighty left over as many milliseconds and arrive over eight, and every eighth belongs
            // to the same connection.
            let now = wait * 200 * MILLISECOND;
            for n in 0..8 {
                let ack = Ack {
                    arrival: now + 7 * MILLISECOND + n * MILLISECOND / 10,
                    spread_ns: 7 * MILLISECOND as u32,
                    ..Ack::default()
                };
                let sent = [80 - n, 8 - n].map(|before| now - before * MILLISECOND);
                path.look_for_turns(ack.arrival, sent, 10 * PACKET, &ack);
            }
        }
        assert!(path.takes_turns());
    }

    #[test]
    fn an_acknowledgement_for_nothing_new_says_nothing_about_waiting() {
        let mut path = crowded(1000.0, &[]);
        for now in (1..10).map(|n| n * 200 * MILLISECOND) {
            let ack = Ack {
                arrival: now,
                ..Ack::default()
            };
            // Fifty that left together arrive together. An old one had arrived before.
            path.look_for_turns(now, [now; 2], 50 * PACKET, &ack);
            path.look_for_turns(now, [now - 50 * MILLISECOND, now], 0, &ack);
        }
        assert!(!path.takes_turns());
    }

    #[test]
    fn acknowledgements_that_leave_together_did_not_wait() {
        for late in [false, true] {
            let mut path = crowded(1000.0, &[]);
            // The other end looks for packets only every 50 ms, or acknowledges them at once, and
            // then the acknowledgements wait.
            for at in 0..1000 {
                let (sent, arrival) = (at * MILLISECOND, (at + 10) * MILLISECOND);
                let stamp = path.sent(sent, PACKET as u32);
                path.acknowledged(&stamp, PACKET as u32);
                let answered = arrival.next_multiple_of(50 * MILLISECOND);
                let delay = if late { answered - arrival } else { 0 };
                let ack = Ack {
                    arrival,
                    delay_us: (delay / 1000) as u32,
                    ..Ack::default()
                };
                let now = answered + 10 * MILLISECOND;
                path.look_for_turns(now, [sent; 2], PACKET, &ack);
            }
            assert_eq!(path.waited_at[1].is_none(), late);
        }
    }

    #[test]
    fn a_copy_goes_on_as_fast_as_before_the_pause_where_packets_wait() {
        for waits in [false, true] {
            // Only little arrived during the pause.
            let mut path = crowded(100.0, &[1; 31]);
            let now = SECOND;
            path.waited_at[0] = waits.then_some(now);
            path.phase = Phase::Look {
                since: Some(0),
                shortest: 100 * MILLISECOND,
                rate: 1000.0 * PACKET as f64,
            };
            path.advance(now, &Stamp::default());
            let rate = path.measured_rate() / PACKET as f64;
            assert_eq!(rate, if waits { 1000.0 } else { 100.0 });
        }
    }

    #[test]
    fn a_pause_lasts_as_long_as_a_round_trip_takes_now() {
        // It began when a round trip took three seconds. A little later, it takes 100 ms again.
        for (now, round_trip, over) in [(1, 3, false), (2, 3, false), (3, 3, true), (1, 0, true)] {
            let mut path = crowded(100.0, &[1; 31]);
            path.round_trip = (round_trip * SECOND).max(100 * MILLISECOND);
            path.phase = Phase::Look {
                since: Some(0),
                shortest: 100 * MILLISECOND,
                rate: 0.0,
            };
            path.advance(now * SECOND, &Stamp::default());
            let looks = matches!(path.phase, Phase::Look { .. });
            assert_eq!(looks, !over, "after {now} s, round trip {round_trip} s");
        }
    }

    #[test]
    fn a_rate_from_before_a_long_queue_does_not_count() {
        for (queue, rate) in [(50, 1000.0), (150, 100.0)] {
            let mut path = crowded(100.0, &[1; 31]);
            path.waited_at[0] = Some(SECOND);
            path.trip.add(0, 0);
            for _ in 0..2 {
                path.trip.add(SECOND, queue * MILLISECOND as i64);
                path.trip.begin_round(SECOND);
            }
            path.phase = Phase::Look {
                since: Some(0),
                shortest: 100 * MILLISECOND,
                rate: 1000.0 * PACKET as f64,
            };
            path.advance(SECOND, &Stamp::default());
            assert_eq!(path.measured_rate(), rate * PACKET as f64, "{queue} ms");
        }
    }

    #[test]
    fn a_copy_with_one_packet_in_a_round_trip_sends_another_to_get_faster() {
        for packets in 0..4 {
            let mut path = crowded(10.0, &[]);
            path.inflight = packets * PACKET;
            path.next_send = SECOND + path.min_round_trip;
            path.go_up(SECOND);
            assert_eq!(path.next_send == SECOND, packets < 2, "{packets}");
        }
    }

    #[test]
    fn all_that_comes_at_once_counts_as_a_bunch() {
        let mut bunches = Bunches::default();
        let mut delivered = 1500;
        bunches.add(0, 0, delivered, 1.25e6);
        // As much as the path carries, but all of it every 20 ms.
        for at in 1..5 {
            delivered += 25_000;
            bunches.add(0, at * 20 * MILLISECOND, delivered, 1.25e6);
        }
        assert_eq!(bunches.most(), 25_000.0);
        // Then the path becomes slower, and what it carries comes evenly.
        for at in 0..200 {
            delivered += 500;
            bunches.add(at / 5, (100 + at) * MILLISECOND, delivered, 5e5);
        }
        assert!(bunches.most() < 5000.0, "{}", bunches.most());
    }

    #[test]
    fn the_quickest_trips_count_for_a_moment() {
        let mut trips = ShortestTrip::default();
        let queues = [(0, 10), (150, 90), (300, 90), (450, 90), (600, 90)].map(|(at, trip)| {
            trips.add(at * MILLISECOND, trip * MILLISECOND as i64);
            trips.queue_in_rounds() / MILLISECOND
        });
        assert_eq!(queues, [0, 0, 0, 0, 80]);
        // Nothing arrives for a while, as if the path became much slower.
        trips.add(700 * MILLISECOND, 10 * MILLISECOND as i64);
        trips.add(1200 * MILLISECOND, 500 * MILLISECOND as i64);
        assert_eq!(trips.queue_in_rounds(), 490 * MILLISECOND);
    }

    #[test]
    fn the_quickest_trip_shows_the_queue_where_packets_wait() {
        let mut path = crowded(1000.0, &[]);
        // One came just in time for its turn, and all later ones had to wait.
        for trip in [10, 110, 110, 110, 110, 110, 110, 110, 110] {
            path.trip.add(0, trip * MILLISECOND as i64);
        }
        assert_eq!(path.queue(), 100 * MILLISECOND);
        path.waited_at[0] = Some(0);
        assert_eq!(path.queue(), 0);
    }

    #[test]
    fn a_sender_makes_up_only_for_time_that_it_lost() {
        // So many packets are due every millisecond, so many of those is a round trip, and for
        // so many packets it makes up at once.
        for (rate, round_trip, most) in [(1, 100, 32), (10, 100, 125), (10, 8, 50)] {
            let mut path = crowded(1000.0 * rate as f64, &[]);
            path.min_round_trip = round_trip * MILLISECOND;
            // How many go out at once at this time.
            let burst = |path: &mut Controller, now: Time| {
                let send = || {
                    let turn = path.may_send_now(now * MILLISECOND, true);
                    turn.then(|| path.paced(PACKET, true))
                };
                std::iter::from_fn(send).count()
            };
            let at_first = 2 * rate + 1;
            assert_eq!(burst(&mut path, 1000), at_first);
            assert_eq!(burst(&mut path, 1001), rate);
            // It wakes up late, and then so late that not every queue would have room for that.
            assert_eq!(burst(&mut path, 1004), 3 * rate);
            assert_eq!(burst(&mut path, 1200), most + 1);
            // It has caught up.
            assert!(burst(&mut path, 1201) <= rate);
            // It has no data for some time.
            assert!(!path.may_send_now(1201 * MILLISECOND, false));
            assert_eq!(burst(&mut path, 1300), at_first);
            // It sends the last of it.
            assert!(path.may_send_now(1301 * MILLISECOND, true));
            path.paced(PACKET, false);
            assert_eq!(burst(&mut path, 1350), at_first);
            // It has to wait for an acknowledgement.
            assert!(path.may_send_now(1351 * MILLISECOND, true));
            let size = path.cap() as u32;
            let stamp = path.sent(1351 * MILLISECOND, size);
            path.paced(PACKET, true);
            path.acknowledged(&stamp, size);
            assert_eq!(burst(&mut path, 1400), at_first);
        }
    }

    #[test]
    fn a_crowd_is_not_taken_for_a_limiter() {
        for others_until in [0, 64] {
            let mut path = crowded(1000.0, &[1; 31]);
            path.queueing.others_until = others_until;
            // Bursts show that the path carries much more, but half of what goes
            // out faster is lost, and right now nothing queues.
            path.go_up(SECOND);
            (path.up_tally.delivered, path.up_tally.lost) = (100 * PACKET, 100 * PACKET);
            path.judge_up(2 * SECOND);
            assert_eq!(path.is_held_back(), others_until == 0);
        }
    }

    #[test]
    fn what_was_known_of_others_does_not_outlast_an_outage() {
        let mut path = crowded(1000.0, &[]);
        path.queueing.rates.push_back((1, 1e6));
        assert!(path.holds_on());
        path.recover(SECOND);
        path.queueing.usual = 1.0;
        assert!(!path.holds_on() && path.queueing.rates.is_empty());
    }

    #[test]
    fn nothing_queues_while_nothing_is_sent() {
        let mut path = crowded(1000.0, &[]);
        let mut exchange = |sent: Time, trip: Time| {
            let stamp = path.sent(sent, 1500);
            path.acknowledged(&stamp, 1500);
            let ack = Ack {
                arrival: sent + trip,
                ..Ack::default()
            };
            path.heard(sent + 2 * trip, sent, 2 * trip, &ack);
            path.settle(sent + 2 * trip);
        };
        exchange(0, 50 * MILLISECOND);
        for number in 1..15 {
            exchange(number * SECOND / 2, 80 * MILLISECOND);
        }
        // They did in a third of the time.
        let usual = path.queueing.usual;
        assert!((0.2..0.5).contains(&usual), "{usual}");
    }

    #[test]
    fn others_show_when_less_of_ours_arrives_although_packets_queue() {
        let round = 100 * MILLISECOND;
        // For how much of each round packets queue, and how many of ours arrive.
        let show = |rounds: &[(Time, u64)]| {
            let mut queueing = Queueing::default();
            for (number, (time, packets)) in rounds.iter().enumerate() {
                let began = number as Time * round;
                queueing.goes_on(began, false);
                queueing.goes_on(began + time, true);
                queueing.end_round(number as u64, round, packets * PACKET);
            }
            queueing.others_until > 0
        };
        // Alone, a copy gets all that passes, whatever it sends.
        assert!(!show(&[
            (round, 100),
            (round, 90),
            (round, 95),
            (round, 100)
        ]));
        // One such round can have another reason.
        assert!(!show(&[(round, 100), (round, 50), (round, 100)]));
        assert!(show(&[(round, 100), (round, 50), (round, 60)]));
        // Of a few packets, half may arrive only just after a round.
        assert!(!show(&[(round, 10), (round, 5), (round, 6)]));
        // Without a queue less arrives because less was sent.
        assert!(!show(&[(round, 100), (round / 2, 50), (0, 60)]));
        // After a long time the path may carry less.
        let mut rounds = vec![(round, 100)];
        rounds.extend([(0, 50); OTHERS_ROUNDS as usize]);
        rounds.extend([(round, 50); 3]);
        assert!(!show(&rounds));
    }

    #[test]
    fn one_silent_connection_is_no_outage() {
        let mut path = Controller::new(0, Some(100 * MILLISECOND), None);
        // Others are answered all the time.
        for number in 1..20 {
            let now = number * 50 * MILLISECOND;
            let sent = path.sent(now - 40 * MILLISECOND, 1500);
            path.acknowledged(&sent, 1500);
            path.heard(now, sent.at, 40 * MILLISECOND, &Ack::default());
            path.unanswered(now);
            assert!(!path.outage);
        }
        // Then nobody is.
        path.unanswered(3 * SECOND);
        assert!(path.outage);
    }
}
