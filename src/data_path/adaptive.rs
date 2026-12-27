//! An explicit link carries a single ordered stream, including requests that
//! can't be replayed. Change the file direction only at a marker in the old
//! stream. The other direction stays on UDP. The unused half of the encrypted
//! TCP connection carries replies to the comparison, never application data.
use super::pipe::{Input, Key, Output, Pipe};
use crate::{cli::Args, conn::SlowUdp, tcp_records::RECORD_MAX};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use syq_proto::udp;

// Otherwise a header is a nonzero length, at most RECORD_MAX.
const ASK: u32 = u32::MAX;
const CHANGE: u32 = u32::MAX - 1;
const MEASURE: u32 = u32::MAX - 2;
const KEEP: u32 = u32::MAX - 3;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Policy {
    pub id: [u8; 32],
    pub number: usize,
    pub quiet: bool,
    sending: bool,
    ceiling: u64,
}

impl Policy {
    pub fn new(args: &Args, number: usize, sending: bool, a: String, b: String) -> Self {
        // The labels needn't be disclosed to a helper. Distinguish aliases
        // sharing an address, and establish direction before any reverse dial.
        let (from, to) = if sending { (a, b) } else { (b, a) };
        let id = Sha256::digest(format!("{from:?} {to:?} {}", args.tcp_ports)).into();
        let ceiling = args
            .route
            .path
            .iter()
            .flat_map(|p| &p.links)
            .map(|link| link.bwlimit)
            .chain([args.transfer.bwlimit_bytes])
            .filter(|&rate| rate > 0)
            .min()
            .unwrap_or(u64::MAX);
        Self {
            id,
            number,
            sending,
            ceiling,
            quiet: args.quiet,
        }
    }

    pub fn reverse(self) -> Self {
        Self {
            sending: !self.sending,
            ..self
        }
    }
}

pub(super) struct Spare {
    tcp: Pipe,
    policy: Policy,
    // The dialler looks up the same choice at setup on the next copy.
    history: Option<SlowUdp>,
}

impl Spare {
    pub fn open(
        socket: TcpStream,
        key: Key,
        policy: Policy,
        history: Option<SlowUdp>,
    ) -> Result<Self> {
        crate::conn::keep_little_unsent(&socket);
        let mut tcp = Pipe::tcp(socket, None, key, history.is_some())?;
        tcp.timeout(Some(Duration::from_secs(2)))?;
        tcp.hello()?;
        Ok(Self {
            tcp,
            policy,
            history,
        })
    }

    pub fn attach(self, mut pipe: Pipe) -> Result<Pipe> {
        // A stopped helper must wake pumps blocked on either connection.
        pipe.lifetime
            .sockets
            .push(self.tcp.lifetime.sockets[0].try_clone()?);
        if self.policy.sending {
            pipe.header = 4;
            let stream = pipe.udp_stream().clone();
            pipe.output = Box::new(Sender {
                udp: pipe.output,
                spare: self,
                stream,
                phase: Phase::Udp,
                since: Instant::now(),
                bytes: 0,
                blocked: Duration::ZERO,
                previous: udp::Counters::default(),
                #[cfg(debug_assertions)]
                forced: std::env::var("SYQ_TEST_UDP_HELD_BACK").ok(),
            });
        } else {
            pipe.input = Box::new(Receiver {
                udp: pipe.input,
                spare: self,
                phase: Phase::Udp,
                left: 0,
            });
        }
        Ok(pipe)
    }

    // Both endpoints sent greetings at setup. Authenticate them and also
    // require a fresh exchange: an idle probe can have gone away meanwhile.
    // Until CHANGE is sent, either endpoint can continue on UDP alone.
    fn ready(&mut self, sending: bool) -> bool {
        let mut check = || -> Result<()> {
            self.tcp.timeout(Some(Duration::from_secs(2)))?;
            if sending {
                self.tcp.hello()?;
            }
            self.tcp.check()?;
            self.tcp.check()?;
            if !sending {
                self.tcp.hello()?;
            }
            self.tcp.timeout(None)
        };
        check().is_ok()
    }

    fn remember(&self) {
        if let Some(history) = &self.history {
            history.remember();
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Udp,
    Trying(f64),
    Tcp,
    Back,
}

impl Phase {
    fn tcp(self) -> bool {
        matches!(self, Self::Trying(_) | Self::Tcp)
    }
}

struct Sender {
    udp: Output,
    spare: Spare,
    stream: udp::Stream,
    phase: Phase,
    since: Instant,
    bytes: u64,
    blocked: Duration,
    previous: udp::Counters,
    #[cfg(debug_assertions)]
    forced: Option<String>,
}

fn marker(out: &mut Output, word: u32) -> io::Result<()> {
    out.write_all(&word.to_le_bytes())?;
    out.flush()
}

// Even on a policed path, a slow rate alone may just be the user's
// limit. On capped copies UDP sends no speculative repeats, so heavy
// retransmission far below that limit is another reason to try TCP.
fn worth_trying(
    held: bool,
    blocked: Duration,
    elapsed: Duration,
    rate: f64,
    ceiling: u64,
    sent: u64,
    resent: u64,
) -> bool {
    let capped_loss =
        ceiling != u64::MAX && rate * 3.0 < ceiling as f64 && sent >= 65536 && resent >= sent / 50;
    (held || capped_loss) && blocked >= elapsed / 3 && rate > 0. && rate * 1.2 < ceiling as f64
}

impl Sender {
    fn out(&mut self) -> &mut Output {
        if self.phase.tcp() {
            &mut self.spare.tcp.output
        } else {
            &mut self.udp
        }
    }

    fn compare(&mut self) -> io::Result<()> {
        let policy = self.spare.policy;
        let elapsed = self.since.elapsed();
        #[cfg(debug_assertions)]
        let test = self.forced.as_deref();
        #[cfg(not(debug_assertions))]
        let test: Option<&str> = None;
        match self.phase {
            Phase::Udp => {
                if test.is_none() && elapsed < Duration::from_secs(3) || self.bytes < 65536 {
                    return Ok(());
                }
                // Take a fresh sample after an idle spell. Count time
                // blocked *inside* the UDP writer, excluding the pacer,
                // upstream stalls and time spent waiting for disk I/O.
                let current = self.stream.report().counters;
                let before = std::mem::replace(&mut self.previous, current);
                let blocked = std::mem::take(&mut self.blocked);
                let held = self.stream.take_held_back();
                self.bytes = 0;
                self.since = Instant::now();
                let delivered = current.bytes_delivered - before.bytes_delivered;
                let rate = delivered as f64 / elapsed.as_secs_f64();
                if test.is_none()
                    && !worth_trying(
                        held,
                        blocked,
                        elapsed,
                        rate,
                        policy.ceiling,
                        current.bytes_sent - before.bytes_sent,
                        current.bytes_resent - before.bytes_resent,
                    )
                {
                    return Ok(());
                }
                marker(&mut self.udp, ASK)?;
                if !self.spare.ready(true) {
                    self.phase = Phase::Back;
                    return Ok(());
                }
                if !policy.quiet {
                    crate::output::diagnostic!(
                        "syq: data link {}: trying encrypted TCP because UDP looks slow",
                        policy.number
                    );
                }
                marker(&mut self.udp, CHANGE)?;
                self.phase = Phase::Trying(rate);
                self.since = Instant::now();
                self.bytes = 0;
            }
            Phase::Trying(udp) => {
                let rtt = Duration::from_nanos(self.stream.report().shortest_round_trip);
                if test.is_none() && elapsed < (rtt * 100).max(Duration::from_secs(3))
                    || self.bytes < 65536
                {
                    return Ok(());
                }
                // Include draining the socket in the sample. In particular
                // a fast write to a large send buffer proves nothing.
                marker(&mut self.spare.tcp.output, MEASURE)?;
                self.spare.tcp.check().map_err(io::Error::other)?;
                let rate = self.bytes as f64 / self.since.elapsed().as_secs_f64();
                if test.map_or(rate > udp * 1.2, |faster| faster == "tcp") {
                    marker(&mut self.spare.tcp.output, KEEP)?;
                    self.spare.remember();
                    if !policy.quiet {
                        crate::output::diagnostic!(
                            "syq: data link {}: keeping encrypted TCP because it was faster",
                            policy.number
                        );
                    }
                    self.phase = Phase::Tcp;
                } else {
                    if !policy.quiet {
                        crate::output::diagnostic!(
                            "syq: data link {}: returning to UDP because TCP wasn't faster",
                            policy.number
                        );
                    }
                    marker(&mut self.spare.tcp.output, CHANGE)?;
                    self.phase = Phase::Back;
                }
            }
            Phase::Tcp | Phase::Back => {}
        }
        Ok(())
    }
}

impl Write for Sender {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.compare()?;
        let n = data.len().min(RECORD_MAX - 4);
        let started = Instant::now();
        let output = self.out();
        output.write_all(&(n as u32).to_le_bytes())?;
        output.write_all(&data[..n])?;
        self.blocked += started.elapsed();
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        let started = Instant::now();
        self.out().flush()?;
        self.blocked += started.elapsed();
        Ok(())
    }
}

struct Receiver {
    udp: Input,
    spare: Spare,
    phase: Phase,
    left: usize,
}

impl Receiver {
    fn input(&mut self) -> &mut Input {
        if self.phase.tcp() {
            &mut self.spare.tcp.input
        } else {
            &mut self.udp
        }
    }
}

impl Read for Receiver {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        while self.left == 0 {
            let mut word = [0; 4];
            self.input().read_exact(&mut word)?;
            match (self.phase, u32::from_le_bytes(word)) {
                (Phase::Udp, ASK) => {
                    if !self.spare.ready(false) {
                        self.phase = Phase::Back;
                    }
                }
                (Phase::Udp, CHANGE) => self.phase = Phase::Trying(0.0),
                (Phase::Trying(_), MEASURE) => self.spare.tcp.hello().map_err(io::Error::other)?,
                (Phase::Trying(_), KEEP) => {
                    self.spare.remember();
                    self.phase = Phase::Tcp;
                }
                (Phase::Trying(_), CHANGE) => self.phase = Phase::Back,
                (_, n) if (1..=RECORD_MAX).contains(&(n as usize)) => self.left = n as usize,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad data link frame",
                    ))
                }
            }
        }
        let count = self.left.min(data.len());
        let read = self.input().read(&mut data[..count])?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= read;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_busy_udp_sender_well_below_its_limit_tries_tcp() {
        let span = Duration::from_secs(3);
        let sample = |held, busy, rate, cap, retransmissions| {
            worth_trying(
                held,
                Duration::from_secs(busy),
                span,
                rate,
                cap,
                100_000,
                retransmissions,
            )
        };
        // A cap, slow source, or time spent waiting on the next link.
        assert!(!sample(true, 3, 900_000., 1_000_000, 10_000));
        assert!(!sample(true, 0, 100_000., 1_000_000, 10_000));
        assert!(!sample(false, 3, 100_000., 1_000_000, 0));
        // With no cap, eager repeats can outnumber actual losses.
        assert!(!sample(false, 3, 100_000., u64::MAX, 10_000));
        assert!(sample(true, 2, 100_000., u64::MAX, 0));
        assert!(sample(false, 2, 100_000., 1_000_000, 5_000));
    }
}
