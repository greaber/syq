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
const UDP_WON: u32 = u32::MAX - 4;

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

    pub fn probe_cost(self) -> Duration {
        Duration::from_secs_f64(PROBE.len() as f64 / self.ceiling as f64)
    }

    // Use the same data-sized greeting for a live trial and a remembered
    // TCP winner. Only the file direction needs to send a large record.
    pub fn greet(self, pipe: &mut Pipe) -> Result<()> {
        if !self.sending {
            return pipe.hello();
        }
        // Pay for the probe at the slowest configured rate before sending
        // it. The application budget still covers every byte of file data.
        if self.ceiling != u64::MAX {
            let cost = self.probe_cost();
            let start = Instant::now();
            while start.elapsed() < cost {
                anyhow::ensure!(
                    !crate::process::signals::operation_is_cancelled(),
                    "cancelled"
                );
                syq_proto::pause(
                    cost.saturating_sub(start.elapsed())
                        .min(Duration::from_millis(100)),
                );
            }
        }
        pipe.output.write_all(&PROBE)?;
        pipe.output.flush()?;
        Ok(())
    }

    pub fn verify(self, pipe: &mut Pipe) -> Result<()> {
        if self.sending {
            return pipe.check();
        }
        let mut probe = [0; PROBE.len()];
        pipe.input.read_exact(&mut probe)?;
        anyhow::ensure!(probe == PROBE, "bad comparison probe");
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_REMEMBERED_TCP_FAILS").is_some() {
            anyhow::bail!("injected data-sized TCP greeting failure");
        }
        Ok(())
    }

    pub fn reverse(self) -> Self {
        Self {
            sending: !self.sending,
            ..self
        }
    }
}

#[derive(Default)]
pub(super) struct History {
    pub tcp: SlowUdp,
    pub udp: SlowUdp,
}

impl History {
    pub fn new(socket: &TcpStream, policy: Policy) -> Self {
        Self {
            tcp: SlowUdp::path(socket, &policy.id, "tcp"),
            udp: SlowUdp::path(socket, &policy.id, "udp"),
        }
    }
}

// Exercise a data-sized TCP segment before entrusting any file bytes
// to the probe. Small greetings can cross a path with a broken MTU.
const PROBE: [u8; 12 << 10] = [0; 12 << 10];

pub(super) struct Spare {
    tcp: Pipe,
    policy: Policy,
    // The dialler looks up the same choice at setup on the next copy.
    history: Option<History>,
}

impl Spare {
    pub fn open(
        socket: TcpStream,
        key: Key,
        policy: Policy,
        history: Option<History>,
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

    pub fn attach(self, mut pipe: Pipe) -> Pipe {
        // A stopped helper must wake pumps blocked on either connection.
        pipe.lifetime.socket = self.tcp.lifetime.socket.clone();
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
                previous: 0,
                #[cfg(debug_assertions)]
                forced: std::env::var("SYQ_TEST_UDP_HELD_BACK").ok(),
            });
        } else {
            pipe.input = Box::new(Receiver {
                udp: pipe.input,
                spare: self,
                phase: Phase::Udp,
                left: 0,
                ready: false,
            });
        }
        pipe
    }

    // Authenticate the setup greeting, then ask for a fresh reply. The
    // probe may have gone away while idle. Keep sending on UDP while ASK
    // drains behind queued data, even if this takes longer than the TCP
    // read deadline. Never switch on an old greeting.
    fn ask(&mut self) -> Result<()> {
        self.tcp.timeout(Some(Duration::from_secs(2)))?;
        self.tcp.check()?;
        self.policy.greet(&mut self.tcp)?;
        self.socket().set_nonblocking(true)?;
        Ok(())
    }

    fn socket(&self) -> &TcpStream {
        self.tcp.lifetime.socket.as_deref().expect("TCP probe")
    }

    fn answered(&mut self) -> Result<bool> {
        match self.socket().peek(&mut [0]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            result => {
                result?;
            }
        }
        self.socket().set_nonblocking(false)?;
        self.tcp.check()?;
        self.tcp.timeout(None)?;
        Ok(true)
    }

    fn answer(&mut self) -> Result<()> {
        self.tcp.timeout(Some(Duration::from_secs(2)))?;
        self.tcp.check()?;
        self.policy.verify(&mut self.tcp)?;
        self.tcp.hello()?;
        self.tcp.timeout(None)
    }

    fn remember(&self, tcp: bool) {
        if let Some(history) = &self.history {
            let winner = if tcp { &history.tcp } else { &history.udp };
            winner.remember();
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Udp,
    Asking(f64),
    Trying(f64, Duration),
    Tcp,
    Back,
}

impl Phase {
    fn tcp(self) -> bool {
        matches!(self, Self::Trying(..) | Self::Tcp)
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
    previous: u64,
    #[cfg(debug_assertions)]
    forced: Option<String>,
}

fn as_io(error: anyhow::Error) -> io::Error {
    error
        .downcast::<io::Error>()
        .unwrap_or_else(io::Error::other)
}

fn marker(out: &mut Output, word: u32) -> io::Result<()> {
    out.write_all(&word.to_le_bytes())?;
    out.flush()
}

// A low rate alone may just be the user's limit. Require room for a
// meaningful speedup and actual backpressure inside the UDP writer.
fn worth_trying(held: bool, blocked: Duration, elapsed: Duration, rate: f64, ceiling: u64) -> bool {
    held && blocked >= elapsed / 3 && rate > 0. && rate * 1.2 < ceiling as f64
}

fn verdict(udp: f64, bytes: u64, writing: Duration, blocked: Duration, total: Duration) -> u32 {
    if bytes < 65536 {
        return CHANGE;
    }
    // The final drain counts towards delivery time. No writes can block
    // during the drain, so judge writer backpressure only while sending.
    let tcp = bytes as f64 / total.as_secs_f64();
    if tcp > udp * 1.2 {
        KEEP
    } else if blocked >= writing / 3 && tcp * 1.2 < udp {
        UDP_WON
    } else {
        CHANGE
    }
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
                let (held, current) = self.stream.take_link_sample();
                let before = std::mem::replace(&mut self.previous, current);
                let blocked = std::mem::take(&mut self.blocked);
                self.bytes = 0;
                self.since = Instant::now();
                let delivered = current.saturating_sub(before);
                let rate = delivered as f64 / elapsed.as_secs_f64();
                if test.is_none() && !worth_trying(held, blocked, elapsed, rate, policy.ceiling) {
                    return Ok(());
                }
                if self.spare.ask().is_err() {
                    self.phase = Phase::Back;
                    return Ok(());
                }
                marker(&mut self.udp, ASK)?;
                self.phase = Phase::Asking(rate);
            }
            Phase::Asking(rate) => {
                // A vanished spare must not make every subsequent write
                // poll a dead socket. Data continues on UDP in the meantime.
                if elapsed > Duration::from_secs(120) {
                    self.phase = Phase::Back;
                    return Ok(());
                }
                match self.spare.answered() {
                    Ok(false) => return Ok(()),
                    Err(_) => {
                        self.phase = Phase::Back;
                        return Ok(());
                    }
                    Ok(true) => {}
                }
                if !policy.quiet {
                    crate::output::diagnostic!(
                        "syq: data link {}: trying encrypted TCP because UDP looks slow",
                        policy.number
                    );
                }
                marker(&mut self.udp, CHANGE)?;
                // Drain the *old* link before starting the TCP clock.
                // At a low UDP rate, even its last 256 KiB may take longer
                // than the entire trial. CHANGE commits the switch.
                self.spare.tcp.check().map_err(as_io)?;
                let rtt = Duration::from_nanos(self.stream.report().shortest_round_trip);
                // Give TCP time to ramp up, but avoid a minute-long sample
                // on a high-latency path when TCP proves slower.
                let trial = (rtt * 100).clamp(Duration::from_secs(3), Duration::from_secs(8));
                self.phase = Phase::Trying(rate, trial);
                self.blocked = Duration::ZERO;
                self.since = Instant::now();
                self.bytes = 0;
            }
            Phase::Trying(udp, trial) => {
                // Even bytes accepted by the kernel fall far short. Stop
                // early rather than spending the full sample on a bad path.
                let behind = elapsed >= (trial / 2).max(Duration::from_secs(2))
                    && (self.bytes as f64) < udp * elapsed.as_secs_f64() / 2.;
                if elapsed < trial && !behind && (test.is_none() || self.bytes < 65536) {
                    return Ok(());
                }
                // Include draining the socket in the sample. In particular
                // a fast write to a large send buffer proves nothing.
                marker(&mut self.spare.tcp.output, MEASURE)?;
                self.spare.tcp.check().map_err(as_io)?;
                let result = match test {
                    Some("tcp") => KEEP,
                    Some(_) => UDP_WON,
                    None => verdict(udp, self.bytes, elapsed, self.blocked, self.since.elapsed()),
                };
                marker(&mut self.spare.tcp.output, result)?;
                if result != CHANGE {
                    self.spare.remember(result == KEEP);
                }
                if !policy.quiet {
                    let what = if result == KEEP {
                        "keeping encrypted TCP because it was faster"
                    } else {
                        "returning to UDP because TCP wasn't clearly faster"
                    };
                    crate::output::diagnostic!("syq: data link {}: {what}", policy.number);
                }
                self.phase = if result == KEEP {
                    Phase::Tcp
                } else {
                    Phase::Back
                };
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
        if !matches!(self.phase, Phase::Back | Phase::Tcp) {
            self.compare()?;
        }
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
    ready: bool,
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
                (Phase::Udp, ASK) if !self.ready => {
                    self.ready = self.spare.answer().is_ok();
                    if !self.ready {
                        self.phase = Phase::Back;
                    }
                }
                (Phase::Udp, CHANGE) if self.ready => {
                    self.spare.tcp.hello().map_err(as_io)?;
                    self.phase = Phase::Trying(0.0, Duration::ZERO)
                }
                (Phase::Trying(..), MEASURE) => self.spare.tcp.hello().map_err(as_io)?,
                (Phase::Trying(..), KEEP) => {
                    self.spare.remember(true);
                    self.phase = Phase::Tcp;
                }
                (Phase::Trying(..), CHANGE) => self.phase = Phase::Back,
                (Phase::Trying(..), UDP_WON) => {
                    self.spare.remember(false);
                    self.phase = Phase::Back;
                }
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
    fn a_slow_control_marker_does_not_consume_the_tcp_read_deadline() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let policy = Policy {
            id: [0; 32],
            number: 1,
            sending: true,
            ceiling: u64::MAX,
            quiet: true,
        };
        let key = Key::fresh();
        let mut sender =
            Spare::open(socket, key.clone(), policy, Some(History::default())).unwrap();
        let mut receiver = Spare::open(peer, key, policy.reverse(), None).unwrap();
        sender.ask().unwrap();
        // The probe's old greeting cannot authorize a switch. UDP can
        // still make progress while the receiver works through its backlog.
        assert!(!sender.answered().unwrap());
        receiver.answer().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while !sender.answered().unwrap() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn sparse_or_idle_tcp_trials_leave_no_preference() {
        let span = Duration::from_secs(8);
        let decide = |bytes, blocked| verdict(100_000., bytes, span, blocked, span);
        assert_eq!(decide(32_768, span), CHANGE);
        assert_eq!(decide(200_000, Duration::ZERO), CHANGE);
        assert_eq!(decide(750_000, span), CHANGE);
        assert_eq!(decide(200_000, span), UDP_WON);
        assert_eq!(decide(1_000_000, span), KEEP);
    }

    #[test]
    fn a_slow_tcp_drain_counts_towards_rate_without_hiding_a_busy_writer() {
        let writing = Duration::from_secs(2);
        let total = Duration::from_secs(8);
        // Accepted at 150 kB/s, delivered at 37.5 kB/s.
        let decide = |blocked| verdict(100_000., 300_000, writing, blocked, total);
        assert_eq!(decide(writing), UDP_WON);
        assert_eq!(decide(Duration::ZERO), CHANGE);
    }

    #[test]
    fn only_a_busy_udp_sender_well_below_its_limit_tries_tcp() {
        let span = Duration::from_secs(3);
        let sample =
            |held, busy, rate, cap| worth_trying(held, Duration::from_secs(busy), span, rate, cap);
        // A cap, slow source, or time spent waiting on the next link.
        assert!(!sample(true, 3, 900_000., 1_000_000));
        assert!(!sample(true, 0, 100_000., 1_000_000));
        assert!(!sample(false, 3, 100_000., 1_000_000));
        assert!(sample(true, 2, 100_000., u64::MAX));
        assert!(sample(true, 2, 100_000., 1_000_000));
    }
}
