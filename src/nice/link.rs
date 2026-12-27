//! Timing feedback on one committed data link. The command machine can
//! be far from both ends of a link. Instead, mark an occasional data
//! frame and have the peer report when it arrived, over the same duplex
//! stream. A marker acknowledges all preceding bytes in order. Forwarders
//! consume these messages and measure the next link independently.
//!
//! The framing is inside the authenticated link, outside any end-to-end
//! encryption. Replies share the sending budget with data. A reader must
//! never wait to write a reply: both directions can be full at once.

use super::pacer::{Look, Pacer, Time, LEAST, START, UNANSWERED};
use crate::{bwlimit::transport::Budget, server::interfaces::DataPort, tcp_records::RECORD_MAX};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;

// A nonempty frame starts with its length and an optional request for
// the time. Zero introduces an answer, in microseconds on the peer's clock.
const ASK: u32 = 1 << 31;
const HEADER: usize = 4;
const REPLY: usize = HEADER + 8;

/// At or below the pacer's floor the link's hard cap always wins.
pub(crate) fn can_slow(limit: u64) -> bool {
    limit == 0 || limit > LEAST as u64
}

struct Samples {
    pacer: Pacer,
    port: DataPort,
    asked: VecDeque<(Time, u64)>,
    next: Time,
    arrived: u64,
}

struct Link {
    began: Instant,
    budget: Budget,
    samples: Mutex<Samples>,
}

impl Link {
    fn now(&self) -> Time {
        self.began.elapsed().as_micros() as Time
    }

    fn wait(&self, bytes: usize) -> io::Result<usize> {
        self.budget
            .wait(bytes, crate::process::signals::operation_is_cancelled)
    }

    fn ask(&self, sent: u64) -> bool {
        let mut samples = self.samples.lock().unwrap();
        let now = self.now();
        if now < samples.next {
            return false;
        }
        samples.next = now + samples.pacer.interval();
        let arrived = samples.arrived;
        if let Some(&(left, _)) = samples.asked.front() {
            if let Some(rate) = samples.pacer.unanswered(now, now - left, arrived) {
                self.budget.follow_link(rate);
            }
        }
        if samples.asked.len() == UNANSWERED {
            return false;
        }
        samples.asked.push_back((now, sent));
        true
    }

    fn answer(&self, at: Time) -> io::Result<()> {
        let mut samples = self.samples.lock().unwrap();
        let now = self.now();
        let (left, arrived) = samples
            .asked
            .pop_front()
            .ok_or(io::ErrorKind::InvalidData)?;
        // Keep differences of the two clocks in the signed range.
        if at > i64::MAX as u64 / 2 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        samples.arrived = arrived;
        let port = samples.port.read(&self.budget);
        samples.pacer.port_shows(port.map(|(sent, speed)| {
            (
                speed,
                Look {
                    at: now,
                    sent,
                    arrived_at: at,
                    arrived,
                },
            )
        }));
        let (there, back) = (at as i64 - left as i64, now as i64 - at as i64);
        if let Some(rate) = samples
            .pacer
            .answered(now, at, there, back, arrived, arrived)
        {
            self.budget.follow_link(rate);
        }
        Ok(())
    }
}

struct Reader<R> {
    inner: R,
    link: Arc<Link>,
    reply: mpsc::SyncSender<Time>,
    remaining: usize,
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            let mut header = [0; HEADER];
            self.inner.read_exact(&mut header)?;
            let header = u32::from_le_bytes(header);
            if header == 0 {
                let mut time = [0; 8];
                self.inner.read_exact(&mut time)?;
                self.link.answer(Time::from_le_bytes(time))?;
                continue;
            }
            let length = (header & !ASK) as usize;
            if !(1..=RECORD_MAX - HEADER).contains(&length) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if header & ASK != 0 {
                self.reply
                    .try_send(self.link.now())
                    .map_err(|error| match error {
                        mpsc::TrySendError::Full(_) => io::ErrorKind::InvalidData,
                        mpsc::TrySendError::Disconnected(_) => io::ErrorKind::BrokenPipe,
                    })?;
            }
            self.remaining = length;
        }
        let count = self.remaining.min(data.len());
        let n = self.inner.read(&mut data[..count])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= n;
        Ok(n)
    }
}

struct Writer<W> {
    output: Arc<Mutex<Option<W>>>,
    link: Arc<Link>,
    sent: u64,
    overhead: usize,
}

// Serialize whole frames, and never write again after a partial frame.
fn send<W: Write>(output: &Mutex<Option<W>>, header: u32, body: &[u8]) -> io::Result<()> {
    let mut slot = output.lock().unwrap();
    let writer = slot.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
    let result = writer
        .write_all(&header.to_le_bytes())
        .and_then(|_| writer.write_all(body))
        .and_then(|_| writer.flush());
    if result.is_err() {
        slot.take();
    }
    result
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let bytes = self
            .link
            .wait(data.len().min(RECORD_MAX - HEADER - self.overhead) + HEADER + self.overhead)?;
        // can_slow guarantees even the smallest budget chunk fits a header.
        let n = bytes - HEADER - self.overhead;
        let mark = if self.link.ask(self.sent) { ASK } else { 0 };
        send(&self.output, mark | n as u32, &data[..n])?;
        self.sent += bytes as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Every frame is flushed as soon as its turn comes.
        Ok(())
    }
}

pub(crate) fn pace<R: Read, W: Write + Send + 'static>(
    input: R,
    output: W,
    nice: u8,
    limit: u64,
    peer: Option<IpAddr>,
    transport_header: usize,
) -> io::Result<(impl Read, impl Write)> {
    if !(1..=100).contains(&nice) || !can_slow(limit) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // send() makes two writes, one each for the header and body.
    let overhead = transport_header * 2;
    let limit = (limit > 0).then_some(limit);
    let budget = Budget::new(limit.unwrap_or(u64::MAX));
    budget.start_gently();
    budget.follow_link(START);
    budget.sends_to(peer);
    let samples = Samples {
        pacer: Pacer::new(nice, limit),
        port: DataPort::default(),
        asked: VecDeque::new(),
        next: 0,
        arrived: 0,
    };
    let link = Arc::new(Link {
        began: Instant::now(),
        budget,
        samples: Mutex::new(samples),
    });
    let output = Arc::new(Mutex::new(Some(output)));
    let (reply, replies) = mpsc::sync_channel::<Time>(UNANSWERED);
    let writer = Arc::downgrade(&output);
    let sender = link.clone();
    std::thread::Builder::new()
        .name("data-reply".into())
        .spawn(move || {
            for at in replies {
                let Some(output) = writer.upgrade() else {
                    break;
                };
                if sender.wait(REPLY + overhead).is_err()
                    || send(&output, 0, &at.to_le_bytes()).is_err()
                {
                    break;
                }
            }
        })?;
    Ok((
        Reader {
            inner: input,
            link: link.clone(),
            reply,
            remaining: 0,
        },
        Writer {
            output,
            link,
            sent: 0,
            overhead,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::net::UnixStream, time::Duration};

    #[test]
    fn a_hard_limit_below_the_floor_already_goes_as_slowly_as_nice_can() {
        assert!(!can_slow(1024));
        assert!(!can_slow(64 * 1024));
        assert!(can_slow(65 * 1024));
        assert!(can_slow(0));
    }

    #[test]
    fn both_ends_can_send_while_their_replies_wait() {
        let (left, right) = UnixStream::pair().unwrap();
        let connect = |socket: UnixStream| {
            let timeout = Some(Duration::from_secs(10));
            socket.set_read_timeout(timeout).unwrap();
            socket.set_write_timeout(timeout).unwrap();
            pace(socket.try_clone().unwrap(), socket, 100, 0, None, 0).unwrap()
        };
        let (mut from_right, mut to_right) = connect(left);
        let (mut from_left, mut to_left) = connect(right);
        let a = vec![1; 1 << 20];
        let b = vec![2; 1 << 20];
        let mut received_a = vec![0; a.len()];
        let mut received_b = vec![0; b.len()];
        std::thread::scope(|scope| {
            scope.spawn(|| to_right.write_all(&a).unwrap());
            scope.spawn(|| to_left.write_all(&b).unwrap());
            scope.spawn(|| from_right.read_exact(&mut received_b).unwrap());
            from_left.read_exact(&mut received_a).unwrap();
        });
        assert!(received_a == a && received_b == b);
    }

    #[test]
    fn bad_link_frames_cannot_be_read_as_payload() {
        use io::ErrorKind::{InvalidData, UnexpectedEof};
        for (frame, expected) in [
            (vec![0; REPLY], InvalidData),             // unasked answer
            (ASK.to_le_bytes().to_vec(), InvalidData), // empty request
            ((RECORD_MAX as u32).to_le_bytes().to_vec(), InvalidData),
            (vec![0; REPLY - 1], UnexpectedEof),
            (vec![2, 0, 0, 0, 1], UnexpectedEof),
        ] {
            let (mut input, _output) = pace(frame.as_slice(), io::sink(), 100, 0, None, 0).unwrap();
            let error = input.read_exact(&mut [0; 2]).unwrap_err();
            assert_eq!(error.kind(), expected);
        }
    }
}
