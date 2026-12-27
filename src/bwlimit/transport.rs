//! Sender-side byte pacing, independent of file and request boundaries.
use crate::server::interfaces;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
#[path = "shared.rs"]
mod shared;
use std::time::{Duration, Instant};

// At high rates leave a complete encrypted TCP record in one socket write.
// At low rates the rate/100 bound still limits a write to about 10 ms of data.
const MAX_CHUNK: u64 = 1024 * 1024;
const CANCEL_INTERVAL: Duration = Duration::from_millis(25);

/// What part of a second's bytes may go out at once.
const PARTS: u64 = 100;
/// The same for a rate that follows how much a line carries (`crate::nice`), but at
/// least two packets. More at once would queue there and look as if others sent as well.
const SMALL_PARTS: u64 = 400;
const TWO_PACKETS: u64 = 2800;
/// Timers can be late, by tens of milliseconds where a computer is busy or shared. Who sends so
/// little at once has to make up for that to keep up. But it may also have been stopped, so no
/// more than this counts, and only for so long.
pub(crate) const MOST_LATE: Duration = Duration::from_millis(100);
/// How long to wait for somebody who sets such a rate, and how long it counts then. Whoever
/// sets it can be gone, or not get through any more.
const WAITS: Duration = Duration::from_secs(3);
const COUNTS: Duration = Duration::from_secs(10);

/// How long it counts, or how long a test wants that to be.
pub(crate) fn counts() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = std::env::var("SYQ_TEST_RATE_COUNTS_MS")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return Duration::from_millis(milliseconds);
    }
    COUNTS
}

/// While somebody sets the rate, not much more time than this is reserved ahead. It could be
/// much higher before that is over. Senders that wait for that do not take turns, so it has
/// to be enough for many of them at a low rate.
const MOST_AHEAD: Duration = Duration::from_secs(1);

/// One budget for all sending connections in a copy. Idle credit is bounded,
/// so a long scan does not buy an unbounded burst when payload starts.
pub(crate) struct Budget(Holder);

/// The budget of a copy whose rate a session sets, until this is dropped.
pub(crate) struct Pacing(Budget);

impl std::ops::Deref for Pacing {
    type Target = Budget;

    fn deref(&self) -> &Budget {
        &self.0
    }
}

impl Drop for Pacing {
    fn drop(&mut self) {
        if self.state().pacers.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Nobody is left who would have the copy speed up again.
            self.release();
        }
    }
}

enum Holder {
    Local(shared::State),
    Shared(shared::Shared),
}

fn clock_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // One system monotonic clock, independent of process start time.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) },
        0
    );
    (time.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec as u64)
}

impl Budget {
    pub(crate) fn new(rate: u64) -> Self {
        assert!(rate > 0);
        Self(Holder::Local(shared::State::new(rate)))
    }

    pub(crate) fn shared(rate: u64) -> io::Result<(Self, std::fs::File)> {
        assert!(rate > 0);
        let (state, file) = shared::Shared::create(rate)?;
        Ok((Self(Holder::Shared(state)), file))
    }

    pub(crate) fn shared_in(file: std::fs::File, rate: u64) -> io::Result<(Self, std::fs::File)> {
        assert!(rate > 0);
        let (state, file) = shared::Shared::create_in(file, rate)?;
        Ok((Self(Holder::Shared(state)), file))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_shared_file() -> io::Result<std::fs::File> {
        shared::anonymous_file()
    }

    pub(crate) fn from_shared(file: &std::fs::File) -> io::Result<Self> {
        Ok(Self(Holder::Shared(shared::Shared::open(file)?)))
    }

    fn state(&self) -> &shared::State {
        match &self.0 {
            Holder::Local(state) => state,
            Holder::Shared(state) => state,
        }
    }

    pub(crate) fn close(&self) {
        self.state().closed.store(true, Ordering::Release);
    }

    fn is_closed(&self) -> bool {
        self.state().closed.load(Ordering::Acquire)
    }

    /// The rate that it was made for.
    pub(crate) fn limit(&self) -> u64 {
        self.state().limit
    }

    pub(crate) fn rate(&self) -> u64 {
        self.expire();
        self.state().rate.load(Ordering::Relaxed)
    }

    /// A nice copy begins slowly, until it sees how full the line is and follows that.
    /// If nobody tells before long, it goes on as others do.
    pub(crate) fn start_gently(&self) {
        self.set(self.limit().min(crate::nice::START), WAITS.min(counts()));
        if interfaces::are_counted() {
            // It also wants to know what else goes through the same network interface.
            let interface = &self.state().interface;
            let (from, to) = (shared::NOT_WANTED, shared::NOT_KNOWN);
            let _ = interface.compare_exchange(from, to, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    /// A session is there that sets the rate. Another one can take its place.
    pub(crate) fn pace(self) -> Pacing {
        if self.state().pacers.fetch_add(1, Ordering::AcqRel) == 0 {
            // What came before may have taken longer than that waits.
            self.start_gently();
        }
        Pacing(self)
    }

    /// Whether the copy wants to know what else goes through its network interface.
    pub(crate) fn looks_at_interface(&self) -> bool {
        self.state().interface.load(Ordering::Relaxed) != shared::NOT_WANTED
    }

    /// The copy sends its data to the first of these addresses that can be reached.
    pub(crate) fn sends_to(&self, there: impl IntoIterator<Item = IpAddr>) {
        let interface = &self.state().interface;
        if interface.load(Ordering::Relaxed) == shared::NOT_KNOWN {
            let found = there.into_iter().find_map(interfaces::number_towards);
            // Another connection may have told meanwhile.
            let (from, to) = (shared::NOT_KNOWN, found.unwrap_or(shared::NOT_FOUND));
            let _ = interface.compare_exchange(from, to, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    /// The number of the network interface through which the data goes, if it is known.
    pub(crate) fn interface(&self) -> Option<u32> {
        let number = self.state().interface.load(Ordering::Relaxed);
        (shared::NOT_WANTED + 1..shared::NOT_FOUND)
            .contains(&number)
            .then_some(number)
    }

    /// Whether data was sent, but no connection has told where to.
    pub(crate) fn sends_somewhere(&self) -> bool {
        // In this order, since a connection tells before it sends.
        self.sent() > 0 && self.state().interface.load(Ordering::Relaxed) == shared::NOT_KNOWN
    }

    /// Send so many bytes a second from now on, until the next call or for so long as that
    /// `counts`. Who waits for a time that is reserved already goes on waiting for it.
    pub(crate) fn follow(&self, rate: u64) {
        self.set(rate.max(1), counts());
    }

    /// An explicit link owns its pacer for the life of the connection.
    /// Its rate stays in force even across a long idle spell.
    pub(crate) fn follow_link(&self, rate: u64) {
        self.set_until(rate.clamp(1, self.limit()), 0);
    }

    fn set(&self, rate: u64, time: Duration) {
        self.set_until(rate, clock_ns() + time.as_nanos() as u64);
    }

    fn set_until(&self, rate: u64, until: u64) {
        let state = self.state();
        state.waits_until.store(until, Ordering::Relaxed);
        state.is_followed.store(true, Ordering::Relaxed);
        state.rate.store(rate, Ordering::Relaxed);
    }

    /// Nobody sets the rate any more.
    pub(crate) fn release(&self) {
        let state = self.state();
        state.waits_until.store(0, Ordering::Relaxed);
        state.rate.store(state.limit, Ordering::Relaxed);
        state.is_followed.store(false, Ordering::Relaxed);
    }

    /// A rate that somebody set does not count for ever.
    fn expire(&self) {
        let waits_until = self.state().waits_until.load(Ordering::Relaxed);
        if waits_until > 0 && clock_ns() >= waits_until {
            self.release();
        }
    }

    /// Whether somebody sets the rate.
    fn is_followed(&self) -> bool {
        self.expire();
        self.state().is_followed.load(Ordering::Relaxed)
    }

    /// How many bytes were given to the copy's connections.
    pub(crate) fn sent(&self) -> u64 {
        self.state().sent.load(Ordering::Relaxed)
    }

    /// How many bytes have arrived over the copy's connections.
    pub(crate) fn received(&self) -> u64 {
        self.state().received.load(Ordering::Relaxed)
    }

    pub(crate) fn chunk(&self) -> usize {
        self.burst(self.rate()) as usize
    }

    fn burst(&self, rate: u64) -> u64 {
        if !self.is_followed() {
            return (rate / PARTS).clamp(1, MAX_CHUNK);
        }
        // Never more than its limit alone would allow.
        let least = (self.limit() / PARTS).clamp(1, TWO_PACKETS);
        (rate / SMALL_PARTS).clamp(least, MAX_CHUNK)
    }

    /// Debit before writing. Concurrent callers reserve successive time slots;
    /// neither the number of workers nor their request sizes enlarge credit.
    fn reserve(&self, now: u64, bytes: usize) -> Duration {
        assert!(bytes as u64 <= MAX_CHUNK);
        let rate = self.rate();
        let nanos =
            |bytes: u64| ((u128::from(bytes) * 1_000_000_000).div_ceil(u128::from(rate))) as u64;
        // The rate may have become much lower since the caller asked how much may go out.
        let burst = self.burst(rate);
        let cost = nanos((bytes as u64).min(burst));
        let floor = now.saturating_sub(nanos(burst).max(self.late(now)));
        let counter = &self.state().next;
        let mut old = counter.load(Ordering::Relaxed);
        loop {
            let next = old.max(floor).saturating_add(cost);
            match counter.compare_exchange_weak(old, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Duration::from_nanos(next.saturating_sub(now)),
                Err(current) => old = current,
            }
        }
    }

    /// How much time was lost because a sender woke up late.
    fn late(&self, now: u64) -> u64 {
        let state = self.state();
        let until = state.woke.load(Ordering::Relaxed) + MOST_LATE.as_nanos() as u64;
        if now < until {
            state.late.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// How much longer to wait before a time may be reserved, if somebody sets the rate and
    /// so much is.
    fn is_far_ahead(&self) -> Option<Duration> {
        let next = self.state().next.load(Ordering::Relaxed);
        let ahead = Duration::from_nanos(next.saturating_sub(clock_ns()));
        let longer = ahead.checked_sub(MOST_AHEAD)?;
        (self.is_followed() && !longer.is_zero()).then_some(longer)
    }

    /// Wait until some of so many bytes may go out, and return how many.
    pub(crate) fn wait(&self, bytes: usize, stopped: impl Fn() -> bool) -> io::Result<usize> {
        if stopped() || self.is_closed() {
            return Err(cancelled());
        }
        while let Some(longer) = self.is_far_ahead() {
            syq_proto::pause(longer.min(CANCEL_INTERVAL));
            if stopped() || self.is_closed() {
                return Err(cancelled());
            }
        }
        // Not before, since the rate may have changed.
        let bytes = bytes.min(self.chunk());
        let now = Instant::now();
        let delay = self.reserve(clock_ns(), bytes);
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event("SYQ_TEST_PACED_BYTES", format_args!("{bytes}"))?;
        while now.elapsed() < delay {
            if stopped() || self.is_closed() {
                return Err(cancelled());
            }
            syq_proto::pause(delay.saturating_sub(now.elapsed()).min(CANCEL_INTERVAL));
        }
        if !delay.is_zero() {
            let late = now.elapsed().saturating_sub(delay).min(MOST_LATE);
            let state = self.state();
            state.late.store(late.as_nanos() as u64, Ordering::Relaxed);
            state.woke.store(clock_ns(), Ordering::Relaxed);
            if stopped() || self.is_closed() {
                return Err(cancelled());
            }
        }
        let sent = &self.state().sent;
        sent.fetch_add(bytes as u64, Ordering::Relaxed);
        Ok(bytes)
    }
}

fn cancelled() -> io::Error {
    // Interrupted is retried automatically by Write::write_all.
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "bandwidth-limited transfer cancelled",
    )
}

/// Observe peer shutdown without consuming protocol bytes or changing the
/// socket's blocking mode (which is shared by its cloned descriptors).
pub(crate) fn socket_closed(socket: &impl std::os::fd::AsFd) -> bool {
    use std::os::fd::AsRawFd;
    let socket = socket.as_fd();
    let mut fd = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    #[cfg(target_os = "linux")]
    {
        fd.events |= libc::POLLRDHUP;
    }
    let result = unsafe { libc::poll(&mut fd, 1, 0) };
    let mask = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
    #[cfg(target_os = "linux")]
    let mask = mask | libc::POLLRDHUP;
    if result > 0 && fd.revents & mask != 0 {
        return true;
    }
    #[cfg(not(target_os = "linux"))]
    {
        // BSD/macOS poll need not report HUP for a peer's FIN. A nonblocking
        // peek observes EOF without changing shared descriptor flags.
        let mut byte = 0u8;
        let received = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        received == 0
    }
    #[cfg(target_os = "linux")]
    false
}

/// Place below compression and buffering. TCP record buffering must also be
/// above this writer, otherwise a large record would accumulate before a burst.
pub(crate) struct PacedWriter<W, S, B = std::sync::Arc<Budget>> {
    pub(crate) inner: W,
    pub(crate) budget: B,
    pub(crate) stopped: S,
    /// While set, writes go out unpaced: during a connection's handshake,
    /// which the budget does not count, and on a control connection once
    /// the small-copy shortcut that paced it is over
    /// (`Conn::end_outgoing_pacing`).
    pub(crate) unpaced: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl<W: Write, S, B: std::borrow::Borrow<Budget>> PacedWriter<W, S, B> {
    /// What followed a rate has waited for its time and goes now. It would look like more
    /// than that if what is below collected it.
    fn pass_on(&mut self) -> io::Result<()> {
        match self.budget.borrow().is_followed() {
            true => self.inner.flush(),
            false => Ok(()),
        }
    }
}

impl<W: Write, S: Fn() -> bool, B: std::borrow::Borrow<Budget>> Write for PacedWriter<W, S, B> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self
            .unpaced
            .as_ref()
            .is_some_and(|active| active.load(std::sync::atomic::Ordering::Acquire))
        {
            return self.inner.write(bytes);
        }
        let n = self.budget.borrow().wait(bytes.len(), &self.stopped)?;
        self.inner.write_all(&bytes[..n])?;
        self.pass_on()?;
        Ok(n)
    }

    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
        if self
            .unpaced
            .as_ref()
            .is_some_and(|active| active.load(std::sync::atomic::Ordering::Acquire))
        {
            return self.inner.write_vectored(buffers);
        }
        // TCP records supply a header and body. Keep them in the same syscall
        // without allocating or copying, while still bounding the total write.
        let mut slices = [io::IoSlice::new(&[]); 2];
        let mut count = 0;
        let mut bytes = 0;
        let buffers = || buffers.iter().filter(|buffer| !buffer.is_empty());
        let wanted: usize = buffers()
            .take(slices.len())
            .map(|buffer| buffer.len())
            .sum();
        if wanted == 0 {
            return Ok(0);
        }
        let most = self.budget.borrow().wait(wanted, &self.stopped)?;
        for buffer in buffers() {
            let n = buffer.len().min(most - bytes);
            slices[count] = io::IoSlice::new(&buffer[..n]);
            count += 1;
            bytes += n;
            if count == slices.len() || bytes == most {
                break;
            }
        }
        let mut remaining = &mut slices[..count];
        while !remaining.is_empty() {
            match self.inner.write_vectored(remaining) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => io::IoSlice::advance_slices(&mut remaining, n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.pass_on()?;
        Ok(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Counts for its budget what arrives.
pub(crate) struct CountedReader<R> {
    pub(crate) inner: R,
    pub(crate) budget: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<Budget>>>,
}

impl<R: io::Read> io::Read for CountedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let bytes = self.inner.read(buffer)?;
        if let Some(budget) = self.budget.get() {
            let received = &budget.state().received;
            received.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        Ok(bytes)
    }
}

/// The SSH source attaches its session budget after the version-checked Hello.
/// OnceLock permits exactly one attachment, without a lock or IPC per write.
pub(crate) struct SessionWriter<W, S> {
    pub(crate) inner: W,
    pub(crate) budget: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<Budget>>>,
    pub(crate) stopped: S,
}
impl<W: Write, S: Fn() -> bool> Write for SessionWriter<W, S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.budget.get() {
            None => self.inner.write(bytes),
            Some(budget) => PacedWriter {
                inner: &mut self.inner,
                budget: &**budget,
                stopped: &self.stopped,
                unpaced: None,
            }
            .write(bytes),
        }
    }
    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
        match self.budget.get() {
            None => self.inner.write_vectored(buffers),
            Some(budget) => PacedWriter {
                inner: &mut self.inner,
                budget: &**budget,
                stopped: &self.stopped,
                unpaced: None,
            }
            .write_vectored(buffers),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_share_credit_and_bound_idle_bursts() {
        let budget = Budget::new(1_000_000);
        let now = 1_000_000_000;
        assert_eq!(budget.reserve(now, 10_000), Duration::ZERO);
        assert_eq!(budget.reserve(now, 10_000), Duration::from_millis(10));
        assert_eq!(budget.reserve(now, 10_000), Duration::from_millis(20));
        let later = now + 30_000_000_000;
        assert_eq!(budget.reserve(later, 10_000), Duration::ZERO);
        assert_eq!(budget.reserve(later, 10_000), Duration::from_millis(10));
    }

    #[test]
    fn out_of_order_callers_do_not_backdate_reservations() {
        let budget = Budget::new(1_000_000);
        let now = 1_000_000_000;
        let later = now + 20_000_000;
        assert_eq!(budget.reserve(later, 10_000), Duration::ZERO);
        assert_eq!(budget.reserve(now, 10_000), Duration::from_millis(30));
    }

    #[test]
    fn slower_sender_pays_no_per_write_sleep() {
        let budget = Budget::new(1_000_000);
        let now = 1_000_000_000;
        for i in 0..100 {
            assert_eq!(budget.reserve(now + i * 20_000_000, 10_000), Duration::ZERO);
        }
    }

    #[test]
    fn cancellation_writes_nothing_and_is_not_retryable() {
        let mut writer = PacedWriter {
            unpaced: None,
            inner: Vec::new(),
            budget: std::sync::Arc::new(Budget::new(1024)),
            stopped: || true,
        };
        let error = writer.write_all(&[1; 100]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(writer.inner.is_empty());
    }

    #[test]
    fn cancellation_during_wait_never_reaches_output() {
        let budget = std::sync::Arc::new(Budget::new(100));
        budget.reserve(clock_ns(), budget.chunk());
        let checks = std::cell::Cell::new(0);
        let mut writer = PacedWriter {
            unpaced: None,
            inner: Vec::new(),
            budget,
            stopped: || {
                checks.set(checks.get() + 1);
                checks.get() > 1
            },
        };
        assert_eq!(
            writer.write(&[42]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(writer.inner.is_empty());
    }

    #[test]
    fn writer_preserves_bytes_across_chunk_boundaries() {
        let budget = std::sync::Arc::new(Budget::new(u64::MAX));
        let input = vec![42; 3 * MAX_CHUNK as usize + 17];
        let mut writer = PacedWriter {
            unpaced: None,
            inner: Vec::new(),
            budget,
            stopped: || false,
        };
        writer.write_all(&input).unwrap();
        assert_eq!(writer.inner, input);
    }

    #[test]
    fn vectored_records_preserve_headers_and_partial_writes() {
        struct ShortWriter(Vec<u8>);
        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let n = bytes.len().min(7);
                self.0.extend_from_slice(&bytes[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        // The default vectored writer uses only the first slice. Short writes
        // exercise partial progress and the boundary across header and body.
        let mut writer = PacedWriter {
            unpaced: None,
            inner: ShortWriter(Vec::new()),
            budget: std::sync::Arc::new(Budget::new(u64::MAX)),
            stopped: || false,
        };
        let header = [1, 2, 3, 4];
        let body = vec![42; MAX_CHUNK as usize + 17];
        let mut buffers = [io::IoSlice::new(&header), io::IoSlice::new(&body)];
        let mut remaining = &mut buffers[..];
        while !remaining.is_empty() {
            let n = writer.write_vectored(remaining).unwrap();
            assert!(n <= MAX_CHUNK as usize);
            io::IoSlice::advance_slices(&mut remaining, n);
        }
        assert_eq!(writer.inner.0, [header.as_slice(), &body].concat());
    }

    #[test]
    fn peer_shutdown_cancels_a_throttled_record() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let socket = server.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            let mut writer = PacedWriter {
                unpaced: None,
                inner: server,
                budget: std::sync::Arc::new(Budget::new(1)),
                stopped: || socket_closed(&socket),
            };
            writer.write_all(&[42; 1024])
        });
        std::thread::sleep(Duration::from_millis(20));
        client.shutdown(std::net::Shutdown::Both).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !writer.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(writer.is_finished(), "sender ignored peer shutdown");
        assert!(writer.join().unwrap().is_err());
    }

    #[test]
    fn separate_mappings_reserve_one_budget_and_close_together() {
        let (owner, file) = Budget::shared(1_000_000).unwrap();
        let peer = Budget::from_shared(&file).unwrap();
        let now = 1_000_000_000;
        assert_eq!(owner.reserve(now, 10_000), Duration::ZERO);
        assert_eq!(peer.reserve(now, 10_000), Duration::from_millis(10));
        assert_eq!(owner.reserve(now, 10_000), Duration::from_millis(20));
        drop(file); // Mapping lifetime is independent of the handed-off fd.
        owner.close();
        assert_eq!(
            peer.wait(1, || false).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[test]
    fn shared_counter_accounts_for_concurrent_reservations() {
        let (_owner, file) = Budget::shared(1_000_000).unwrap();
        let mut workers = Vec::new();
        for _ in 0..8 {
            let peer = Budget::from_shared(&file).unwrap();
            workers.push(std::thread::spawn(move || {
                (0..500)
                    .map(|_| peer.reserve(1_000_000_000, 10_000))
                    .max()
                    .unwrap()
            }));
        }
        let last = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .max()
            .unwrap();
        assert_eq!(last, Duration::from_millis(39990));
    }

    #[test]
    fn invalid_shared_budget_files_are_rejected() {
        let file = tempfile::tempfile().unwrap();
        assert!(Budget::from_shared(&file).is_err());
        let (_, valid) = Budget::shared(1024).unwrap();
        file.set_len(valid.metadata().unwrap().len()).unwrap();
        assert!(Budget::from_shared(&file).is_err());
    }

    #[test]
    fn only_what_follows_a_rate_goes_out_at_once() {
        struct Flushes(usize);
        impl Write for Flushes {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0 += 1;
                Ok(())
            }
        }
        let mut writer = PacedWriter {
            unpaced: None,
            inner: Flushes(0),
            budget: std::sync::Arc::new(Budget::new(1_000_000)),
            stopped: || false,
        };
        let slices = [io::IoSlice::new(&[42; 10])];
        for (rate, flushes) in [(None, 0), (Some(500_000), 2)] {
            rate.into_iter().for_each(|rate| writer.budget.follow(rate));
            writer.write_all(&[42; 10]).unwrap();
            assert_eq!(writer.write_vectored(&slices).unwrap(), 10);
            assert_eq!(writer.inner.0, flushes);
        }
    }

    /// As for a nice copy, whose senders and the one who sets the rate are different
    /// processes.
    #[test]
    fn a_rate_that_somebody_sets_holds_for_all_senders() {
        let (setter, file) = Budget::shared(10_000_000).unwrap();
        let sender = Budget::from_shared(&file).unwrap();
        assert_eq!((sender.rate(), sender.chunk()), (10_000_000, 100_000));
        setter.follow(4_000_000);
        // Less goes out at once than with a limit.
        assert_eq!((sender.rate(), sender.chunk()), (4_000_000, 10_000));
        let now = 1_000_000_000;
        assert_eq!(sender.reserve(now, 10_000), Duration::ZERO);
        // Who was told before that more may go out does not hold up the others for that.
        setter.follow(1_000_000);
        assert_eq!(sender.chunk(), 2800);
        assert_eq!(sender.reserve(now, 10_000), Duration::from_micros(2800));
        assert_eq!(sender.reserve(now, 1000), Duration::from_micros(3800));
        assert_eq!(sender.limit(), 10_000_000);
        setter.release();
        assert_eq!(sender.rate(), 10_000_000);
        setter.follow(0);
        assert_eq!(sender.rate(), 1);
    }

    #[test]
    fn a_rate_ends_when_nobody_sets_it_again() {
        for limit in [100_000, u64::MAX] {
            let budget = Budget::new(limit);
            let waits_until = &budget.state().waits_until;
            let gentle = limit.min(crate::nice::START);
            let gently = || budget.start_gently();
            let follow = || budget.follow(50_000);
            for (set, rate, time) in [
                (&gently as &dyn Fn(), gentle, WAITS),
                (&follow, 50_000, COUNTS),
            ] {
                set();
                assert_eq!(budget.rate(), rate);
                let left = waits_until.load(Ordering::Relaxed) - clock_ns();
                assert!(left <= time.as_nanos() as u64 && left > time.as_nanos() as u64 / 2);
                waits_until.store(clock_ns(), Ordering::Relaxed);
                assert_eq!(budget.rate(), limit);
                assert_eq!(budget.chunk(), Budget::new(limit).chunk());
            }
        }
    }

    /// Without that, it would send less than half of what it may.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_sender_makes_up_for_timers_that_are_late() {
        let keeps_up = |rate, is_followed: bool| {
            // SAFETY: this only tells the system how late timers of this thread may be.
            let late = unsafe {
                let nanoseconds: libc::c_ulong = 10_000_000;
                libc::prctl(libc::PR_SET_TIMERSLACK, nanoseconds)
            };
            assert_eq!(late, 0);
            let budget = Budget::new(if is_followed { u64::MAX } else { rate });
            if is_followed {
                budget.follow(rate);
            }
            let (started, mut sent) = (Instant::now(), 0);
            while sent < rate / 2 {
                sent += budget.wait(1 << 20, || false).unwrap() as u64;
            }
            let took = started.elapsed();
            let log = format!("{rate} {is_followed} {took:?}");
            assert!(took < Duration::from_millis(800), "{log}");
            // Nor does it send more than that.
            assert!(took > Duration::from_millis(400), "{log}");
        };
        std::thread::scope(|scope| {
            for rate in [100_000, 10_000_000, 1_000_000_000] {
                for is_followed in [false, true] {
                    scope.spawn(move || keeps_up(rate, is_followed));
                }
            }
        });
    }

    /// The next one may have had nothing to send for some time, and would send too much at once.
    #[test]
    fn a_sender_does_not_make_up_for_what_was_long_ago() {
        let budget = Budget::new(u64::MAX);
        budget.follow(10_000_000);
        let woke = 1_000_000_000;
        budget.state().woke.store(woke, Ordering::Relaxed);
        budget.state().late.store(40_000_000, Ordering::Relaxed);
        for (since, portions) in [(0, 16), (99, 16), (100, 1), (200, 1)] {
            budget.state().next.store(0, Ordering::Relaxed);
            let now = woke + since * 1_000_000;
            let at_once = (0..100).take_while(|_| budget.reserve(now, 25_000).is_zero());
            assert_eq!(at_once.count(), portions, "{since}");
        }
    }

    /// Only a nice copy wants to know what else goes through its network interface.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_first_connection_of_a_nice_copy_tells_which_interface_it_uses() {
        let budget = Budget::new(1_000_000);
        let known = || (budget.interface(), budget.sends_somewhere());
        // Documentation uses this one, so no computer is there. But there is a way to it, unless
        // this machine has no network.
        let far = IpAddr::from([192, 0, 2, 1]);
        let (sent, way) = (&budget.state().sent, interfaces::number_towards(far));
        sent.store(1, Ordering::Relaxed);
        budget.sends_to([far]);
        assert_eq!(known(), (None, false));
        budget.start_gently();
        assert_eq!(known(), (None, true));
        budget.sends_to([IpAddr::from([127, 0, 0, 1]), far]);
        assert_eq!(known(), (way, false));
        // What it does later does not change that.
        budget.start_gently();
        budget.sends_to(None);
        assert_eq!(known(), (way, false));
    }

    /// A sender that waits for others does not go on with as much as before that.
    #[test]
    fn a_sender_sends_only_as_much_as_it_may_then() {
        let budget = std::sync::Arc::new(Budget::new(u64::MAX));
        budget.follow(100_000);
        let longer = Some(Duration::from_millis(200));
        while budget.is_far_ahead() < longer {
            budget.reserve(clock_ns(), budget.chunk());
        }
        budget.follow(100_000_000);
        assert_eq!(budget.chunk(), 250_000);
        let sender = budget.clone();
        let sender = std::thread::spawn(move || sender.wait(250_000, || false).unwrap());
        std::thread::sleep(Duration::from_millis(5));
        budget.follow(1_000_000);
        assert_eq!(sender.join().unwrap(), 2800);
        assert_eq!(budget.sent(), 2800);
    }

    /// The rate can rise at any time. Then all go on at once.
    #[test]
    fn a_rate_that_somebody_sets_is_not_reserved_far_ahead() {
        let limited = Budget::new(100_000);
        let followed = Budget::new(u64::MAX);
        followed.follow(100_000);
        for (budget, is_far_ahead) in [(&limited, false), (&followed, true)] {
            assert_eq!(budget.is_far_ahead(), None);
            while budget.reserve(clock_ns(), budget.chunk()) < Duration::from_millis(1100) {}
            assert_eq!(budget.is_far_ahead().is_some(), is_far_ahead);
        }
        followed.release();
        assert_eq!(followed.is_far_ahead(), None);
        // Nor does it cost too much if a sender asked before the rate fell.
        let budget = Budget::new(u64::MAX);
        let chunk = budget.chunk();
        budget.follow(100_000);
        assert!(budget.reserve(clock_ns(), chunk) <= Duration::from_millis(28));
    }

    #[test]
    fn no_more_goes_out_at_once_than_a_low_limit_allows() {
        let budget = Budget::new(1024);
        assert_eq!(budget.chunk(), 10);
        budget.follow(1024);
        assert_eq!(budget.chunk(), 10);
    }

    #[test]
    fn both_ends_count_what_a_copy_sends() {
        let sender = std::sync::Arc::new(Budget::new(u64::MAX));
        let mut writer = PacedWriter {
            unpaced: None,
            inner: Vec::new(),
            budget: sender.clone(),
            stopped: || false,
        };
        writer.write_all(&[42; 5000]).unwrap();
        assert_eq!((sender.sent(), sender.received()), (5000, 0));
        let budget = std::sync::Arc::<std::sync::OnceLock<_>>::default();
        let mut reader = CountedReader {
            inner: &writer.inner[..],
            budget: budget.clone(),
        };
        let mut read = |bytes| io::Read::read_exact(&mut reader, &mut vec![0; bytes]).unwrap();
        // That is before it knows which copy it belongs to.
        read(1000);
        let receiver = std::sync::Arc::new(Budget::new(u64::MAX));
        assert!(budget.set(receiver.clone()).is_ok());
        read(4000);
        assert_eq!((receiver.sent(), receiver.received()), (0, 4000));
    }

    #[test]
    fn chunks_bound_both_extreme_rates() {
        assert_eq!(Budget::new(1).chunk(), 1);
        assert_eq!(Budget::new(u64::MAX).chunk(), MAX_CHUNK as usize);
    }
}
