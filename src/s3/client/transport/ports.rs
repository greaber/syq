//! Which local ports connections take, and what requests do while there is none for another.
//!
//! Each connection to a service takes a local port, and Linux keeps that of a closed one
//! for a minute, unless the service closes it first. So large batches of small files soon
//! after each other could use up all that syq may take. Once they begin to pile up, syq lets
//! the service close first (see `tcp`). It leaves some to other programs where it can, as
//! those fail without one. If there is none left, a request waits until a connection that is
//! open has nothing else to do, or until there is a port again.
//!
//! It must not fail and try again later instead. Before a connection fails for this
//! reason, the kernel has looked at every port, which takes long enough for another
//! request to be done. Hyper hands the connection of that one to the request that still
//! waits for its own, and drops it if that fails. Each failure would cost the copy a
//! connection that works, whose port would be taken for another minute.
//!
//! Only the wait for a port ends when the request gets something else. A connection that
//! has got a port is finished for the next request.
use super::{BoxError, CaptureConnection, ConnectTimedOut, ResolveDnsError, CONNECT_TIMEOUT};
use http::uri::Authority;
use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

/// How often one of the requests that wait looks whether there is a port. The kernel
/// takes from one to twenty milliseconds of processor time to find out that there is none.
const PAUSE: Duration = Duration::from_millis(100);
/// How long requests wait while there is no port and no connection becomes free either.
/// This is longer than any system that syq runs on keeps the port of a closed connection.
/// After that, connections that are in use have them all, and requests fail as they do for
/// other reasons.
pub(super) const LONGEST: Duration = Duration::from_secs(90);
/// If nobody has looked for a port for so long, the shortage may have ended long ago. The next
/// one to find none begins another wait. Requests that failed are tried again sooner than this.
const FORGOTTEN: Duration = Duration::from_secs(30);

/// With a response: its request had to wait for a port or for the connection of another. So
/// the time that it took says nothing about the service.
#[derive(Clone, Copy, Debug)]
pub(in crate::s3) struct Held;

/// With a request, if somebody wants to know: whether it had to wait for a port. Unlike
/// [`Held`], this also tells if it gets no response.
#[derive(Clone, Debug, Default)]
pub(in crate::s3) struct Waited(pub Arc<AtomicBool>);

/// Whether a request waits for a port, for whoever has something else for it meanwhile.
#[derive(Clone, Debug, Default)]
pub(super) struct Waits(Arc<AtomicUsize>);
impl Waits {
    fn change(&self) {
        self.0.fetch_add(1, Relaxed);
    }
    /// How many times it has begun and ended to wait.
    pub fn changes(&self) -> usize {
        self.0.load(Relaxed)
    }
    pub fn is_waiting(&self) -> bool {
        self.changes() % 2 == 1
    }
}

/// How the connection for a request waits for a port: until the request has taken one from
/// the pool, which leaves this one in the background.
#[derive(Clone, Debug)]
pub(super) struct Patience {
    /// How long this connection has waited, and since when it does now.
    waited: Arc<Mutex<(Duration, Option<Instant>)>>,
    /// Set once the request had to wait, and whether it does now.
    held: Arc<AtomicBool>,
    waits: Option<Waits>,
    /// Tells which connection the request got. Hyper can try again after one from the pool
    /// failed before anything was sent. This then describes the previous attempt, and tells
    /// nothing.
    capture: Option<CaptureConnection>,
}
impl Patience {
    pub fn new(capture: CaptureConnection, held: Arc<AtomicBool>, waits: Option<Waits>) -> Self {
        let before = capture.connection_metadata().is_some();
        Self {
            waited: Arc::default(),
            held,
            waits,
            capture: (!before).then_some(capture),
        }
    }
    fn waited(&self) -> Duration {
        let (before, since) = *self.waited.lock().unwrap();
        before + since.map_or(Duration::ZERO, |since| since.elapsed())
    }
    /// Ends once the request has taken a connection from the pool.
    async fn taken(&self) {
        if let Some(mut capture) = self.capture.clone() {
            if capture.wait_for_connection_metadata().await.is_some() {
                return;
            }
        }
        std::future::pending().await
    }
}

/// Connect within `CONNECT_TIMEOUT`, besides the time that the request waits for a port.
pub(super) async fn within_time<T>(
    patience: Option<&Patience>,
    connect: impl Future<Output = T>,
) -> Result<T, ConnectTimedOut> {
    let end = Instant::now() + CONNECT_TIMEOUT;
    let end = || end + patience.map_or(Duration::ZERO, Patience::waited);
    tokio::pin!(connect);
    loop {
        tokio::select! {
            biased;
            connected = &mut connect => return Ok(connected),
            () = tokio::time::sleep_until(end()) => {}
        }
        if Instant::now() >= end() {
            return Err(ConnectTimedOut);
        }
    }
}

/// The ports for connections to each service. One that is taken towards one of them can
/// still be free towards another.
#[derive(Debug, Default)]
pub(super) struct Ports {
    towards: Mutex<HashMap<Authority, Arc<Towards>>>,
    said: AtomicBool,
    /// Connections take this one or one above it. Any that the system chooses without it.
    pub lowest: Option<u16>,
    /// So many connections can be made, as if there were no port for others.
    #[cfg(test)]
    room: Option<std::sync::atomic::AtomicUsize>,
}
#[derive(Debug, Default)]
struct Towards {
    state: Mutex<State>,
    /// The first in line looks, and the others wait for that.
    line: tokio::sync::Mutex<()>,
}
#[derive(Debug, Default)]
struct State {
    shortage: Option<Shortage>,
    /// How many connections have got no port so far.
    failed: u64,
}
#[derive(Clone, Copy, Debug)]
struct Shortage {
    /// When it began, or a request last got the connection of another.
    since: Instant,
    /// When it is worth it to look for a port again.
    look: Instant,
}

fn none_free() -> BoxError {
    std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into()
}
/// Whether a TCP connection failed as if there were no port for it.
pub(in crate::s3) fn is_shortage(error: &(dyn Error + 'static)) -> bool {
    super::source::<std::io::Error>(error).is_some_and(|error| {
        // macOS has another error for IPv6.
        let ipv6 = cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EAGAIN);
        ipv6 || error.kind() == std::io::ErrorKind::AddrNotAvailable
    })
}
/// A machine without an address that reaches this one reports the same error as one without
/// a port. Return another for that.
pub(super) fn or_unreachable(error: std::io::Error, address: IpAddr) -> std::io::Error {
    match is_shortage(&error) && !has_route(address) {
        true => std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, error),
        false => error,
    }
}

/// Whether a connection failed as this machine has no address or route for it.
pub(super) fn lacks_route(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkUnreachable};
    let kinds = [AddrNotAvailable, HostUnreachable, NetworkUnreachable];
    kinds.contains(&error.kind()) || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}
/// Whether this machine has an address and a route to reach this one. UDP has ports of its own,
/// so a lack of those for TCP does not matter. This sends nothing. Other errors, as from a
/// firewall for UDP, say nothing about TCP.
fn has_route(address: IpAddr) -> bool {
    let any = match address {
        IpAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::from(Ipv6Addr::UNSPECIFIED),
    };
    let connected = UdpSocket::bind((any, 0)).and_then(|socket| socket.connect((address, 443)));
    !connected.is_err_and(|error| lacks_route(&error))
}

/// How many of the system's ports are a quarter, and the lowest port that connections to
/// services take, which leaves that quarter to other programs. Both are the same for all syq
/// processes. Linux takes ports from there up to the end of its own range.
#[cfg(target_os = "linux")]
fn shares() -> (Option<usize>, Option<u16>) {
    let read = |name: &str| {
        // The kernel gives as much as fits into the first read, and nothing after that. The
        // longest list, of every other port, takes 191 kB.
        let mut text = vec![0; 1 << 18];
        let mut file = std::fs::File::open(format!("/proc/sys/net/ipv4/{name}")).ok()?;
        let length = std::io::Read::read(&mut file, &mut text).ok()?;
        text.truncate(length);
        String::from_utf8(text)
            .ok()?
            .strip_suffix('\n')
            .map(str::to_owned)
    };
    read("ip_local_port_range")
        .zip(read("ip_local_reserved_ports"))
        .and_then(|(range, reserved)| shares_of(&range, &reserved))
        .unzip()
}
/// A quarter of the ports in the system's `range`, and the lowest port above it. Those that
/// are `reserved` don't count, as the system gives them to nobody.
///
/// It is the lower quarter, since Linux looks there first for programs that listen on any
/// free port with `SO_REUSEADDR`, as most servers do.
#[cfg(target_os = "linux")]
fn shares_of(range: &str, reserved: &str) -> Option<(usize, u16)> {
    let port = |text: &str| text.parse::<u16>().ok();
    let (low, high) = range.split_once('\t')?;
    let mut free = vec![true; 1 << 16];
    for ports in reserved.split(',').filter(|ports| !ports.is_empty()) {
        let (from, to) = ports.split_once('-').unwrap_or((ports, ports));
        free.get_mut(port(from)?.into()..=port(to)?.into())?
            .fill(false);
    }
    let ports = port(low)?..=port(high)?;
    let ports = || ports.clone().filter(|port| free[usize::from(*port)]);
    let quarter = ports().count() / 4;
    Some((quarter, ports().nth(quarter)?))
}
#[cfg(not(target_os = "linux"))]
fn shares() -> (Option<usize>, Option<u16>) {
    (None, None)
}

/// So few connections have no part in using up ports: that would take dozens of such copies in a
/// minute. An upload can open 256 and a few more before it knows how many it needs.
const FEW: usize = 300;
/// And so few of them to one address do not count. There can be up to 16 addresses of a service
/// that share them.
const HANDFUL: usize = 10;

/// The addresses towards which ports could pile up if syq closed so many `open` connections.
pub(in crate::s3) fn used(open: &BTreeMap<SocketAddr, usize>) -> Vec<SocketAddr> {
    let many = open.values().sum::<usize>() > FEW;
    let used = open.iter().filter(|(_, open)| many && **open > HANDFUL);
    used.map(|(to, _)| *to).collect()
}

/// Whether ports pile up `towards` one of these addresses: closed connections hold some, and
/// with those that are open, from whatever program, they take more than syq leaves to others.
///
/// This shows what a service does, so syq needs no list of them. Measured in January 2027: if
/// syq closes first, AWS, Backblaze B2, DigitalOcean, Hetzner and sometimes Scaleway still send
/// something, which frees the port at once. So they never hold many, and to wait for them would
/// only cost a round trip. Cloudflare R2, Google, Wasabi and Tigris send nothing more, and each
/// connection holds its port for a minute.
///
/// Linux takes the same port again for a connection to another address, so each address counts
/// by itself.
#[cfg(target_os = "linux")]
pub(in crate::s3) fn pile_up(towards: &[SocketAddr]) -> bool {
    let (quarter, _) = shares();
    quarter.is_some_and(|quarter| pile_up_above(quarter, towards))
}
#[cfg(target_os = "linux")]
fn pile_up_above(quarter: usize, towards: &[SocketAddr]) -> bool {
    // The numbers for all addresses take no time, and are usually low enough. All of this is
    // about the same network namespace.
    let read = |file| std::fs::read_to_string(file).unwrap_or_default();
    let (sockets, ipv6) = (read("/proc/net/sockstat"), read("/proc/net/sockstat6"));
    // The system counts these together.
    let held = number(&sockets, "TCP:", "tw");
    let open = number(&sockets, "TCP:", "inuse") + number(&ipv6, "TCP6:", "inuse");
    if held <= FEW || held + open <= quarter {
        return false;
    }
    let taken = towards.iter().map(|to| (in_table(to), Taken::default()));
    let mut taken = taken.collect();
    // Other programs can connect to an IPv4 address with a socket for IPv6.
    let all = ["/proc/net/tcp", "/proc/net/tcp6"];
    let only_ipv6 = towards.iter().all(SocketAddr::is_ipv6);
    all[usize::from(only_ipv6)..].iter().any(|table| {
        let table = std::fs::File::open(table).map(std::io::BufReader::new);
        let short = table.and_then(|table| is_short(table, quarter, &mut taken));
        short.unwrap_or(false)
    })
}
/// Other systems do not tell how many ports are held.
#[cfg(not(target_os = "linux"))]
pub(in crate::s3) fn pile_up(_: &[SocketAddr]) -> bool {
    false
}
/// The number with this `name` for a `protocol`, as the system tells it about its sockets.
#[cfg(target_os = "linux")]
fn number(sockets: &str, protocol: &str, name: &str) -> usize {
    let mut lines = sockets.lines();
    let line = lines.find_map(|line| line.strip_prefix(protocol));
    let mut words = line.unwrap_or_default().split_ascii_whitespace();
    words.find(|word| *word == name);
    words.next().map_or(0, |number| number.parse().unwrap_or(0))
}
/// How many connections take a port towards an address.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Taken {
    held: usize,
    all: usize,
}
/// Add the connections in this `table` of the system to those that are `taken` towards each
/// address. Returns whether those towards one hold some ports, and take more than a `quarter`
/// of all.
#[cfg(target_os = "linux")]
fn is_short(
    mut table: impl std::io::BufRead,
    quarter: usize,
    taken: &mut HashMap<String, Taken>,
) -> std::io::Result<bool> {
    // The table can have tens of thousands of lines, so only one is in memory at a time.
    let mut line = String::new();
    while table.read_line(&mut line)? > 0 {
        let mut fields = line.split_ascii_whitespace().skip(2);
        let to = fields.next().unwrap_or_default();
        if let Some(taken) = taken.get_mut(to.strip_prefix(IPV4).unwrap_or(to)) {
            taken.all += 1;
            // `TCP_TIME_WAIT`. In `TCP_FIN_WAIT2`, the service has not closed its end although
            // syq has. It would hardly do that first, so waiting for it would not help.
            taken.held += usize::from(fields.next() == Some("06"));
            if taken.held > FEW && taken.all > quarter {
                return Ok(true);
            }
        }
        line.clear();
    }
    Ok(false)
}
/// What comes before an IPv4 address where a socket for IPv6 connects to it.
#[cfg(target_os = "linux")]
const IPV4: &str = match cfg!(target_endian = "little") {
    true => "0000000000000000FFFF0000",
    false => "00000000000000000000FFFF",
};
/// The address as the kernel's table has it: words of the network's bytes, each as a number of
/// this machine.
#[cfg(target_os = "linux")]
fn in_table(address: &SocketAddr) -> String {
    let word = |bytes: &[u8]| {
        let bytes = bytes.try_into().expect("four bytes");
        format!("{:08X}", u32::from_ne_bytes(bytes))
    };
    let ip: String = match address.ip() {
        IpAddr::V4(ip) => word(&ip.octets()),
        IpAddr::V6(ip) => ip.octets().chunks(4).map(word).collect(),
    };
    format!("{ip}:{:04X}", address.port())
}

/// Have the system take the port for this connection from the `lowest` one or above. If the
/// system has changed its range so that this is no longer in there, or if it is older than
/// Linux 6.3, it takes any.
pub(super) fn stay_above(socket: &tokio::net::TcpSocket, lowest: u16) {
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::fd::AsRawFd;
        // From `linux/in.h`. The upper half is the highest port, or zero to leave it as it is.
        const IP_LOCAL_PORT_RANGE: libc::c_int = 51;
        let range = u32::from(lowest);
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            IP_LOCAL_PORT_RANGE,
            std::ptr::from_ref(&range).cast(),
            size_of_val(&range) as libc::socklen_t,
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, lowest);
}

impl Ports {
    /// Those that syq takes, which leaves some to other programs.
    pub fn of_syq() -> Self {
        Self {
            lowest: shares().1,
            ..Self::default()
        }
    }

    /// Make a TCP connection to `to` with `connect`, and with `patience` wait for a port if
    /// there is none. If a request `asked` for it, the user gets to know of that.
    pub async fn connect<T, F>(
        &self,
        to: &http::Uri,
        asked: bool,
        patience: Option<&Patience>,
        mut connect: impl FnMut() -> F,
    ) -> Result<T, BoxError>
    where
        F: Future<Output = Result<T, BoxError>>,
    {
        let Some(authority) = to.authority() else {
            return connect().await;
        };
        let towards = {
            let mut all = self.towards.lock().unwrap();
            match all.get(authority) {
                Some(towards) => towards.clone(),
                None => all.entry(authority.clone()).or_default().clone(),
            }
        };
        loop {
            let looks = towards.looks();
            let error = match looks {
                Err(error) => error,
                Ok(looks) => {
                    let connected = match self.has_room() {
                        true => connect().await,
                        false => Err(none_free()),
                    };
                    match connected {
                        // The name of the service could not be looked up.
                        Err(error) if super::source::<ResolveDnsError>(&*error).is_some() => {
                            return Err(error);
                        }
                        Err(error) if is_shortage(&*error) => {
                            towards.failed();
                            error
                        }
                        connected => {
                            towards.found(looks);
                            return connected;
                        }
                    }
                }
            };
            if asked && !self.said.swap(true, Relaxed) {
                crate::open_files::no_port(authority.host());
            }
            let Some(patience) = patience else {
                return Err(error);
            };
            if !towards.wait(patience).await? {
                return Err(error);
            }
        }
    }

    #[cfg(not(test))]
    fn has_room(&self) -> bool {
        true
    }
    #[cfg(test)]
    fn has_room(&self) -> bool {
        self.room.as_ref().is_none_or(|room| {
            let less = |room: usize| room.checked_sub(1);
            room.fetch_update(Relaxed, Relaxed, less).is_ok()
        })
    }
    #[cfg(test)]
    pub fn with_room(connections: usize) -> Self {
        Self {
            room: Some(connections.into()),
            ..Self::default()
        }
    }
    #[cfg(test)]
    pub fn told(&self) -> bool {
        self.said.load(Relaxed)
    }
    #[cfg(test)]
    pub fn set_room(&self, connections: usize) {
        self.room.as_ref().unwrap().store(connections, Relaxed);
    }
}

impl Towards {
    /// A connection is about to look for a port. Fails if there was none a moment ago. During
    /// a shortage, returns how many have failed before it.
    fn looks(&self) -> Result<Option<u64>, BoxError> {
        let mut state = self.state.lock().unwrap();
        let (now, failed) = (Instant::now(), state.failed);
        let Some(shortage) = &mut state.shortage else {
            return Ok(None);
        };
        if now < shortage.look {
            return Err(none_free());
        }
        if now > shortage.look + FORGOTTEN {
            state.shortage = None;
            return Ok(None);
        }
        shortage.look = now + PAUSE;
        Ok(Some(failed))
    }
    fn failed(&self) {
        let (now, mut state) = (Instant::now(), self.state.lock().unwrap());
        state.failed += 1;
        let since = state.shortage.map_or(now, |shortage| shortage.since);
        let look = now + PAUSE;
        state.shortage = Some(Shortage { since, look });
    }
    /// A connection has got a port, which it looked for after so many had `failed`. One
    /// that others failed after says nothing about now.
    fn found(&self, failed: Option<u64>) {
        if let Some(failed) = failed {
            let mut state = self.state.lock().unwrap();
            if state.failed == failed {
                state.shortage = None;
            }
        }
    }
    fn shortage(&self) -> Option<Shortage> {
        self.state.lock().unwrap().shortage
    }

    /// Wait until it is worth it to look for a port again. Returns whether it is, or an
    /// error if the request got something else.
    async fn wait(&self, patience: &Patience) -> Result<bool, BoxError> {
        patience.held.store(true, Relaxed);
        let _waits = crate::s3::stall::waits_for_port();
        patience.waited.lock().unwrap().1 = Some(Instant::now());
        patience.waits.iter().for_each(Waits::change);
        let turn = async {
            let _first = self.line.lock().await;
            loop {
                let look = self.shortage().map(|now| now.look);
                match look.filter(|look| *look > Instant::now()) {
                    Some(look) => tokio::time::sleep_until(look).await,
                    None => break,
                }
            }
        };
        let too_long = async {
            loop {
                let since = self.shortage().map(|now| now.since);
                match since.map(|since| since + LONGEST) {
                    Some(end) if end <= Instant::now() => break,
                    Some(end) => tokio::time::sleep_until(end).await,
                    // There was one, so this request is about to get its turn.
                    None => tokio::time::sleep(PAUSE).await,
                }
            }
        };
        let waited = tokio::select! {
            biased;
            () = patience.taken() => {
                if let Some(shortage) = &mut self.state.lock().unwrap().shortage {
                    shortage.since = Instant::now();
                }
                Err(super::pool::took_another())
            }
            () = too_long => Ok(false),
            () = turn => Ok(true),
        };
        patience.waits.iter().for_each(Waits::change);
        let (before, since) = &mut *patience.waited.lock().unwrap();
        *before += since.take().map_or(Duration::ZERO, |since| since.elapsed());
        waited
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_quarter_of_the_ports_is_left_to_other_programs() {
        for (range, reserved, lowest) in [
            ("32768\t60999", "", Some(39826)),
            ("1024\t65535", "", Some(17152)),
            ("65535\t65535", "", Some(65535)),
            // Syq takes all of a few ports, and no less than three quarters of others.
            ("30000\t30002", "", Some(30000)),
            ("30000\t30003", "", Some(30001)),
            ("30000\t30006", "", Some(30001)),
            // Reserved ports are not there for anybody.
            ("30000\t30099", "22,30000-30059", Some(30070)),
            ("30000\t30099", "30010-30099", Some(30002)),
            ("30000\t30007", "30001,30003,30005", Some(30002)),
            ("30000\t30099", "1-65535", None),
            // What this does not understand.
            ("", "", None),
            ("30000 30099", "", None),
            ("30000\t30099", "all", None),
            ("30000\t30099", "30050-30010", None),
        ] {
            let (quarter, above) = shares_of(range, reserved).unzip();
            assert_eq!(above, lowest, "{range} {reserved}");
            if (range, reserved) == ("32768\t60999", "") {
                assert_eq!(quarter, Some(7058));
            }
        }
    }

    /// A service can have many addresses, and a copy can use more than one service.
    #[test]
    fn ports_matter_towards_the_addresses_with_many_connections() {
        let to = |host| SocketAddr::from(([192, 0, 2, host], 443));
        let used = |open: &[usize]| {
            let open = open.iter().zip(1..).map(|(open, host)| (to(host), *open));
            super::used(&open.collect()).len()
        };
        assert_eq!(used(&[]), 0);
        assert_eq!(used(&[FEW]), 0);
        assert_eq!(used(&[FEW + 1]), 1);
        assert_eq!(used(&[FEW / 2, FEW / 2 + 1]), 2);
        assert_eq!(used(&[20; 16]), 16);
        assert_eq!(used(&[FEW, HANDFUL]), 1);
    }

    /// Lines for so many connections to each address in each state.
    #[cfg(target_os = "linux")]
    fn table(connections: &[(usize, &str, &str)]) -> String {
        let head = "  sl  local_address rem_address   st tx_queue rx_queue\n";
        let lines = connections.iter().flat_map(|(count, to, state)| {
            let line = format!("   1: 0100007F:9C40 {to} {state} 00000000:00000000\n");
            std::iter::repeat_n(line, *count)
        });
        std::iter::once(head.to_owned()).chain(lines).collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn both_held_and_taken_ports_count_towards_each_address() {
        const HERE: &str = "0100007F:01BB";
        const THERE: &str = "0200007F:01BB";
        let over_ipv6 = format!("{IPV4}{HERE}");
        let here = SocketAddr::from(([127, 0, 0, 1], 443));
        assert_eq!(in_table(&here), HERE);
        let mapped = "[::ffff:127.0.0.1]:443".parse().unwrap();
        assert_eq!(in_table(&mapped), over_ipv6);
        let short = |connections: &[(usize, &str, &str)]| {
            let to = [HERE, THERE].map(|to| (to.to_owned(), Taken::default()));
            is_short(table(connections).as_bytes(), 1000, &mut to.into()).unwrap()
        };
        // Syq cannot tell from up to 300 that the service leaves the ports to it.
        assert!(!short(&[(FEW, HERE, "06"), (5000, HERE, "01")]));
        assert!(short(&[(FEW + 1, HERE, "06"), (5000, HERE, "01")]));
        // Up to a quarter of all are not too many.
        assert!(!short(&[
            (FEW + 1, HERE, "06"),
            (1000 - FEW - 1, HERE, "01")
        ]));
        assert!(short(&[(FEW + 1, HERE, "06"), (1000 - FEW, HERE, "01")]));
        assert!(!short(&[(1000, HERE, "06")]));
        assert!(short(&[(1001, HERE, "06")]));
        // Those that the service has not closed are taken, but not held.
        assert!(!short(&[(5000, HERE, "05")]));
        assert!(short(&[(FEW + 1, HERE, "06"), (700, HERE, "05")]));
        // The same ports, over a socket for IPv6.
        assert!(short(&[(500, HERE, "06"), (501, &over_ipv6, "01")]));
        // Others.
        assert!(!short(&[(1000, HERE, "06"), (1000, THERE, "06")]));
        assert!(!short(&[(5000, "0300007F:01BB", "06")]));
        assert!(!short(&[(5000, "0100007F:01BC", "06")]));
        assert!(short(&[(1, HERE, "01"), (1001, THERE, "06")]));
    }

    /// The table is long, and the system adds to it while it is read.
    #[cfg(target_os = "linux")]
    #[test]
    fn nobody_reads_on_once_ports_are_known_to_be_short() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::Other.into())
            }
        }
        let to = "0100007F:01BB";
        let short = |held: usize| {
            let table = table(&[(held, to, "06")]).into_bytes();
            let table = std::io::Read::chain(&*table, Broken);
            let mut taken = HashMap::from([(to.to_owned(), Taken::default())]);
            is_short(std::io::BufReader::new(table), 400, &mut taken)
        };
        assert!(short(401).unwrap());
        assert!(short(400).is_err());
    }

    /// Connections that the service has closed first hold no port, so they don't show that
    /// others will.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_system_tells_about_the_ports_towards_an_address() {
        use std::net::{TcpListener, TcpStream};
        // Linux can take a few of the ports again within this machine, and if both ends close
        // at almost the same time, both hold their ports.
        const MORE: usize = 50;
        const MANY: usize = FEW + MORE;
        for (host, over_ipv6) in [("127.0.0.1", false), ("::1", false), ("127.0.0.1", true)] {
            let host: IpAddr = host.parse().unwrap();
            let Ok(listener) = TcpListener::bind((host, 0)) else {
                eprintln!("skipped: this system has no IPv6");
                continue;
            };
            let to = listener.local_addr().unwrap();
            let by = match host {
                IpAddr::V4(ip) if over_ipv6 => {
                    SocketAddr::new(ip.to_ipv6_mapped().into(), to.port())
                }
                _ => to,
            };
            let connect = || {
                let here = TcpStream::connect(by).unwrap();
                (here, listener.accept().unwrap().0)
            };
            let pile_up_above = |quarter| super::pile_up_above(quarter, &[to]);
            for _ in 0..MANY {
                let (here, there) = connect();
                drop(there);
                drop(here);
            }
            let mut open = vec![connect()];
            assert!(!pile_up_above(0));
            for _ in 0..MANY {
                let (here, there) = connect();
                drop(here);
                drop(there);
            }
            let began = std::time::Instant::now();
            while !pile_up_above(FEW) {
                assert!(began.elapsed() < Duration::from_secs(20), "{by}");
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(!pile_up_above(MANY + MORE));
            open.extend((0..2 * MORE).map(|_| connect()));
            assert!(pile_up_above(MANY + MORE));
            let (file, protocol) = match by {
                SocketAddr::V4(_) => ("/proc/net/sockstat", "TCP:"),
                SocketAddr::V6(_) => ("/proc/net/sockstat6", "TCP6:"),
            };
            let sockets = std::fs::read_to_string(file).unwrap();
            assert!(number(&sockets, protocol, "inuse") >= 2 * MORE);
        }
    }

    /// The network that tests run in has no way to other machines.
    #[test]
    fn a_machine_without_an_address_is_not_short_of_ports() {
        for (address, short) in [("127.0.0.1", true), ("2001:db8::1", false)] {
            let error = std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
            let error = or_unreachable(error, address.parse().unwrap());
            assert_eq!(is_shortage(&error), short);
        }
    }

    #[test]
    fn the_range_of_this_system_is_known() {
        let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
        let ports: Vec<u16> = range
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert!((ports[0]..=ports[1]).contains(&shares().1.unwrap()));
    }
}
