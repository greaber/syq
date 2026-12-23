use super::*;
use std::{
    future::poll_fn,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum System {
    /// Tells when the last packet came.
    Packets,
    /// Tells what is not confirmed, of which there is some.
    Confirmations,
    /// The same, when all is confirmed.
    Confirmed,
    /// The same, when the other end has no room for more.
    Full,
}
/// A stream that takes 1000 bytes and then has no more room. What it brings, and what
/// the system tells of it, is up to the test.
#[derive(Clone)]
struct Fake(Arc<Mutex<State>>);
struct State {
    system: System,
    from: u8,
    room: usize,
    heard: Instant,
    unconfirmed: u64,
    answered: bool,
    /// Whether something is on its way to the other end, and whether it owes an answer.
    sends: bool,
    owes: bool,
}
impl Fake {
    fn new(system: System) -> Self {
        Self(Arc::new(Mutex::new(State {
            system,
            from: 1,
            room: 1000,
            heard: Instant::now(),
            unconfirmed: 0,
            answered: false,
            sends: true,
            owes: true,
        })))
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }
    fn hear(&self) {
        let mut state = self.state();
        state.heard = Instant::now();
        state.unconfirmed = state.unconfirmed.saturating_sub(1);
    }
}
impl Write for Fake {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state();
        let taken = bytes.len().min(state.room);
        if taken == 0 {
            return Poll::Pending;
        }
        state.room -= taken;
        if state.system != System::Confirmed {
            state.unconfirmed += taken as u64;
        }
        Poll::Ready(Ok(taken))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl Read for Fake {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if std::mem::take(&mut self.state().answered) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}
impl Tell for Fake {
    fn tell(&self) -> Told {
        let state = self.state();
        match state.system {
            System::Packets => Told::Packet {
                ago: state.heard.elapsed(),
                owes: state.owes,
                sends: state.sends,
            },
            system => Told::Unconfirmed {
                bytes: state.unconfirmed,
                room: system != System::Full,
            },
        }
    }
    fn from(&self) -> Option<IpAddr> {
        Some([10, 0, 0, self.state().from].into())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Network {
    /// This end has this address.
    Works(u8),
    /// Nothing gets through.
    Silent,
    /// Every try fails at once.
    Down,
}
/// A service, and how often a connection was tried only to see if that works.
#[derive(Clone)]
struct Service {
    lines: Lines,
    network: Arc<Mutex<Network>>,
    tried: Arc<AtomicUsize>,
}
impl Service {
    fn new() -> Self {
        Self {
            lines: Lines::default(),
            network: Arc::new(Mutex::new(Network::Works(1))),
            tried: Arc::default(),
        }
    }
    fn set(&self, network: Network) {
        *self.network.lock().unwrap() = network;
    }
    fn connect(&self, stream: &Fake) -> Listening<Fake> {
        let service = self.clone();
        let another = move || {
            service.tried.fetch_add(1, Relaxed);
            let network = *service.network.lock().unwrap();
            Box::pin(async move {
                match network {
                    Network::Works(from) => Some([10, 0, 0, from].into()),
                    Network::Silent => std::future::pending().await,
                    Network::Down => None,
                }
            }) as Pin<Box<_>>
        };
        Listening::new(stream.clone(), self.lines.clone(), Box::new(another))
    }
}
/// Send a part, and wait for room or an answer until the connection ends.
async fn until_it_ends(mut connection: Listening<Fake>, for_room: bool) -> Duration {
    let begun = Instant::now();
    let part = [0; 1000];
    let sent = poll_fn(|cx| Pin::new(&mut connection).poll_write(cx, &part)).await;
    assert_eq!(sent.unwrap(), part.len());
    let mut bytes = [std::mem::MaybeUninit::uninit()];
    let mut bytes = hyper::rt::ReadBuf::uninit(&mut bytes);
    let error = loop {
        let next = poll_fn(|cx| {
            let connection = Pin::new(&mut connection);
            if for_room {
                connection.poll_write(cx, &part).map_ok(drop)
            } else {
                connection.poll_read(cx, bytes.unfilled())
            }
        });
        if let Err(error) = next.await {
            break error;
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    begun.elapsed()
}
async fn hears(stream: &Fake, for_long: Duration) {
    let begun = Instant::now();
    while begun.elapsed() < for_long {
        sleep(Duration::from_secs(12)).await;
        stream.hear();
    }
}
const LONG: Duration = Duration::from_secs(600);
const MINUTE: Duration = Duration::from_secs(60);
/// The time until a dead connection ends. Where only confirmations show, it is not
/// known precisely when something was heard last.
fn soon(system: System) -> std::ops::RangeInclusive<Duration> {
    let looks = if system == System::Packets { 1 } else { 2 };
    MINUTE..=MINUTE + looks * LOOK
}

/// A connection ends if nothing is heard on it for a minute, and a new one works.
#[tokio::test(start_paused = true)]
async fn a_dead_connection_ends() {
    for system in [System::Packets, System::Confirmations] {
        for for_room in [false, true] {
            let (service, stream) = (Service::new(), Fake::new(system));
            let connection = service.connect(&stream);
            let (ended, ()) =
                tokio::join!(until_it_ends(connection, for_room), hears(&stream, LONG));
            assert!(
                soon(system).contains(&(ended - LONG)),
                "{system:?} {for_room}: {ended:?}"
            );
            assert!(service.tried.load(Relaxed) <= 5);
            assert!(service.lines.known().open.is_empty());
        }
    }
}

/// Long silence is fine while nothing is owed. If that is so at a single look, there was
/// just no time yet for the answer.
#[tokio::test(start_paused = true)]
async fn a_connection_that_owes_nothing_goes_on() {
    let (service, stream) = (Service::new(), Fake::new(System::Packets));
    stream.state().owes = false;
    let mut waiting = tokio::spawn(until_it_ends(service.connect(&stream), false));
    assert!(tokio::time::timeout(LONG, &mut waiting).await.is_err());
    let _new = service.connect(&Fake::new(System::Packets));
    stream.state().owes = true;
    sleep(LOOK).await;
    stream.state().owes = false;
    assert!(tokio::time::timeout(LONG, &mut waiting).await.is_err());

    stream.state().owes = true;
    let dead = Instant::now();
    waiting.await.unwrap();
    assert!((MINUTE - LOOK..=MINUTE + LOOK).contains(&dead.elapsed()));
}

/// If the network is away for a while, connections wait for it. Then they have as much
/// time to go on, up to two minutes, unless this end has another address now.
#[tokio::test(start_paused = true)]
async fn connections_wait_for_the_network() {
    let seconds = Duration::from_secs;
    for (away, for_long, chance) in [
        (Network::Silent, seconds(45), seconds(45)),
        (Network::Down, seconds(100), seconds(100)),
        (Network::Silent, LONG, 2 * MINUTE),
        (Network::Down, LONG, 2 * MINUTE),
    ] {
        for (address, goes_on) in [(1, false), (2, false), (1, true)] {
            let (service, stream) = (Service::new(), Fake::new(System::Packets));
            let mut waiting = tokio::spawn(until_it_ends(service.connect(&stream), false));
            // Others look at other times.
            let mut others = tokio::task::JoinSet::new();
            for _ in 0..5 {
                sleep(seconds(1)).await;
                let other = service.connect(&Fake::new(System::Packets));
                others.spawn(until_it_ends(other, false));
            }
            service.set(away);
            let longer = for_long - seconds(5);
            assert!(tokio::time::timeout(longer, &mut waiting).await.is_err());
            // One is tried at a time, for all of them together.
            let tried = service.tried.load(Relaxed) as u64;
            let looks = for_long.as_secs() / LOOK.as_secs();
            assert!(
                (looks - 3..=looks).contains(&tried),
                "{tried} in {for_long:?}"
            );

            service.set(Network::Works(address));
            if goes_on {
                // As late as the system may be.
                sleep(chance).await;
                stream.hear();
                hears(&stream, LONG).await;
                assert!(!waiting.is_finished());
                continue;
            }
            let ended = waiting.await.unwrap() - for_long;
            let chance = if address == 1 { chance } else { Duration::ZERO };
            // It takes a moment until a new one is tried.
            let expected = chance..=(chance + 4 * LOOK).max(MINUTE + LOOK - for_long.min(MINUTE));
            assert!(
                expected.contains(&ended),
                "{for_long:?} {address}: {ended:?}"
            );
        }
    }
}

/// On a slow path, others move on while one hears nothing. But they only count if
/// they take the same path.
#[tokio::test(start_paused = true)]
async fn only_connections_from_before_show_that_the_path_works() {
    let seconds = Duration::from_secs;
    for system in [System::Packets, System::Confirmations] {
        // When the other one is made, from which address, whether it moves something,
        // and whether it counts.
        for (made, from, sends, counts) in [
            (seconds(0), 1, true, true),
            // Those that are made at once may take a moment.
            (seconds(2), 1, true, true),
            (seconds(0), 2, true, false),
            // Such as after a change of networks, before the next look.
            (seconds(5), 1, true, false),
            (seconds(30), 1, true, false),
            // That it is there says nothing about how crowded the path is.
            (seconds(0), 1, false, false),
        ] {
            let (service, stream) = (Service::new(), Fake::new(system));
            let connection = service.connect(&stream);
            let other = tokio::spawn({
                let service = service.clone();
                async move {
                    sleep(made).await;
                    let other = Fake::new(System::Packets);
                    (other.state().from, other.state().sends) = (from, sends);
                    let connection = service.connect(&other);
                    let ends = until_it_ends(connection, false);
                    tokio::join!(ends, hears(&other, LONG)).0
                }
            });
            let hears = async {
                sleep(seconds(1)).await;
                stream.hear();
            };
            let ended = tokio::join!(until_it_ends(connection, false), hears).0;
            let expected = if counts { LONG + made } else { Duration::ZERO };
            let ended = ended.checked_sub(expected);
            let later = MINUTE - 2 * LOOK..=MINUTE + 3 * LOOK;
            let in_time = ended.is_some_and(|ended| later.contains(&ended));
            assert!(in_time, "{system:?} {made:?} {from} {sends}: {ended:?}");
            other.abort();
        }
    }
}

/// Where the system does not tell whether the other end is there, a connection shares
/// the fate of one from before, and from the same address, unless something was heard
/// on it since.
#[tokio::test(start_paused = true)]
async fn a_connection_shares_the_fate_of_others_if_nothing_is_known() {
    let seconds = Duration::from_secs;
    for system in [System::Confirmed, System::Full] {
        for (from, made, answered, ends) in [
            (1, seconds(0), None, true),
            // They look at different times.
            (1, seconds(3), None, true),
            (2, seconds(0), None, false),
            (1, seconds(15), None, false),
            (1, seconds(0), Some(seconds(17)), false),
            (1, seconds(0), Some(seconds(50)), false),
        ] {
            let (service, unknown) = (Service::new(), Fake::new(system));
            unknown.state().from = from;
            let stream = Fake::new(System::Confirmations);
            let mut dead = tokio::spawn(until_it_ends(service.connect(&stream), false));
            tokio::spawn({
                let unknown = unknown.clone();
                async move {
                    sleep(seconds(5)).await;
                    stream.hear();
                    unknown.hear();
                    if let Some(answered) = answered {
                        sleep(answered - seconds(5)).await;
                        unknown.state().answered = true;
                    }
                }
            });
            sleep(made).await;
            let mut waiting = tokio::spawn(until_it_ends(service.connect(&unknown), false));
            // That is from before, and shows that the path works.
            let longer = answered.unwrap_or_default();
            assert!((&mut dead).await.unwrap() <= longer + MINUTE + 3 * LOOK);
            let soon = tokio::time::timeout(2 * LOOK, &mut waiting).await;
            assert_eq!(
                soon.is_ok(),
                ends,
                "{system:?} {from} {made:?} {answered:?}"
            );
            if !ends {
                assert!(tokio::time::timeout(LONG, waiting).await.is_err());
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn connected() -> (TokioIo<TcpStream>, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut tcp = HttpConnector::new();
    ask_for_life(&mut tcp);
    // So that it takes less time.
    tcp.set_keepalive(Some(Duration::from_secs(1)));
    tcp.set_keepalive_interval(Some(Duration::from_secs(1)));
    let uri: http::Uri = format!("http://{address}").parse().unwrap();
    let stream = tower_service::Service::call(&mut tcp, uri).await.unwrap();
    assert_eq!(stream.from(), Some(address.ip()));
    (stream, listener.accept().unwrap().0)
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn until(what: impl Fn() -> bool) {
    let wait = async {
        while !what() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .unwrap();
}
/// The other end owes an answer once something was sent again, or it was asked for a
/// sign of life. As long as it is there, it need not read or say anything.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_tells_since_when_nothing_was_heard() {
    let name = "s3::client::transport::silence::tests::linux_tells_since_when_nothing_was_heard";
    if !crate::test_support::in_own_network(name) {
        return;
    }
    let seconds = Duration::from_secs;
    for part in [false, true] {
        let (stream, other_end) = connected().await;
        let told = || match stream.tell() {
            Told::Packet { ago, owes, sends } => (ago, owes, sends),
            told => panic!("{told:?}"),
        };
        // It is asked every second, and answers. That may take a moment.
        for _ in 0..3 {
            sleep(seconds(1)).await;
            until(|| matches!(told(), (ago, false, false) if ago < seconds(2))).await;
        }
        crate::test_support::drop_all(&other_end);
        if part {
            stream.inner().try_write(b"part").unwrap();
        }
        until(|| matches!(told(), (ago, true, sends) if ago > seconds(2) && sends == part)).await;
    }
}

/// It does not tell whether the other end is there while there is nothing to confirm, or
/// no room for more.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_tells_what_is_not_confirmed() {
    use std::io::{Read as _, Write as _};
    let (stream, mut other_end) = connected().await;
    let told = || match stream.tell() {
        Told::Unconfirmed { bytes, room } => (bytes, room),
        told => panic!("{told:?}"),
    };
    assert_eq!(told(), (0, true));
    stream.inner().writable().await.unwrap();
    let mut written = 0;
    while let Ok(bytes) = stream.inner().try_write(&[0; 1 << 16]) {
        written += bytes;
    }
    until(|| !told().1).await;
    // What fits in the rest of the room comes a moment later.
    sleep(Duration::from_secs(1)).await;
    let full = told();
    assert!(
        full.0 > 0 && full.0 < written as u64 && !full.1,
        "{full:?} of {written}"
    );
    sleep(Duration::from_millis(500)).await;
    assert_eq!(told(), full);
    other_end.write_all(b"answer").unwrap();
    other_end.read_exact(&mut vec![0; written]).unwrap();
    until(|| told() == (0, true)).await;
}
