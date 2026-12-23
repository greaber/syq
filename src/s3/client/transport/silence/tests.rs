use super::*;
use std::{
    future::poll_fn,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use tokio::time::timeout;

const LONG: Duration = Duration::from_secs(600);
const MINUTE: Duration = Duration::from_secs(60);
const SECOND: Duration = Duration::from_secs(1);

/// How a system asks the other end of a connection while nothing is heard.
#[derive(Clone, Copy, Debug)]
struct Asks {
    /// The time until it does. That doubles each time, but not beyond `longest`.
    first: Duration,
    longest: Duration,
    /// Whether it tells how often that was in vain.
    tells: bool,
}
const SYSTEMS: [Asks; 4] = [
    // Linux has something to send, on a fast and on a slow line.
    Asks {
        first: Duration::from_millis(200),
        longest: Duration::from_secs(120),
        tells: true,
    },
    Asks {
        first: Duration::from_secs(3),
        longest: Duration::from_secs(120),
        tells: true,
    },
    // It only asks for a sign of life.
    Asks {
        first: LOOK,
        longest: LOOK,
        tells: true,
    },
    // macOS always does that, too.
    Asks {
        first: LOOK,
        longest: LOOK,
        tells: false,
    },
];

/// A connection as its system keeps it.
#[derive(Clone)]
struct Fake(Arc<Mutex<State>>);
struct State {
    tells: bool,
    /// How many answers there were, and whether the last one brings something to read.
    answers: u32,
    brings: bool,
    heard: Instant,
    asked: u32,
    /// After how many looks without a sign of life the system ends it.
    patience: u32,
}
impl Fake {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }
}
impl System for Fake {
    fn asked(&self, lately: Duration) -> Option<u32> {
        let state = self.state();
        let lately = state.heard.elapsed() < lately;
        state.tells.then_some(if lately { 0 } else { state.asked })
    }
    fn ends(&self, dead: bool) -> bool {
        let mut state = self.state();
        if !state.tells {
            state.patience = if dead { SILENCE } else { PATIENCE };
        }
        dead && state.tells
    }
}
impl Read for Fake {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.state();
        if std::mem::take(&mut state.brings) {
            return Poll::Ready(Ok(()));
        }
        if state.heard.elapsed() < state.patience * LOOK {
            return Poll::Pending;
        }
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Network {
    Works,
    /// New connections work, but those from before are dead.
    Changed,
    /// Nothing gets through.
    Silent,
    /// The same, and every try to connect fails at once.
    Down,
    /// Of the addresses of the service, one is gone, with the connections to it.
    Partly,
    /// The same with all but one of four.
    Mostly,
}
/// A service, how many connections there were, and how often one was tried only to see if
/// that works.
#[derive(Clone)]
struct Service {
    reach: Reach,
    network: Arc<Mutex<Network>>,
    connected: Arc<AtomicU64>,
    tried: Arc<AtomicU64>,
}
impl Service {
    fn new() -> Self {
        Self {
            reach: Reach::default(),
            network: Arc::new(Mutex::new(Network::Works)),
            connected: Arc::default(),
            tried: Arc::default(),
        }
    }
    fn network(&self) -> MutexGuard<'_, Network> {
        self.network.lock().unwrap()
    }
    fn connect(&self, system: Asks) -> Listening<Fake> {
        self.connect_to(system, u32::MAX)
    }
    /// One of so `many` answers brings something to read.
    fn connect_to(&self, system: Asks, many: u32) -> Listening<Fake> {
        let connection = Fake(Arc::new(Mutex::new(State {
            tells: system.tells,
            answers: 0,
            brings: false,
            heard: Instant::now(),
            asked: 0,
            patience: PATIENCE,
        })));
        // Each asks at other times, also seen from its looks.
        let connected = self.connected.fetch_add(1, Relaxed);
        let begins = Duration::from_millis(500 + 2300 * (connected % 4));
        tokio::spawn({
            let (service, connection) = (self.clone(), connection.clone());
            async move {
                sleep(begins).await;
                let mut pause = system.first;
                // Until the connection is closed.
                while Arc::strong_count(&connection.0) > 1 {
                    sleep(pause).await;
                    connection.state().asked += 1;
                    // The way there and back, if it is slow.
                    sleep(3 * SECOND).await;
                    pause = (2 * pause).min(system.longest);
                    if *service.network() == Network::Works {
                        let mut state = connection.state();
                        (state.heard, state.asked) = (Instant::now(), 0);
                        state.answers += 1;
                        state.brings = state.answers.is_multiple_of(many);
                        pause = system.first;
                    }
                }
            }
        });
        let service = self.clone();
        let another = move || {
            let tried = service.tried.fetch_add(1, Relaxed);
            let network = *service.network();
            Box::pin(async move {
                match network {
                    Network::Works | Network::Changed => true,
                    Network::Silent => std::future::pending().await,
                    Network::Down => false,
                    Network::Partly if tried.is_multiple_of(2) => true,
                    Network::Mostly if tried.is_multiple_of(4) => true,
                    Network::Partly | Network::Mostly => std::future::pending().await,
                }
            }) as Pin<Box<_>>
        };
        Listening::new(connection, self.reach.clone(), Box::new(another))
    }
}
/// Read until the connection ends.
async fn ends(mut connection: Listening<Fake>) {
    let mut bytes = [std::mem::MaybeUninit::uninit()];
    let mut bytes = hyper::rt::ReadBuf::uninit(&mut bytes);
    let mut read =
        async || poll_fn(|cx| Pin::new(&mut connection).poll_read(cx, bytes.unfilled())).await;
    let error = loop {
        if let Err(error) = read().await {
            break error;
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// A service may take any time. But a connection ends after a minute if it is dead, and
/// a new one works.
#[tokio::test(start_paused = true)]
async fn a_dead_connection_ends() {
    for system in SYSTEMS {
        // It says something about once a minute, or never.
        for many in [
            MINUTE.as_millis() / (system.first.as_millis() + 3000),
            1 << 20,
        ] {
            let case = format!("{system:?} {many}");
            let service = Service::new();
            let connection = service.connect_to(system, many as u32);
            // Nobody looks at it while it is busy.
            sleep(LONG / 2).await;
            let mut waiting = tokio::spawn(ends(connection));
            assert!(timeout(LONG, &mut waiting).await.is_err(), "{case}");
            // An answer that is on its way at a look is no reason to try new ones.
            assert!(!system.tells || service.tried.load(Relaxed) == 0);

            *service.network() = Network::Changed;
            let dead = Instant::now();
            waiting.await.unwrap();
            // Such a system may end it a look later.
            let longest = MINUTE + if system.tells { LOOK } else { 2 * LOOK };
            let took = dead.elapsed();
            assert!(
                (MINUTE - LOOK..=longest).contains(&took),
                "{case}: {took:?}"
            );
        }
    }
}

/// Even where the system does not tell anything, a connection is not silent while it
/// brings something.
#[tokio::test(start_paused = true)]
async fn no_new_connections_are_tried_while_old_ones_move() {
    for system in SYSTEMS {
        let service = Service::new();
        let moving = service.connect_to(system, 1);
        assert!(timeout(LONG, ends(moving)).await.is_err());
        assert_eq!(service.tried.load(Relaxed), 0, "{system:?}");
    }
}

/// If the network is away for a while, connections go on once the system asks again. If
/// they are dead by then, they end soon after that.
#[tokio::test(start_paused = true)]
async fn connections_wait_for_the_network() {
    for system in SYSTEMS {
        for (away, network) in [
            (45 * SECOND, Network::Silent),
            (100 * SECOND, Network::Down),
            (LONG, Network::Silent),
            (LONG, Network::Down),
        ] {
            for then in [Network::Works, Network::Changed] {
                let case = format!("{system:?} {away:?} {network:?} {then:?}");
                let service = Service::new();
                let mut waiting = tokio::task::JoinSet::new();
                // They look at different times.
                for _ in 0..5 {
                    waiting.spawn(ends(service.connect(system)));
                    sleep(1300 * SECOND / 1000).await;
                }
                sleep(MINUTE).await;
                let tried = service.tried.load(Relaxed);
                *service.network() = network;
                assert!(timeout(away, waiting.join_next()).await.is_err(), "{case}");
                // One is tried at a time, for all of them together.
                let tried = service.tried.load(Relaxed) - tried;
                let looks = away.as_secs() / LOOK.as_secs();
                assert!((looks - 2..=looks + 1).contains(&tried), "{case}: {tried}");

                *service.network() = then;
                let again = Instant::now();
                if then == Network::Works {
                    let ended = timeout(LONG, waiting.join_next()).await;
                    assert!(ended.is_err(), "{case}");
                    continue;
                }
                while let Some(ended) = waiting.join_next().await {
                    ended.unwrap();
                }
                let took = again.elapsed();
                // The system asks after at most as long as it had asked in vain.
                let asks = system.longest.min(away) + 2 * LOOK;
                let late = if system.tells { LOOK } else { 2 * LOOK };
                assert!(took <= asks.max(4 * LOOK) + late, "{case}: {took:?}");
            }
        }
    }
}

/// New connections are tried for all old ones together. But each of those has its minute.
#[tokio::test(start_paused = true)]
async fn a_connection_has_its_minute() {
    let dead = Service::new();
    *dead.network() = Network::Changed;
    let rarely = Asks {
        first: 120 * SECOND,
        ..SYSTEMS[0]
    };
    tokio::spawn(ends(dead.connect(rarely)));
    let service = Service {
        network: Arc::new(Mutex::new(Network::Works)),
        ..dead
    };
    let waiting = tokio::spawn(ends(service.connect(SYSTEMS[0])));
    // By now, the dead one has been asked twice in vain.
    sleep(420 * SECOND).await;
    assert!(service.tried.load(Relaxed) > 4);
    *service.network() = Network::Changed;
    let silent = Instant::now();
    waiting.await.unwrap();
    assert!(silent.elapsed() >= MINUTE - LOOK, "{:?}", silent.elapsed());
}

/// While the other end does not read, the system asks every two minutes only. One answer
/// can get lost.
#[tokio::test(start_paused = true)]
async fn one_missing_answer_means_nothing() {
    let pause = 120 * SECOND;
    let system = Asks {
        first: pause,
        longest: pause,
        tells: true,
    };
    let service = Service::new();
    let mut waiting = tokio::spawn(ends(service.connect(system)));
    for _ in 0..5 {
        assert!(timeout(pause, &mut waiting).await.is_err());
        *service.network() = Network::Changed;
        assert!(timeout(pause, &mut waiting).await.is_err());
        *service.network() = Network::Works;
    }
}

/// It is enough if some new connections work, but not if most do not.
#[tokio::test(start_paused = true)]
async fn one_of_several_servers_can_be_gone() {
    for system in SYSTEMS {
        for (network, works) in [(Network::Partly, true), (Network::Mostly, false)] {
            let service = Service::new();
            let mut waiting = tokio::spawn(ends(service.connect(system)));
            *service.network() = network;
            let ended = timeout(2 * MINUTE, &mut waiting).await.is_ok();
            assert_eq!(ended, works, "{system:?} {network:?}");
        }
    }
}

/// Where some connections hear nothing for a while and then go on, others may do so for
/// longer.
#[tokio::test(start_paused = true)]
async fn connections_wait_longer_on_a_crowded_path() {
    let system = SYSTEMS[2];
    let service = Service::new();
    let mut waiting = tokio::task::JoinSet::new();
    for _ in 0..5 {
        waiting.spawn(ends(service.connect(system)));
        sleep(1300 * SECOND / 1000).await;
    }
    for silent in [45, 80, 140] {
        *service.network() = Network::Changed;
        let ended = timeout(silent * SECOND, waiting.join_next()).await;
        assert!(ended.is_err(), "{silent}");
        *service.network() = Network::Works;
        assert!(timeout(MINUTE, waiting.join_next()).await.is_err());
    }
    *service.network() = Network::Changed;
    let dead = Instant::now();
    waiting.join_next().await.unwrap().unwrap();
    // The last silence was as long, until the system asked again, and a look later.
    let longer = 2 * 140 * SECOND..=2 * (140 + 13 + 10) * SECOND + LOOK;
    assert!(longer.contains(&dead.elapsed()), "{:?}", dead.elapsed());
}

async fn connected() -> (TokioIo<TcpStream>, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tcp = HttpConnector::new();
    ask_for_life(&mut tcp);
    // So that it takes less time.
    tcp.set_keepalive(Some(SECOND));
    tcp.set_keepalive_interval(Some(SECOND));
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let stream = tower_service::Service::call(&mut tcp, uri.parse().unwrap());
    (stream.await.unwrap(), listener.accept().unwrap().0)
}
/// Wait until this many questions are without an answer.
#[cfg(target_os = "linux")]
async fn until(stream: &TokioIo<TcpStream>, asked: std::ops::RangeInclusive<u32>) {
    let wait = async {
        while !asked.contains(&stream.asked(Duration::ZERO).unwrap()) {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(20 * SECOND, wait).await.unwrap();
}
/// As long as the other end is there, it need not say anything.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_tells_how_often_it_asked_in_vain() {
    let name = "s3::client::transport::silence::tests::linux_tells_how_often_it_asked_in_vain";
    if !crate::test_support::in_own_network(name) {
        return;
    }
    for part in [false, true] {
        let (stream, mut other_end) = connected().await;
        // An answer may take a moment.
        for _ in 0..3 {
            sleep(SECOND).await;
            until(&stream, 0..=0).await;
        }
        crate::test_support::drop_all(&other_end);
        if part {
            stream.inner().try_write(b"part").unwrap();
        }
        until(&stream, 3..=5).await;
        assert!(stream.asked(SECOND).unwrap() >= 3);
        assert_eq!(stream.asked(MINUTE), Some(0));
        // What the other end says is heard, even if it does not hear anything itself.
        std::io::Write::write_all(&mut other_end, b"answer").unwrap();
        stream.inner().readable().await.unwrap();
        assert_eq!(stream.asked(SECOND), Some(0));
        assert!(stream.ends(true) && !stream.ends(false));
    }
}

/// There, the system decides. It asks every second here, and has to hear something within
/// six.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_ends_no_connection_that_is_there() {
    let (stream, _other_end) = connected().await;
    assert_eq!(stream.asked(SECOND), None);
    // To set the limit again and again must not put off the questions.
    for _ in 0..50 {
        assert!(!stream.ends(true));
        sleep(SECOND / 5).await;
    }
    let read = stream.inner().try_read(&mut [0]);
    assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}
