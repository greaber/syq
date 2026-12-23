use super::*;
use std::{
    future::poll_fn,
    io::Write as _,
    sync::atomic::{AtomicBool, AtomicUsize},
};

/// A stream that never has room or brings anything. Whether packets come, and the
/// system tells, is up to the test.
#[derive(Clone, Default)]
struct Fake {
    packets: Arc<AtomicU64>,
    untold: Arc<AtomicBool>,
}
impl Fake {
    fn hear(&self) {
        self.packets.fetch_add(1, Relaxed);
    }
}
impl Write for Fake {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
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
        Poll::Pending
    }
}
impl Receive for Fake {
    fn received(&self, _: u64) -> Option<u64> {
        let packets = self.packets.load(Relaxed);
        (!self.untold.load(Relaxed)).then_some(packets)
    }
}

/// The path to a service, and how often a new connection was tried to see if it works.
#[derive(Clone, Default)]
struct Service {
    lines: Lines,
    away: Arc<AtomicBool>,
    tried: Arc<AtomicUsize>,
}
impl Service {
    fn connect(&self, stream: &Fake) -> Listening<Fake> {
        let service = self.clone();
        let another = move || {
            let service = service.clone();
            service.tried.fetch_add(1, Relaxed);
            Box::pin(async move {
                if service.away.load(Relaxed) {
                    std::future::pending::<()>().await;
                }
                drop(service.lines.open());
            }) as Pin<Box<_>>
        };
        Listening::new(stream.clone(), self.lines.clone(), Box::new(another))
    }
}
/// Wait on a connection for an answer, or for room, until it ends.
async fn until_it_ends(mut connection: Listening<Fake>, room: bool) -> Duration {
    let begun = Instant::now();
    let mut bytes = [std::mem::MaybeUninit::uninit()];
    let mut bytes = hyper::rt::ReadBuf::uninit(&mut bytes);
    let ended = poll_fn(|cx| {
        let connection = Pin::new(&mut connection);
        if room {
            connection.poll_write(cx, b"part").map_ok(drop)
        } else {
            connection.poll_read(cx, bytes.unfilled())
        }
    });
    let error = ended.await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    begun.elapsed()
}
async fn hears_every(seconds: u64, streams: Vec<Fake>, for_long: Duration) {
    let begun = Instant::now();
    while begun.elapsed() < for_long {
        sleep(Duration::from_secs(seconds)).await;
        streams.iter().for_each(Fake::hear);
    }
}
const LONG: Duration = Duration::from_secs(600);
/// Something may have been heard until shortly before a look finds that.
const SOON: std::ops::RangeInclusive<Duration> = SILENCE..=Duration::from_secs(60 + 2 * 15);

/// A connection ends if nothing is heard on it for a minute, and a new one works.
#[tokio::test(start_paused = true)]
async fn a_dead_connection_ends() {
    for room in [false, true] {
        let (service, stream) = (Service::default(), Fake::default());
        let connection = service.connect(&stream);
        let (ended, ()) = tokio::join!(
            until_it_ends(connection, room),
            hears_every(20, vec![stream], LONG)
        );
        assert!(SOON.contains(&(ended - LONG)), "{room}: {ended:?}");
        assert_eq!(service.tried.load(Relaxed), 1);
    }
}

/// If the network is away for a while, connections wait for it. Then they go on, or
/// end if that is not heard soon.
#[tokio::test(start_paused = true)]
async fn connections_wait_for_the_network() {
    for goes_on in [false, true] {
        let (service, stream) = (Service::default(), Fake::default());
        let wait = |stream: &Fake| tokio::spawn(until_it_ends(service.connect(stream), false));
        let mut waiting = wait(&stream);
        let others = [(); 3].map(|()| wait(&Fake::default()));
        // A new one still works at first.
        sleep(Duration::from_secs(20)).await;
        let _newer = service.lines.open();
        service.away.store(true, Relaxed);
        let longer = LONG - Duration::from_secs(20);
        assert!(tokio::time::timeout(longer, &mut waiting).await.is_err());
        // Each look but the first ones has tried one, for all of them together.
        let looks = LONG.as_secs() / LOOK.as_secs();
        let tried = service.tried.load(Relaxed) as u64;
        assert!((looks - 4..=looks).contains(&tried), "{tried}");

        service.away.store(false, Relaxed);
        if goes_on {
            hears_every(5, vec![stream], LONG).await;
            assert!(!waiting.is_finished());
            waiting.abort();
        } else {
            let ended = waiting.await.unwrap() - LONG;
            assert!(ended <= 2 * LOOK, "{ended:?}");
        }
        others.iter().for_each(|other| other.abort());
    }
}

/// On a slow path, others may move on while one hears nothing. Newer ones may take
/// another path.
#[tokio::test(start_paused = true)]
async fn only_older_connections_show_that_the_path_works() {
    for newer in [false, true] {
        let (service, stream, other) = (Service::default(), Fake::default(), Fake::default());
        let connection = service.connect(&stream);
        let older = (!newer).then(|| service.connect(&other));
        let others = tokio::spawn({
            let (service, other) = (service.clone(), other.clone());
            async move {
                sleep(2 * LOOK).await;
                let another = older.unwrap_or_else(|| service.connect(&other));
                until_it_ends(another, false).await
            }
        });
        let (ended, ()) = tokio::join!(
            until_it_ends(connection, false),
            hears_every(20, vec![other], LONG)
        );
        others.abort();
        let expected = if newer { Duration::ZERO } else { LONG };
        assert!(SOON.contains(&(ended - expected)), "{newer}: {ended:?}");
    }
}

/// Where the system does not tell whether the other end is there, a connection ends
/// if one from the same time is dead.
#[tokio::test(start_paused = true)]
async fn a_connection_shares_the_fate_of_others_if_nothing_is_known() {
    let (service, streams) = (Service::default(), [Fake::default(), Fake::default()]);
    streams[0].untold.store(true, Relaxed);
    let [unknown, dead] = streams.each_ref().map(|stream| service.connect(stream));
    let mut unknown = tokio::spawn(until_it_ends(unknown, false));
    // Something may still be known of it at first.
    let hears = hears_every(20, vec![streams[1].clone()], LONG);
    let (ended, ()) = tokio::join!(until_it_ends(dead, false), hears);
    assert!(SOON.contains(&(ended - LONG)), "{ended:?}");
    let soon = tokio::time::timeout(LOOK, &mut unknown).await;
    assert!(soon.unwrap().unwrap() >= ended);
    // A newer one goes on.
    let newer = until_it_ends(service.connect(&streams[0]), false);
    assert!(tokio::time::timeout(LONG, newer).await.is_err());
}

/// What was heard on a connection counts for a minute after that, also if it closed.
#[tokio::test(start_paused = true)]
async fn closed_connections_are_forgotten() {
    let lines = Lines::default();
    let _open = lines.open();
    drop(lines.open());
    tokio::time::advance(SILENCE / 2).await;
    drop(lines.open());
    assert_eq!(lines.known().lines.len(), 3);
    tokio::time::advance(SILENCE / 2).await;
    drop(lines.open());
    assert_eq!(lines.known().lines.len(), 3);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn next(stream: &TokioIo<TcpStream>, written: u64, before: Option<u64>) -> Option<u64> {
    let more = async {
        while stream.received(written) == before {
            sleep(Duration::from_millis(5)).await;
        }
        stream.received(written)
    };
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, more).await.unwrap()
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn connected() -> (TokioIo<TcpStream>, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut tcp = HttpConnector::new();
    ask_for_life(&mut tcp);
    // So that it takes less time.
    tcp.set_keepalive(Some(Duration::from_secs(1)));
    let uri: http::Uri = format!("http://{address}").parse().unwrap();
    let stream = tower_service::Service::call(&mut tcp, uri).await.unwrap();
    (stream, listener.accept().unwrap().0)
}

/// The other end only has to be there for that: it need not read or say anything.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_system_tells_whether_the_other_end_is_there() {
    let (stream, mut other_end) = connected().await;
    let nothing = stream.received(0);
    assert!(nothing.is_some());
    assert_eq!(stream.inner().try_write(b"part").unwrap(), 4);
    let confirmed = next(&stream, 4, nothing).await;
    let asked = next(&stream, 4, confirmed).await;
    other_end.write_all(b"answer").unwrap();
    next(&stream, 4, asked).await.unwrap();
}

/// It tells what the other end has confirmed or sent as long as there is something to
/// confirm.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_system_tells_what_the_other_end_confirmed() {
    use std::io::Read as _;
    let (stream, mut other_end) = connected().await;
    assert_eq!(stream.received(0), None);
    let mut written = 0;
    stream.inner().writable().await.unwrap();
    while let Ok(bytes) = stream.inner().try_write(&[0; 1 << 16]) {
        written += bytes as u64;
    }
    // The other end has no more room after a moment.
    sleep(Duration::from_millis(500)).await;
    let full = stream.received(written);
    assert!(full.unwrap() > 0);
    sleep(Duration::from_millis(500)).await;
    assert_eq!(stream.received(written), full);
    other_end.write_all(b"answer").unwrap();
    let answered = next(&stream, written, full).await;
    assert_eq!(answered.unwrap(), full.unwrap() + 1);
    other_end
        .read_exact(&mut vec![0; written as usize / 2])
        .unwrap();
    assert!(next(&stream, written, answered)
        .await
        .is_none_or(|more| more > full.unwrap() + 1));
    other_end
        .read_exact(&mut vec![0; written as usize - written as usize / 2])
        .unwrap();
    while stream.received(written).is_some() {
        sleep(Duration::from_millis(5)).await;
    }
}
