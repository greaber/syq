//! Lanes against a service in this process, which does to them what services and networks do.
use super::*;
use aws_credential_types::Credentials;
use aws_sdk_s3::config::{BehaviorVersion, Region};
use std::{
    collections::VecDeque,
    future::Future,
    pin::pin,
    sync::{atomic::AtomicUsize, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};

/// Requests for numbers, and what has come of each.
#[derive(Default)]
struct Numbers {
    waiting: Mutex<VecDeque<u32>>,
    /// Bytes to send with each request, and how long it takes to read some of them.
    contents: usize,
    reads: Duration,
    /// Each of so many goes alone, if that is not zero.
    alone: u32,
    /// How many may come besides those that wait.
    expected: AtomicUsize,
    /// Those that have yet to be answered.
    left: AtomicUsize,
    answers: Mutex<Vec<(u32, u16, String)>>,
    lost: Mutex<Vec<(u32, String)>>,
    unreachable: AtomicBool,
    /// What a mistake in syq itself would do.
    panics: bool,
    /// Dealing with answers takes this long, and so many threads have begun to, or are done.
    writes: Duration,
    begun: AtomicUsize,
    done: AtomicUsize,
}

fn numbers(count: u32) -> Arc<Numbers> {
    Arc::new(Numbers {
        waiting: Mutex::new((0..count).collect()),
        left: AtomicUsize::new(count as usize),
        ..Default::default()
    })
}

impl Work for Numbers {
    type Job = u32;
    const READS: bool = true;
    fn expects(&self, _: &u32) -> usize {
        0
    }
    fn prepare(&self, most: usize, requests: &mut Requests<u32>) -> Prepared {
        let mut waiting = self.waiting.lock().unwrap();
        if self.unreachable.load(Relaxed) {
            // Somebody else has them by then.
            return Prepared::None(None);
        }
        let most = most.min(waiting.len());
        if most > 0 {
            std::thread::sleep(self.reads);
        }
        let lost = self.lost.lock().unwrap().clone();
        for job in waiting.drain(..most) {
            let tries = lost.iter().filter(|it| it.0 == job && it.1 == "unknown");
            let start = requests.bytes.len();
            let length = self.contents;
            let head = format!("PUT /{job} HTTP/1.1\r\ncontent-length: {length}\r\n\r\n");
            requests.bytes.extend_from_slice(head.as_bytes());
            let end = requests.bytes.len();
            requests.bytes.resize(end + length, b'.');
            let (head, body) = (start..end, end..end + length);
            requests.each.push_back(Request {
                job,
                head,
                body,
                alone: self.alone > 0 && job % self.alone == 0,
                tries: tries.count() as u32,
            });
        }
        match waiting.is_empty() {
            true => Prepared::None(None),
            false => Prepared::Some,
        }
    }
    fn look_at(&self, _: &mut u32, _: u16, head: &[u8]) -> Order {
        // No service says that.
        let head = String::from_utf8_lossy(head);
        match head.contains("x-order: broken") {
            true => Order::Broken,
            false if head.contains("x-order: doubtful") => Order::Doubtful,
            false => Order::Kept,
        }
    }
    fn finish(&self, answers: &mut Answers<u32>) {
        assert!(!self.panics, "as it should");
        self.begun.fetch_add(1, Relaxed);
        std::thread::sleep(self.writes);
        let Answers { bytes, each } = answers;
        let text = |range: std::ops::Range<usize>| String::from_utf8_lossy(&bytes[range]);
        for Answer { job, result } in each.drain(..) {
            let lost = match result {
                Ok(reply) if reply.in_doubt => "in doubt".into(),
                Ok(reply) => {
                    let answer = (job, reply.status, text(reply.body).into());
                    self.answers.lock().unwrap().push(answer);
                    self.left.fetch_sub(1, Relaxed);
                    continue;
                }
                Err(Lost::Unread) => "unread".into(),
                Err(Lost::Unknown(_)) => "unknown".into(),
                Err(Lost::Behind(_)) => "behind".into(),
                Err(Lost::Cut(reply)) => format!("cut after {:?}", text(reply.body)),
            };
            self.lost.lock().unwrap().push((job, lost));
            self.waiting.lock().unwrap().push_back(job);
        }
        self.done.fetch_add(1, Relaxed);
    }
    fn waiting(&self) -> usize {
        self.waiting.lock().unwrap().len()
    }
    fn expected(&self) -> usize {
        self.expected.load(Relaxed)
    }
    fn is_over(&self) -> bool {
        // Somebody else can only deal with what has come back.
        let left = self.left.load(Relaxed);
        left == 0 || self.unreachable.load(Relaxed) && self.waiting() == left
    }
    fn unreachable(&self, _: io::Error) {
        let _waiting = self.waiting.lock().unwrap();
        self.unreachable.store(true, Relaxed);
    }
}

/// The next request on a connection: its number, and how many others are there already.
struct Asked {
    number: u32,
    others: usize,
}

/// A connection to the service.
struct Visitor {
    stream: TcpStream,
    /// How many have connected before it, and the requests that it has sent.
    place: usize,
    served: usize,
    read: Vec<u8>,
}
impl Visitor {
    /// Read the next request.
    async fn asks(&mut self) -> Option<Asked> {
        let (number, length) = self.begins().await?;
        while self.read.len() < length {
            if self.stream.read_buf(&mut self.read).await.ok()? == 0 {
                return None;
            }
        }
        self.read.drain(..length);
        Some(Asked {
            number,
            others: self.read.windows(4).filter(|it| *it == b"\r\n\r\n").count(),
        })
    }

    /// The same without its contents. Returns how long they are.
    async fn begins(&mut self) -> Option<(u32, usize)> {
        self.read.reserve(1 << 16);
        let end = loop {
            let end = self.read.windows(4).position(|bytes| bytes == b"\r\n\r\n");
            if let Some(end) = end {
                break end + 4;
            }
            if self.stream.read_buf(&mut self.read).await.ok()? == 0 {
                return None;
            }
        };
        let request = String::from_utf8(self.read.drain(..end).collect()).unwrap();
        let number = request.split(['/', ' ']).nth(2).unwrap().parse().unwrap();
        let length = request.split([':', '\r']).nth(2).unwrap().trim();
        self.served += 1;
        Some((number, length.parse().unwrap()))
    }
    async fn says(&mut self, text: &str) {
        let _ = self.stream.write_all(text.as_bytes()).await;
    }
    async fn answers(&mut self, asked: &Asked, header: &str) {
        let body = asked.number.to_string();
        let length = body.len();
        self.says(&format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n{header}\r\n{body}"
        ))
        .await;
    }
}

/// A service at which `serve` deals with each connection. Returns the port.
async fn service<F: Future<Output = ()> + Send + 'static>(
    serve: impl Fn(Visitor) -> F + Send + 'static,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for place in 0.. {
            let (stream, _) = listener.accept().await.unwrap();
            // Or the system would keep the last answers back, and lose them when this ends.
            stream.set_nodelay(true).unwrap();
            tokio::spawn(serve(Visitor {
                stream,
                place,
                served: 0,
                read: Vec::new(),
            }));
        }
    });
    port
}

/// A port on which nobody listens, and what keeps others from doing so.
fn nobody() -> (tokio::net::TcpSocket, u16) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

/// Have lanes do this `work` over at most so many connections to `port`.
async fn run(work: &Arc<Numbers>, port: u16, most: usize) {
    run_within(work, port, most, |_| ()).await.unwrap();
}
async fn run_within(
    work: &Arc<Numbers>,
    port: u16,
    most: usize,
    limit: impl FnOnce(&mut Setup),
) -> anyhow::Result<()> {
    let credentials = Credentials::new("id", "secret", None, None, "test");
    let config = aws_sdk_s3::config::Builder::new()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("r"))
        .endpoint_url(format!("http://127.0.0.1:{port}"))
        .force_path_style(true)
        .credentials_provider(credentials.clone());
    let client = aws_sdk_s3::Client::from_conf(config.build());
    let learned = Template::learn(&client, "bucket", Kind::Get, || Some(credentials.clone()));
    let template = learned.await.unwrap();
    let mut setup = Setup {
        jobs: work.waiting(),
        first: most,
        guess: false,
        most,
        largest: 1 << 20,
        deepest: usize::MAX,
        // As if the service was far away.
        together: 3,
        memory: 1 << 30,
        retries: 2,
    };
    limit(&mut setup);
    let mut lanes = Lanes::start(work.clone(), &template, setup).unwrap();
    let finished = tokio::time::timeout(Duration::from_secs(60), lanes.finished());
    let finished = finished.await.expect("everything is done by then");
    lanes.end(true).await;
    finished
}

/// Each number, in order, with the answer to it.
fn answered(work: &Numbers) -> Vec<(u32, u16, String)> {
    let mut answers = std::mem::take(&mut *work.answers.lock().unwrap());
    answers.sort_unstable();
    answers
}
fn expected(count: u32) -> Vec<(u32, u16, String)> {
    (0..count).map(|n| (n, 200, n.to_string())).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_request_gets_its_own_answer() {
    const COUNT: u32 = 3_000;
    let most = Arc::new(AtomicUsize::new(0));
    let deepest = most.clone();
    let port = service(move |mut visitor| {
        let deepest = deepest.clone();
        async move {
            while let Some(asked) = visitor.asks().await {
                deepest.fetch_max(asked.others + 1, Relaxed);
                if asked.number % 50 == 0 {
                    // Meanwhile, others arrive.
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                // Now and then, something else comes first, or the answer in two parts.
                match asked.number % 7 {
                    0 => visitor.says("HTTP/1.1 100 Continue\r\n\r\n").await,
                    1 => {
                        visitor.says("HTTP/1.1 20").await;
                        tokio::task::yield_now().await;
                        let (body, chunk) = (asked.number.to_string(), asked.number / 2);
                        let (length, half) = (body.len(), chunk.to_string().len().min(1));
                        let (one, two) = body.split_at(half);
                        visitor
                            .says(&format!(
                                "0 OK\r\ntransfer-encoding: chunked\r\n\r\n{half:x}\r\n{one}\r\n"
                            ))
                            .await;
                        let rest = length - half;
                        if rest > 0 {
                            visitor.says(&format!("{rest:x}\r\n{two}\r\n")).await;
                        }
                        visitor.says("0\r\n\r\n").await;
                        continue;
                    }
                    _ => {}
                }
                // It takes so many on a connection.
                if visitor.served == 100 {
                    return visitor.answers(&asked, "connection: close\r\n").await;
                }
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(COUNT);
    run(&work, port, 4).await;
    assert_eq!(answered(&work), expected(COUNT));
    // What was behind the last answer of a connection was not looked at.
    let lost = work.lost.lock().unwrap();
    assert!(lost.iter().all(|(_, how)| how == "unread"), "{lost:?}");
    assert!(most.load(Relaxed) > 1, "requests went one by one");
}

/// Which requests a service has dealt with when a connection ends, nobody knows. But it was the
/// turn of the first one without an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_is_held_against_the_first_request_without_an_answer() {
    const COUNT: u32 = 200;
    let ends = Arc::new(Mutex::new(Vec::new()));
    let ended = ends.clone();
    let port = service(move |mut visitor| {
        let ended = ended.clone();
        async move {
            while let Some(asked) = visitor.asks().await {
                // The first connections end with the fifth request.
                if visitor.place < 3 && visitor.served == 5 {
                    // So that several are on their way.
                    while visitor.asks().await.is_some_and(|asked| asked.others > 0) {}
                    let partial = visitor.place == 1;
                    if partial {
                        let part = "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\npart";
                        visitor.says(part).await;
                    }
                    ended.lock().unwrap().push((asked.number, partial));
                    return;
                }
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(COUNT);
    run(&work, port, 1).await;
    assert_eq!(answered(&work), expected(COUNT));
    let mut ends = std::mem::take(&mut *ends.lock().unwrap());
    let lost = std::mem::take(&mut *work.lost.lock().unwrap());
    let (behind, mut others): (Vec<_>, Vec<_>) =
        lost.into_iter().partition(|(_, how)| how == "behind");
    ends.sort_unstable();
    others.sort_unstable();
    let how = |partial| match partial {
        true => "cut after \"part\"".to_owned(),
        false => "unknown".to_owned(),
    };
    let blamed: Vec<_> = ends
        .iter()
        .map(|(n, partial)| (*n, how(*partial)))
        .collect();
    assert_eq!(others, blamed);
    assert!(!behind.is_empty(), "nothing else was on its way");
}

/// What the service has answered is done, even if it ends the connection while more is being
/// sent to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_count_though_the_rest_of_what_was_sent_has_not_left() {
    const COUNT: u32 = 40;
    let port = service(move |mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            visitor.answers(&asked, "").await;
            if visitor.place == 0 && visitor.served == 3 {
                // Those behind it are more than the system takes, so some are still here.
                tokio::time::sleep(Duration::from_millis(50)).await;
                return;
            }
        }
    })
    .await;
    let work = Arc::new(Numbers {
        contents: 2 << 20,
        ..Arc::into_inner(numbers(COUNT)).unwrap()
    });
    run(&work, port, 1).await;
    assert_eq!(answered(&work), expected(COUNT));
    let mut lost = std::mem::take(&mut *work.lost.lock().unwrap());
    lost.sort_unstable();
    let first = lost.iter().filter(|(_, how)| how == "unknown").count();
    assert!(first <= 1, "{lost:?}");
    assert!(lost.iter().all(|(number, _)| *number >= 3), "{lost:?}");
}

/// Nobody can have stored what is still here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_comes_too_early_does_not_count() {
    const COUNT: u32 = 3;
    let port = service(move |mut visitor| async move {
        if visitor.place == 0 {
            visitor.begins().await;
            let early = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nearly";
            visitor.says(early).await;
            // It goes on to read, as if nothing were wrong.
            let mut rest = Vec::new();
            let _ = visitor.stream.read_to_end(&mut rest).await;
            return;
        }
        while let Some(asked) = visitor.asks().await {
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    // More than the system takes at once.
    let work = Arc::new(Numbers {
        contents: 32 << 20,
        ..Arc::into_inner(numbers(COUNT)).unwrap()
    });
    run(&work, port, 1).await;
    assert_eq!(answered(&work), expected(COUNT));
    // Nor can anybody have done anything with the others.
    let lost = work.lost.lock().unwrap();
    assert!(
        !lost.is_empty() && lost.iter().all(|(_, how)| how == "unread"),
        "{lost:?}"
    );
}

/// Files that may not be sent twice go one by one. And what is on its way has to fit into memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_has_no_more_on_its_way_than_it_may() {
    for by_memory in [false, true] {
        let most = Arc::new(AtomicUsize::new(0));
        let deepest = most.clone();
        let port = service(move |mut visitor| {
            let deepest = deepest.clone();
            async move {
                while let Some(asked) = visitor.asks().await {
                    // Another one would arrive meanwhile.
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    let mut more = [0];
                    let peeked = visitor.stream.peek(&mut more);
                    let peeked = tokio::time::timeout(Duration::from_millis(1), peeked).await;
                    let waits = asked.others + usize::from(peeked.is_ok());
                    deepest.fetch_max(waits, Relaxed);
                    visitor.answers(&asked, "").await;
                }
            }
        })
        .await;
        let work = numbers(100);
        let limited = run_within(&work, port, 2, |setup| match by_memory {
            true => setup.memory = 0,
            false => setup.deepest = 1,
        });
        limited.await.unwrap();
        assert_eq!(answered(&work), expected(100));
        if !by_memory {
            assert_eq!(most.load(Relaxed), 0, "several were on their way");
        }
    }
}

/// Requests can be on their way together in HTTP/1.1, but hardly anybody does that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_go_one_by_one_if_the_service_only_looks_at_the_first() {
    const COUNT: u32 = 100;
    let most = Arc::new(AtomicUsize::new(0));
    let deepest = most.clone();
    let port = service(move |mut visitor| {
        let deepest = deepest.clone();
        async move {
            while let Some(mut asked) = visitor.asks().await {
                // The others are there by then, and nobody ever reads them.
                tokio::time::sleep(Duration::from_millis(5)).await;
                let more = visitor.stream.try_read_buf(&mut visitor.read);
                asked.others += usize::from(more.is_ok());
                deepest.fetch_max(asked.others, Relaxed);
                visitor.read.clear();
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(COUNT);
    run(&work, port, 2).await;
    assert_eq!(answered(&work), expected(COUNT));
    assert!(most.load(Relaxed) > 0, "requests went one by one");
    // Nobody tried that again after the first time.
    let lost = work.lost.lock().unwrap();
    let times = lost.iter().filter(|(_, how)| how == "unknown").count();
    assert!((1..=2).contains(&times), "{lost:?}");
}

/// Somebody has to say that files are missing if syq itself has lost them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn says_so_if_a_thread_panics() {
    let port = service(|mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    let work = Arc::new(Numbers {
        panics: true,
        ..Arc::into_inner(numbers(100)).unwrap()
    });
    let error = run_within(&work, port, 2, |_| ()).await.unwrap_err();
    assert!(error.to_string().contains("panicked"), "{error:#}");
}

/// An answer that nobody has asked for would be taken for that of the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_with_something_odd_is_given_up() {
    for odd in [
        "what is this?\r\n\r\n",
        "HTTP/1.1 200 OK\r\ncontent-length: 3\r\ncontent-length: 4\r\n\r\nabcd",
        "HTTP/1.1 200 OK\r\n\r\nuntil the end",
    ] {
        let port = service(move |mut visitor| async move {
            while let Some(asked) = visitor.asks().await {
                if visitor.place == 0 {
                    visitor.says(odd).await;
                }
                visitor.answers(&asked, "").await;
            }
        })
        .await;
        let work = numbers(20);
        run(&work, port, 1).await;
        assert_eq!(answered(&work), expected(20), "{odd:?}");
    }
}

/// If an answer is about something else, those after it can be as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_counts_that_comes_after_an_answer_to_something_else() {
    const COUNT: u32 = 200;
    let port = service(|mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            tokio::time::sleep(Duration::from_millis(1)).await;
            if asked.number % 50 == 7 && asked.others > 0 {
                visitor.answers(&asked, "x-order: broken\r\n").await;
                // What others get from now on would be wrong.
                while let Some(asked) = visitor.asks().await {
                    let wrong = Asked {
                        number: 1_000,
                        ..asked
                    };
                    visitor.answers(&wrong, "").await;
                }
                return;
            }
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    let work = numbers(COUNT);
    run(&work, port, 2).await;
    // Whoever has the jobs decides what to do about the first one. Here, that is enough.
    assert_eq!(answered(&work), expected(COUNT));
    assert!(
        !work.lost.lock().unwrap().is_empty(),
        "others were behind them"
    );
}

/// A service may not say the same of all objects. That must not cost others anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_in_doubt_gets_nothing_new_and_loses_nothing() {
    const COUNT: u32 = 300;
    let (new, others) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (seen, behind) = (new.clone(), others.clone());
    let port = service(move |mut visitor| {
        let (new, others) = (new.clone(), others.clone());
        async move {
            while let Some(asked) = visitor.asks().await {
                tokio::time::sleep(Duration::from_millis(1)).await;
                if asked.number % 10 != 7 {
                    visitor.answers(&asked, "").await;
                    continue;
                }
                visitor.answers(&asked, "x-order: doubtful\r\n").await;
                // These are on their way already.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let mut rest = Vec::new();
                let soon = Duration::from_millis(5);
                while let Ok(Some(asked)) = tokio::time::timeout(soon, visitor.asks()).await {
                    rest.push(asked);
                }
                others.fetch_add(rest.len(), Relaxed);
                for (place, asked) in rest.iter().enumerate() {
                    match place {
                        // Maybe that was for somebody else.
                        0 => {
                            let no = "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n";
                            visitor.says(no).await;
                        }
                        _ => visitor.answers(asked, "").await,
                    }
                }
                while visitor.asks().await.is_some() {
                    new.fetch_add(1, Relaxed);
                }
                return;
            }
        }
    })
    .await;
    let work = numbers(COUNT);
    run(&work, port, 2).await;
    assert_eq!(answered(&work), expected(COUNT));
    let lost = work.lost.lock().unwrap();
    assert!(
        lost.iter().all(|(_, how)| how == "in doubt") && lost.len() < 60,
        "{lost:?}"
    );
    assert!(behind.load(Relaxed) > 10, "others were behind them");
    assert_eq!(seen.load(Relaxed), 0);
}

/// Files can take a while to come, and connections are there before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unused_connections_that_end_at_once_are_opened_less_and_less_often() {
    const COUNT: u32 = 50;
    let (opened, closes) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(true)),
    );
    let (seen, accepts) = (opened.clone(), closes.clone());
    let port = service(move |mut visitor| {
        opened.fetch_add(1, Relaxed);
        let closes = closes.clone();
        async move {
            if closes.load(Relaxed) {
                tokio::time::sleep(Duration::from_millis(5)).await;
                return;
            }
            while let Some(asked) = visitor.asks().await {
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(COUNT);
    let jobs = std::mem::take(&mut *work.waiting.lock().unwrap());
    work.expected.store(COUNT as usize, Relaxed);
    let arrive = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let opened = seen.load(Relaxed);
        assert!((10..200).contains(&opened), "{opened} connections");
        accepts.store(false, Relaxed);
        work.expected.store(0, Relaxed);
        *work.waiting.lock().unwrap() = jobs;
    };
    tokio::join!(run(&work, port, 50), arrive);
    // That was no reason to give up.
    assert!(!work.unreachable.load(Relaxed));
    assert_eq!(answered(&work), expected(COUNT));
}

/// The answer to one that goes alone cannot be meant for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_that_goes_alone_has_its_connection_for_itself() {
    const COUNT: u32 = 600;
    const EACH: u32 = 7;
    let together = Arc::new(Mutex::new(Vec::new()));
    let seen = together.clone();
    let port = service(move |mut visitor| {
        let seen = seen.clone();
        async move {
            let mut next = visitor.asks().await;
            while let Some(asked) = next {
                // What comes before the answer was sent along with it.
                let soon = tokio::time::timeout(Duration::from_millis(2), visitor.asks()).await;
                if let Ok(Some(other)) = &soon {
                    seen.lock().unwrap().push((asked.number, other.number));
                }
                visitor.answers(&asked, "").await;
                next = match soon {
                    Ok(next) => next,
                    Err(_) => visitor.asks().await,
                };
            }
        }
    })
    .await;
    let mut work = Arc::into_inner(numbers(COUNT)).unwrap();
    work.alone = EACH;
    let work = Arc::new(work);
    run(&work, port, 4).await;
    assert_eq!(answered(&work), expected(COUNT));
    let together = together.lock().unwrap();
    assert!(together.len() > 50, "others share: {together:?}");
    let is_alone = |number: u32| number.is_multiple_of(EACH);
    let broken: Vec<_> = together
        .iter()
        .filter(|(a, b)| is_alone(*a) || is_alone(*b))
        .collect();
    assert!(broken.is_empty(), "{broken:?}");
}

/// What is far larger than it was said to be is something else, and its head tells the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contents_that_are_too_long_are_left_out() {
    const COUNT: u32 = 20;
    let port = service(move |mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            if asked.number == 3 {
                let long = "HTTP/1.1 200 OK\r\ncontent-length: 99999999\r\n\r\nand so on";
                visitor.says(long).await;
                continue;
            }
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    let work = numbers(COUNT);
    run(&work, port, 1).await;
    let mut expected = expected(COUNT);
    expected[3].2.clear();
    assert_eq!(answered(&work), expected);
    // Others were behind it on the same connection.
    let lost = work.lost.lock().unwrap();
    assert!(lost.iter().all(|(number, _)| *number > 3), "{lost:?}");
}

/// A service can end connections along with a refusal. That says nothing about how many requests it
/// takes on one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_do_not_tell_how_long_connections_last() {
    let (refused, opened) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let seen = opened.clone();
    let port = service(move |mut visitor| {
        let refused = refused.clone();
        opened.fetch_max(visitor.place + 1, Relaxed);
        async move {
            while let Some(asked) = visitor.asks().await {
                if refused.fetch_add(1, Relaxed) < 20 {
                    visitor
                        .says("HTTP/1.1 503 Slow Down\r\ncontent-length: 0\r\n\r\n")
                        .await;
                    let _ = visitor.stream.shutdown().await;
                    while visitor.asks().await.is_some() {}
                    return;
                }
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(2_000);
    run(&work, port, 2).await;
    let good = answered(&work)
        .iter()
        .filter(|(_, status, _)| *status == 200)
        .count();
    assert_eq!(good, 1_980);
    let opened = seen.load(Relaxed);
    assert!(opened < 60, "{opened} connections");
}

/// Some services end each connection after a few answers, and do not say so before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn learns_after_how_many_answers_connections_end() {
    for (says_so, each) in [(false, 1), (false, 3), (true, 1)] {
        let port = service(move |mut visitor| async move {
            while let Some(asked) = visitor.asks().await {
                // So that others are there by then.
                tokio::time::sleep(Duration::from_millis(1)).await;
                let last = visitor.served == each;
                let header = match last && says_so {
                    true => "connection: close\r\n",
                    false => "",
                };
                visitor.answers(&asked, header).await;
                if last {
                    // A full close with unread requests could overtake the answer.
                    let _ = visitor.stream.shutdown().await;
                    while visitor.asks().await.is_some() {}
                    return;
                }
            }
        })
        .await;
        let work = numbers(200);
        run(&work, port, 2).await;
        assert_eq!(answered(&work), expected(200));
        // After the first few connections, nothing else was lost.
        let lost = work.lost.lock().unwrap();
        assert!(lost.len() < 60, "{says_so} {each}: {} lost", lost.len());
    }
}

/// As when a load balancer has nothing behind it, and closes what it takes at once or a little later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn says_so_if_no_connection_gives_an_answer() {
    for after in [0, 20] {
        let opened = Arc::new(AtomicUsize::new(0));
        let seen = opened.clone();
        let port = service(move |visitor| {
            opened.fetch_add(1, Relaxed);
            async move {
                tokio::time::sleep(Duration::from_millis(after)).await;
                drop(visitor);
            }
        })
        .await;
        let work = numbers(100);
        run(&work, port, 8).await;
        // Some can have been sent before that was seen.
        let others = work.lost.lock().unwrap().len();
        assert!(work.unreachable.load(Relaxed), "{others} lost");
        assert_eq!((answered(&work), work.waiting()), (Vec::new(), 100));
        // They are tried less and less often.
        let opened = seen.load(Relaxed);
        assert!(
            opened < 60,
            "{opened} connections, each closed after {after} ms"
        );
    }
}

/// As when a gateway starts again. Whoever else would have the rest takes much longer for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waits_for_a_service_that_was_there() {
    let (served, away) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(None)));
    let port = service(move |mut visitor| {
        let (served, away) = (served.clone(), away.clone());
        async move {
            while let Some(asked) = visitor.asks().await {
                if served.fetch_add(1, Relaxed) >= 500 {
                    let since = *away.lock().unwrap().get_or_insert_with(Instant::now);
                    if since.elapsed() < Duration::from_secs(1) {
                        return;
                    }
                }
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(1_000);
    let limit = |setup: &mut Setup| setup.retries = 10;
    run_within(&work, port, 64, limit).await.unwrap();
    assert!(!work.unreachable.load(Relaxed));
    assert_eq!(answered(&work), expected(1_000));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn says_so_if_nobody_is_there() {
    let (_keeps, port) = nobody();
    let work = numbers(100);
    run(&work, port, 8).await;
    assert!(work.unreachable.load(Relaxed));
    assert_eq!((answered(&work), work.waiting()), (Vec::new(), 100));
}

/// A copy that waits for nothing is stuck. Until it has ended, this one always waits for something: for
/// another try to connect, for a connection or an answer, or for a file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whoever_watches_the_copy_knows_that_it_waits() {
    use crate::s3::{stall::waits, stuck::is_any_at_work};
    let goes_on = || waits() || is_any_at_work();
    let (_keeps, nobody) = nobody();
    let slow = service(|mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            tokio::time::sleep(Duration::from_millis(400)).await;
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    let quick = service(|mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    for (port, reads) in [(nobody, 0), (slow, 0), (quick, 400)] {
        let reads = Duration::from_millis(reads);
        let work = Arc::new(Numbers {
            reads,
            ..Arc::into_inner(numbers(1)).unwrap()
        });
        let (started, mut idle) = (Instant::now(), 0);
        let mut running = pin!(run(&work, port, 8));
        loop {
            tokio::select! {
                () = &mut running => break,
                () = tokio::time::sleep(Duration::from_millis(1)) => idle += i32::from(!goes_on()),
            }
        }
        // That begins and ends with other things.
        let took = started.elapsed();
        assert!(took > Duration::from_millis(300), "{port}, {reads:?}");
        assert!(
            idle < 100,
            "{port}, {reads:?}: it did not say so {idle} times in {took:?}"
        );
        assert!(!goes_on(), "{port}: it has ended");
    }
}

/// Whoever drops them does not wait for the service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ends_while_the_service_is_silent() {
    let port = service(|mut visitor| async move {
        visitor.asks().await;
        std::future::pending().await
    })
    .await;
    let work = numbers(100);
    let started = Instant::now();
    let waited = tokio::time::timeout(Duration::from_millis(300), run(&work, port, 8));
    assert!(waited.await.is_err());
    // All of its threads had this.
    while Arc::strong_count(&work) > 1 {
        assert!(started.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Services lose a request now and then, or the answer to it. Everybody else would wait for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_an_answer_goes_again() {
    const COUNT: u32 = 300;
    let forgotten = Arc::new(AtomicUsize::new(0));
    let port = service(move |mut visitor| {
        let forgotten = forgotten.clone();
        async move {
            while let Some(asked) = visitor.asks().await {
                // Each of a few only has an answer the second or the third time.
                if asked.number % 100 == 7 && forgotten.fetch_add(1, Relaxed) < 5 {
                    std::future::pending::<()>().await;
                }
                visitor.answers(&asked, "").await;
            }
        }
    })
    .await;
    let work = numbers(COUNT);
    let started = Instant::now();
    let limit = |setup: &mut Setup| setup.retries = 10;
    run_within(&work, port, 16, limit).await.unwrap();
    assert_eq!(answered(&work), expected(COUNT));
    let took = started.elapsed();
    assert!(took < Duration::from_secs(12), "{took:?}");
}

/// A copy can fail for another reason while files are being written. Their temporary files would stay
/// behind if the process ended then.
#[tokio::test]
async fn nobody_writes_any_more_once_they_are_dropped() {
    let port = service(|mut visitor| async move {
        while let Some(asked) = visitor.asks().await {
            visitor.answers(&asked, "").await;
        }
    })
    .await;
    let work = Arc::new(Numbers {
        waiting: Mutex::new((0..1_000).collect()),
        left: AtomicUsize::new(1_000),
        writes: Duration::from_millis(50),
        ..Default::default()
    });
    let copy = run(&work, port, 16);
    let some = async {
        while work.begun.load(Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        () = copy => panic!("it was to take longer"),
        () = some => {}
    }
    let count = |of: &AtomicUsize| of.load(Relaxed);
    assert_eq!(count(&work.begun), count(&work.done));
    assert!(work.answers.lock().unwrap().len() < 1_000);
}

/// If it may not go again, or not once more, it has as long as it takes, as with the SDK.
#[tokio::test]
async fn the_last_try_has_time_for_a_late_answer() {
    for retries in [0, 1] {
        const COUNT: u32 = 100;
        let asked = Arc::new(AtomicUsize::new(0));
        let often = asked.clone();
        let port = service(move |mut visitor| {
            let asked = asked.clone();
            async move {
                while let Some(one) = visitor.asks().await {
                    if one.number == 7 {
                        asked.fetch_add(1, Relaxed);
                        tokio::time::sleep(Duration::from_millis(2_500)).await;
                    }
                    visitor.answers(&one, "").await;
                }
            }
        })
        .await;
        let work = numbers(COUNT);
        let limit = |setup: &mut Setup| setup.retries = retries;
        run_within(&work, port, 16, limit).await.unwrap();
        assert_eq!(answered(&work), expected(COUNT));
        assert_eq!(often.load(Relaxed), retries as usize + 1);
    }
}

/// Something that takes long is no reason to ask for it again and again.
#[test]
fn a_late_answer_has_more_time_with_each_try() {
    use crate::s3::client::HEADER_TIMEOUT;
    let of = |usual: u64, tries, retries| {
        let usual = Duration::from_millis(usual);
        lane::patience(usual, tries, retries)
    };
    let patience = |usual, tries| of(usual, tries, 10);
    assert_eq!(patience(0, 0), patience(50, 0));
    assert_eq!(patience(50, 1), 2 * patience(50, 0));
    assert_eq!(patience(600, 0), Duration::from_secs(6));
    assert_eq!(patience(600, 2), Duration::from_secs(24));
    assert_eq!(patience(600, 9), HEADER_TIMEOUT);
    // The last one has all the time that anything else has.
    for retries in 0..3 {
        assert_eq!(of(50, retries, retries), HEADER_TIMEOUT);
    }
    assert!(of(50, 1, 2) < HEADER_TIMEOUT / 2);
}
