//! A part of a stream's upload gets stuck or is not answered, and has a second try.
use super::*;
use aws_smithy_runtime_api::client::{
    http::{HttpConnector, HttpConnectorFuture},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use http_body_util::BodyExt as _;
use std::future::{pending, Future};

const PART: usize = 4 << 20;
/// Enough for two second tries.
const PARTS: usize = 20;
/// The part that is late, the second last.
const LATE: usize = 19;

/// What becomes of a try to send a part.
#[derive(Clone, Copy, Debug)]
enum Try {
    /// An answer comes so many seconds after all of it.
    Answer(u64),
    /// None does.
    Silent,
    /// The connection takes no more than its first megabytes.
    Stuck,
    /// The service refuses it so many seconds after all of it.
    Refused(u64),
}

/// A service with one upload. Each part that comes to it whole replaces the one before,
/// also if nobody waits for the answer.
#[derive(Clone, Debug)]
struct Store {
    /// For the number of a part and of its try.
    script: fn(usize, usize) -> Try,
    /// The ETag of a part is different each time. The first try takes it longer than the
    /// second one, so that it has the first one in the end.
    encrypts: bool,
    /// It always says that it lacks a part.
    forgets: bool,
    seen: Arc<Seen>,
}
#[derive(Debug, Default)]
struct Seen {
    /// The parts that are being sent.
    sending: AtomicUsize,
    tries: Mutex<BTreeMap<usize, usize>>,
    parts: Mutex<BTreeMap<usize, (String, Vec<u8>)>>,
    completes: AtomicUsize,
    aborts: AtomicUsize,
    object: Mutex<Option<Vec<u8>>>,
}
struct Sending(Arc<Seen>);
impl Drop for Sending {
    fn drop(&mut self) {
        self.0.sending.fetch_sub(1, Relaxed);
    }
}
impl Seen {
    fn tries(&self, part: usize) -> usize {
        self.tries.lock().unwrap()[&part]
    }
    fn ends(&self) -> (usize, usize) {
        (self.completes.load(Relaxed), self.aborts.load(Relaxed))
    }
}
impl Store {
    async fn part(self, number: usize, mut body: SdkBody) -> HttpResponse {
        self.seen.sending.fetch_add(1, Relaxed);
        let _sending = Sending(self.seen.clone());
        let attempt = {
            let mut tries = self.seen.tries.lock().unwrap();
            let tries = tries.entry(number).or_default();
            *tries += 1;
            *tries
        };
        let script = (self.script)(number, attempt);
        let mut data = Vec::new();
        while let Some(piece) = body.frame().await {
            data.extend_from_slice(&piece.unwrap().into_data().unwrap());
            // Each connection is as fast as the others.
            tokio::time::sleep(Duration::from_millis(100)).await;
            if matches!(script, Try::Stuck) && data.len() > PART / 2 {
                pending::<()>().await;
            }
        }
        if let Try::Refused(seconds) = script {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            return reply(403, "<Error><Code>AccessDenied</Code></Error>");
        }
        let etag = |attempt| match self.encrypts {
            true => format!("\"{number}-{attempt}\""),
            false => format!("\"{number}\""),
        };
        let stored = (etag(if attempt == 2 { 1 } else { attempt }), data);
        self.seen.parts.lock().unwrap().insert(number, stored);
        match script {
            Try::Answer(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
            _ => pending().await,
        }
        let mut reply = reply(200, "");
        reply.headers_mut().insert("etag", etag(attempt));
        reply
    }
    fn complete(&self, body: &SdkBody) -> HttpResponse {
        self.seen.completes.fetch_add(1, Relaxed);
        let body = std::str::from_utf8(body.bytes().unwrap()).unwrap();
        let named = body.split("<ETag>").skip(1);
        let named = named.map(|etag| etag.split('<').next().unwrap().replace("&quot;", "\""));
        let parts = self.seen.parts.lock().unwrap();
        if self.forgets || !named.eq(parts.values().map(|(etag, _)| etag.clone())) {
            return reply(400, "<Error><Code>InvalidPart</Code></Error>");
        }
        let object = parts.values().flat_map(|(_, data)| data).copied();
        *self.seen.object.lock().unwrap() = Some(object.collect());
        reply(
            200,
            "<CompleteMultipartUploadResult><ETag>\"all\"</ETag></CompleteMultipartUploadResult>",
        )
    }
}
fn reply(status: u16, body: &'static str) -> HttpResponse {
    HttpResponse::new(status.try_into().unwrap(), SdkBody::from(body))
}
impl HttpConnector for Store {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let store = self.clone();
        HttpConnectorFuture::new(async move {
            let uri = url::Url::parse(request.uri()).unwrap();
            let query: BTreeMap<_, _> = uri.query_pairs().into_owned().collect();
            let sending = store.seen.sending.load(Relaxed);
            Ok(match request.method() {
                "POST" if query.contains_key("uploads") => reply(
                    200,
                    "<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>",
                ),
                "POST" => {
                    assert_eq!(sending, 0, "a part could still come");
                    store.complete(request.body())
                }
                "DELETE" => {
                    assert_eq!(sending, 0, "a part could still come");
                    store.seen.aborts.fetch_add(1, Relaxed);
                    reply(204, "")
                }
                "PUT" => {
                    let number = query["partNumber"].parse().unwrap();
                    store.part(number, request.into_body()).await
                }
                method => panic!("unexpected {method} {uri}"),
            })
        })
    }
}

/// `streams` share the session.
fn upload(script: fn(usize, usize) -> Try, streams: usize) -> (Store, Session) {
    let store = Store {
        script,
        encrypts: false,
        forgets: false,
        seen: Arc::default(),
    };
    let session = connect(&store, streams);
    (store, session)
}
fn connect(store: &Store, streams: usize) -> Session {
    let (_, mut session) = service(1, PART, Duration::ZERO, false);
    session.client = super::super::super::upload_send::tests::client(
        store.clone(),
        aws_sdk_s3::config::Credentials::new("a", "b", None, None, "fixture"),
    );
    let window = Window::new(&session.options, 1, streams, None, None);
    window.follow(Arc::default());
    session.window = Arc::new(window);
    session
}
fn data() -> Vec<u8> {
    let data = (0..PARTS * PART - 5).map(|i| (i / 977) as u8);
    data.collect()
}
/// Only the late part needs another try, which is answered.
fn silent(part: usize, attempt: usize) -> Try {
    match (part, attempt) {
        (LATE, 1) => Try::Silent,
        _ => Try::Answer(0),
    }
}
async fn finishes(upload: impl Future<Output = Result<()>>) -> Result<()> {
    let upload = tokio::time::timeout(Duration::from_secs(30), upload);
    upload.await.expect("it waits for the late part")
}

#[tokio::test(start_paused = true)]
async fn a_part_that_is_late_at_the_end_of_a_stream_has_a_second_try() {
    let stuck = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Stuck,
        _ => Try::Answer(0),
    };
    for script in [silent, stuck] {
        let (store, session) = upload(script, 1);
        let memory = session.window.free();
        let data = data();
        finishes(copy(&session, "object", input(&data), true, None))
            .await
            .unwrap();
        assert!(store.seen.object.lock().unwrap().as_ref() == Some(&data));
        assert_eq!(store.seen.tries(LATE), 2);
        let tries: usize = store.seen.tries.lock().unwrap().values().sum();
        assert_eq!(tries, PARTS + 1);
        assert_eq!(store.seen.ends(), (1, 0));
        assert_eq!(session.window.free(), memory);
    }
}

/// The service got the part twice, and has the one whose ETag nobody knows.
#[tokio::test(start_paused = true)]
async fn a_part_that_came_twice_goes_once_more_if_the_service_lacks_it() {
    let (store, _) = upload(silent, 1);
    let store = Store {
        encrypts: true,
        ..store
    };
    let session = connect(&store, 1);
    let data = data();
    finishes(copy(&session, "object", input(&data), true, None))
        .await
        .unwrap();
    assert!(store.seen.object.lock().unwrap().as_ref() == Some(&data));
    assert_eq!(store.seen.tries(LATE), 3);
    assert_eq!(store.seen.ends(), (2, 0));

    // It does not go on forever, and leaves nothing behind.
    let (store, _) = upload(silent, 1);
    let store = Store {
        forgets: true,
        ..store
    };
    let session = connect(&store, 1);
    let memory = session.window.free();
    let failed = finishes(copy(&session, "object", input(&data), true, None)).await;
    let failed = format!("{:#}", failed.unwrap_err());
    assert!(failed.contains("InvalidPart"), "{failed}");
    assert_eq!(store.seen.tries(LATE), 4);
    assert_eq!(store.seen.ends(), (3, 1));
    assert_eq!(session.window.free(), memory);
}

/// Without a part that came twice, nothing that syq has in memory would help.
#[tokio::test(start_paused = true)]
async fn a_service_that_lacks_a_part_that_came_once_ends_the_stream() {
    let (store, _) = upload(|_, _| Try::Answer(0), 1);
    let store = Store {
        forgets: true,
        ..store
    };
    let session = connect(&store, 1);
    let copied = finishes(copy(&session, "object", input(&data()), true, None)).await;
    assert!(copied.is_err());
    assert_eq!(store.seen.ends(), (1, 1));
}

/// Both tries end before the upload is aborted.
#[tokio::test(start_paused = true)]
async fn a_stream_that_fails_beside_a_second_try_leaves_nothing() {
    let refused = |part, _| match part {
        LATE => Try::Silent,
        // It is still on its way when the late one has its second try.
        PARTS => Try::Refused(5),
        _ => Try::Answer(0),
    };
    let silent = |part, _| match part {
        LATE => Try::Silent,
        _ => Try::Answer(0),
    };
    for interrupt in [false, true] {
        let (store, session) = upload(if interrupt { silent } else { refused }, 1);
        let memory = session.window.free();
        let data = data();
        let stop = async {
            while store.seen.tries.lock().unwrap().get(&LATE) != Some(&2) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if interrupt {
                session.interrupt();
            }
        };
        let copied = copy(&session, "object", input(&data), true, None);
        let copied = finishes(async { tokio::join!(copied, stop).0 }).await;
        assert!(copied.is_err());
        assert_eq!(store.seen.tries(LATE), 2);
        assert_eq!(store.seen.ends(), (0, 1), "{interrupt}");
        assert!(store.seen.object.lock().unwrap().is_none());
        assert_eq!(store.seen.sending.load(Relaxed), 0);
        assert_eq!(session.window.free(), memory);
    }
}

/// A part that came twice keeps its room until the service has the object, or the
/// producer has given it up.
#[tokio::test(start_paused = true)]
async fn a_part_that_came_twice_stays_in_memory_until_the_producer_commits() {
    use std::os::fd::OwnedFd;
    for commits in [true, false] {
        let (store, session) = upload(silent, 1);
        let memory = session.window.free();
        let (commit, mut acknowledge) = std::io::pipe().unwrap();
        let commit = File::from(OwnedFd::from(commit));
        let data = data();
        let copied = copy(&session, "object", input(&data), true, Some(commit));
        let producer = async {
            // The clock stands still while syq reads the other end of the pipe.
            while store.seen.parts.lock().unwrap().len() < PARTS
                || store.seen.sending.load(Relaxed) > 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            while session.window.free() + PART as u64 != memory {
                tokio::task::yield_now().await;
            }
            assert_eq!(store.seen.ends(), (0, 0));
            if commits {
                acknowledge.write_all(b"C").unwrap();
            }
            drop(acknowledge);
        };
        let (copied, ()) = tokio::join!(copied, producer);
        assert_eq!(copied.is_ok(), commits);
        assert_eq!(store.seen.tries(LATE), 2);
        let ends = if commits { (1, 0) } else { (0, 1) };
        assert_eq!(store.seen.ends(), ends);
        assert_eq!(session.window.free(), memory);
    }
}

/// The parts of another stream may still need the room, and go on beside a late one.
#[tokio::test(start_paused = true)]
async fn a_second_try_waits_until_all_streams_are_read() {
    let late = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Answer(20),
        _ => Try::Answer(0),
    };
    for other_ends in [false, true] {
        let (store, session) = upload(late, 2);
        if other_ends {
            drop(session.ends());
        }
        finishes(copy(&session, "object", input(&data()), true, None))
            .await
            .unwrap();
        assert_eq!(store.seen.tries(LATE), 1 + usize::from(other_ends));
    }
}

/// The user may not want a request that is not needed, or has set how many there are.
#[tokio::test]
async fn streams_have_second_tries_only_where_files_do() {
    for (options, second_tries) in [
        (&["--s3-retries=1"][..], true),
        (&["--s3-retries=0"], false),
        (&["--performance-tuning=s3-requests=8"], false),
        (&["--resource-limits=bandwidth=1M"], false),
    ] {
        let mut argv = vec!["cp", "--quiet", "--src-fd", "0"];
        argv.extend(["--to", "s3://fixture", "--as", "object"]);
        argv.extend(options);
        let argv: Vec<_> = argv.into_iter().map(Into::into).collect();
        let args = Args::parse_args(&argv).unwrap();
        let controls = Controls::new(&args, Report::start(&args).unwrap());
        let mut options = args.storage.options.unwrap();
        options.endpoint = Some("http://127.0.0.1:1".into());
        options.region = Some("fixture".into());
        let session = Session::connect(options, &controls, 1, 1, usize::MAX, None);
        let window = session.await.unwrap().window.clone();
        assert_eq!(window.requests.is_followed(), second_tries, "{argv:?}");
    }
}
