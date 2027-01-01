//! A part of a stream's upload gets stuck or is not answered, and has a second try.
use super::*;
use aws_smithy_runtime_api::client::{
    http::{HttpConnector, HttpConnectorFuture},
    orchestrator::{HttpRequest, HttpResponse},
    result::ConnectorError,
};
use aws_smithy_types::body::SdkBody;
use http_body_util::BodyExt as _;
use std::future::Future;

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
    /// None does, so the client gives it up in the end.
    Silent,
    /// The connection takes no more than its first megabytes. The client gives it up as well.
    Stuck,
    /// The service refuses it so many seconds after all of it, for good or with a 500.
    Refused(u64),
    Fails(u64),
    /// It is refused at once, as there are too many.
    Busy,
}
/// As the client does with a part for which nothing moves any more.
async fn given_up() -> Result<HttpResponse, ConnectorError> {
    tokio::time::sleep(client::HEADER_TIMEOUT).await;
    Err(ConnectorError::timeout("given up".into()))
}

/// A service with one upload. Each part that comes to it whole replaces the one before,
/// also if nobody waits for the answer.
#[derive(Clone, Debug)]
struct Store {
    /// For the number of a part, or 0 for an object in a single request, and of its try.
    script: fn(usize, usize) -> Try,
    /// The ETag of a part is different each time. The first try takes it longer than the
    /// second one, so that it has the first one in the end.
    encrypts: bool,
    /// It always says that it lacks a part.
    forgets: bool,
    /// What the destination holds already.
    existing: Option<Arc<Vec<u8>>>,
    seen: Arc<Seen>,
}
#[derive(Debug, Default)]
struct Seen {
    /// The parts that are being sent, and the most at once.
    sending: AtomicUsize,
    most: AtomicUsize,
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
    async fn part(self, number: usize, mut body: SdkBody) -> Result<HttpResponse, ConnectorError> {
        // An object in a single request is none of its parts.
        let _sending = (number > 0).then(|| {
            let sending = self.seen.sending.fetch_add(1, Relaxed) + 1;
            self.seen.most.fetch_max(sending, Relaxed);
            Sending(self.seen.clone())
        });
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
                return given_up().await;
            }
        }
        let refusal = match script {
            Try::Refused(seconds) => {
                Some((seconds, 403, "<Error><Code>AccessDenied</Code></Error>"))
            }
            Try::Fails(seconds) => {
                Some((seconds, 500, "<Error><Code>InternalError</Code></Error>"))
            }
            Try::Busy => Some((0, 503, "<Error><Code>SlowDown</Code></Error>")),
            _ => None,
        };
        if let Some((seconds, status, body)) = refusal {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            // As the interceptor of a real client does.
            tuning::attempted(Some(status), Duration::ZERO);
            return Ok(reply(status, body));
        }
        let etag = |attempt| match self.encrypts {
            true => format!("\"{number}-{attempt}\""),
            false => format!("\"{number}\""),
        };
        let stored = (etag(if attempt == 2 { 1 } else { attempt }), data);
        if number > 0 {
            self.seen.parts.lock().unwrap().insert(number, stored);
        }
        match script {
            Try::Answer(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
            _ => return given_up().await,
        }
        let mut reply = reply(200, "");
        reply.headers_mut().insert("etag", etag(attempt));
        Ok(reply)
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
        if self.existing.is_some() {
            return reply(412, "<Error><Code>PreconditionFailed</Code></Error>");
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
                "HEAD" => reply(404, ""),
                "GET" => {
                    let object = store.existing.as_deref().unwrap().clone();
                    let length = object.len().to_string();
                    let mut reply = HttpResponse::new(200.try_into().unwrap(), object.into());
                    reply.headers_mut().insert("etag", "\"existing\"");
                    reply.headers_mut().insert("content-length", length);
                    reply
                }
                "PUT" => {
                    let number = query.get("partNumber").map_or(0, |n| n.parse().unwrap());
                    store.part(number, request.into_body()).await?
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
        existing: None,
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
    session.objects = tokio::sync::Semaphore::new(streams).into();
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
async fn finishes<T>(upload: impl Future<Output = Result<T>>) -> Result<T> {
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
    for (options, rate, second_tries) in [
        (&["--s3-retries=1"][..], 0, true),
        (&["--s3-retries=1"], 1 << 20, false),
        (&["--s3-retries=0"], 0, false),
        (&["--performance-tuning=s3-requests=8"], 0, false),
        (&["--resource-limits=bandwidth=1M"], 0, false),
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
        options.provider_rate = rate;
        let session = Session::connect(options, &controls, 1, 1, usize::MAX, None);
        let window = session.await.unwrap().window.clone();
        assert_eq!(window.requests.is_followed(), second_tries, "{argv:?}");
    }
}

/// It has a second try like a whole file, so the service does not get it whole twice again.
#[tokio::test(start_paused = true)]
async fn a_part_that_goes_once_more_and_gets_stuck_has_a_second_try() {
    let stuck = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Silent,
        (LATE, 3) => Try::Stuck,
        _ => Try::Answer(0),
    };
    let (store, _) = upload(stuck, 1);
    let store = Store {
        encrypts: true,
        ..store
    };
    let session = connect(&store, 1);
    let args = arguments(true);
    let controls = Controls::new(&args, Report::start(&args).unwrap());
    let data = data();
    let copied = copy_with(&controls, &session, "object", input(&data), true, None);
    finishes(copied).await.unwrap();
    assert!(store.seen.object.lock().unwrap().as_ref() == Some(&data));
    assert_eq!((store.seen.tries(LATE), store.seen.ends()), (4, (2, 0)));
    // It counts once.
    let done = controls.progress.bytes_done.load(Relaxed);
    assert_eq!(done, data.len() as u64);
}

/// Its contents still count if the destination has an object that may have to be the same.
#[tokio::test(start_paused = true)]
async fn a_part_that_goes_once_more_is_still_compared() {
    let options = ["--if-exists", "error-if-different"].map(Into::into);
    let argv = ["cp", "--quiet", "--src-fd", "0"].map(Into::into);
    let to = ["--to", "s3://fixture", "--as", "object"].map(Into::into);
    let args = Args::parse_args(&[&argv[..], &to, &options].concat()).unwrap();
    let data = data();
    for same in [true, false] {
        let mut existing = data.clone();
        existing[(LATE - 1) * PART] ^= u8::from(!same);
        let (store, _) = upload(silent, 1);
        let store = Store {
            encrypts: true,
            existing: Some(existing.into()),
            ..store
        };
        let session = connect(&store, 1);
        let controls = Controls::new(&args, Report::start(&args).unwrap());
        let copied = copy_with(&controls, &session, "object", input(&data), true, None);
        let copied = finishes(copied).await;
        assert_eq!(copied.is_ok(), same, "{copied:?}");
        assert_eq!(store.seen.tries(LATE), 3);
        assert_eq!(store.seen.ends(), (2, 1));
        assert!(store.seen.object.lock().unwrap().is_none());
    }
}

/// A session of a mapping whose uploads share so many `connections` of a helper.
fn through_helper(script: fn(usize, usize) -> Try, connections: usize) -> (Store, Session) {
    let (store, mut session) = upload(script, 1);
    let mut window = Window::new(&session.options, 1, 1, None, None);
    window.follow(Arc::default());
    window.helper = Some(Arc::new(tokio::sync::Semaphore::new(connections)));
    session.window = Arc::new(window);
    (store, session)
}

/// A second try takes a connection of the helper only if one is free.
#[tokio::test(start_paused = true)]
async fn second_tries_leave_the_connections_of_a_helper_to_the_others() {
    // The last two wait at the same time.
    let silent = |part, attempt| match (part, attempt) {
        (LATE | PARTS, 1) => Try::Answer(20),
        _ => Try::Answer(0),
    };
    let fails = |part, attempt| match (part, attempt) {
        (LATE | PARTS, 1) => Try::Fails(5),
        _ => Try::Answer(0),
    };
    let data = data();
    for (script, connections, tries) in [
        (silent as fn(usize, usize) -> Try, 2, 1),
        (silent, 3, 2),
        (fails, 2, 2),
        (fails, 1, 2),
    ] {
        let (store, session) = through_helper(script, connections);
        let copied = copy(&session, "object", input(&data), true, None);
        let copied = tokio::time::timeout(Duration::from_secs(60), copied).await;
        copied.expect("it waits forever").unwrap();
        assert!(store.seen.object.lock().unwrap().as_ref() == Some(&data));
        let most = store.seen.tries(LATE).max(store.seen.tries(PARTS));
        assert_eq!(most, tries, "{connections}");
        assert!(store.seen.most.load(Relaxed) <= connections);
        let helper = session.window.helper.as_ref().unwrap();
        assert_eq!(helper.available_permits(), connections);
    }

    // One that has failed leaves its connection while the first one goes on.
    let fails = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Answer(20),
        (LATE, _) => Try::Fails(0),
        _ => Try::Answer(0),
    };
    let (store, session) = through_helper(fails, 2);
    let copied = copy(&session, "object", input(&data), true, None);
    let looks = async {
        while store.seen.tries.lock().unwrap().get(&LATE) != Some(&2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(store.seen.sending.load(Relaxed), 1);
        let helper = session.window.helper.as_ref().unwrap();
        assert_eq!(helper.available_permits(), 1);
    };
    let (copied, ()) = finishes(async { Ok(tokio::join!(copied, looks)) })
        .await
        .unwrap();
    copied.unwrap();
}

/// An object that takes a single request was read as well.
#[tokio::test(start_paused = true)]
async fn a_short_stream_does_not_hold_up_the_second_tries_of_another() {
    let (store, session) = upload(
        |part, attempt| match (part, attempt) {
            (0, _) => Try::Answer(40),
            _ => silent(part, attempt),
        },
        2,
    );
    let (long, short) = (data(), input(b"short"));
    let long = copy(&session, "object", input(&long), true, None);
    let short = copy(&session, "short", short, true, None);
    let (long, short) = tokio::join!(finishes(long), short);
    long.unwrap();
    short.unwrap();
    assert_eq!((store.seen.tries(LATE), store.seen.tries(0)), (2, 1));
}

/// A stream that is over does not stand for one that is still read.
#[tokio::test(start_paused = true)]
async fn streams_that_are_over_count_once() {
    let late = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Answer(20),
        _ => Try::Answer(0),
    };
    let (store, session) = upload(late, 3);
    copy(&session, "short", input(b"short"), true, None)
        .await
        .unwrap();
    drop(session.ends());
    finishes(copy(&session, "object", input(&data()), true, None))
        .await
        .unwrap();
    assert_eq!(store.seen.tries(LATE), 1);
}

/// It may have completed the upload the first time, and lost the answer to that.
#[tokio::test(start_paused = true)]
async fn a_part_that_cannot_go_once_more_may_belong_to_a_complete_object() {
    let gone = |part, attempt| match (part, attempt) {
        (LATE, 3) => Try::Refused(0),
        _ => silent(part, attempt),
    };
    let (store, _) = upload(gone, 1);
    let store = Store {
        encrypts: true,
        ..store
    };
    let session = connect(&store, 1);
    let copied = finishes(copy(&session, "object", input(&data()), true, None)).await;
    let error = format!("{:#}", copied.unwrap_err());
    assert!(error.contains("destination may have completed"), "{error}");
    assert!(error.contains("AccessDenied"), "{error}");
}

/// A stream may send nothing else that shows how far away the service is.
#[tokio::test(start_paused = true)]
async fn opening_a_connection_shows_when_a_part_is_late() {
    let late = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Answer(1),
        _ => Try::Answer(0),
    };
    for (round, tries) in [(None, 1), (Some(Duration::from_millis(10)), 2)] {
        let (store, mut session) = upload(late, 1);
        let control = tuning::ControlSamples::default();
        if let Some(round) = round {
            control.ahead.set_round(round);
        }
        let window = Window::new(&session.options, 1, 1, None, None);
        window.follow(Arc::new(control));
        session.window = Arc::new(window);
        finishes(copy(&session, "object", input(&data()), true, None))
            .await
            .unwrap();
        assert_eq!(store.seen.tries(LATE), tries, "{round:?}");
    }
}

/// Whatever becomes of second tries, nothing waits for a part without an end.
#[tokio::test(start_paused = true)]
async fn a_part_that_never_ends_goes_again() {
    let second_is_refused = |part, attempt: usize| match (part, attempt) {
        (LATE, 1) => Try::Silent,
        (LATE, 2) => Try::Busy,
        _ => Try::Answer(0),
    };
    let both_get_stuck = |part, attempt| match (part, attempt) {
        (LATE, 1 | 2) => Try::Stuck,
        _ => Try::Answer(0),
    };
    // With so few at once, syq can't tell that the others are done.
    let gets_stuck = |part, attempt| match (part, attempt) {
        (LATE, 1) => Try::Stuck,
        _ => Try::Answer(0),
    };
    let repair = |part, attempt| match (part, attempt) {
        (LATE, 1 | 3) => Try::Silent,
        (LATE, 4) => Try::Fails(0),
        _ => Try::Answer(0),
    };
    let data = data();
    for (case, script, most, tries) in [
        (
            "second is refused",
            second_is_refused as fn(usize, usize) -> Try,
            None,
            3,
        ),
        ("both get stuck", both_get_stuck, None, 3),
        ("few", gets_stuck, Some(2), 2),
        ("repair", repair, None, 5),
    ] {
        let (store, _) = upload(script, 1);
        let store = Store {
            encrypts: case == "repair",
            ..store
        };
        let mut session = connect(&store, 1);
        let window = Window::new(&session.options, 1, 1, None, most);
        window.follow(Arc::default());
        session.window = Arc::new(window);
        let copied = copy(&session, "object", input(&data), true, None);
        let copied = tokio::time::timeout(Duration::from_secs(90), copied).await;
        copied.expect(case).unwrap();
        assert!(store.seen.object.lock().unwrap().as_ref() == Some(&data));
        assert_eq!(store.seen.tries(LATE), tries, "{case}");
    }
}

/// The same with a fixed request count, for which there are no second tries. If the service
/// answers none, the copy fails.
#[tokio::test(start_paused = true)]
async fn a_part_goes_again_without_second_tries_until_there_are_no_retries_left() {
    let never = |part, _| match part {
        LATE => Try::Silent,
        _ => Try::Answer(0),
    };
    let data = data();
    for (script, encrypts, tries) in [
        (silent as fn(usize, usize) -> Try, false, 2),
        // The service has the first one in the end, and lacks the one that it has answered.
        (silent, true, 3),
        (never, false, 3),
    ] {
        let (store, _) = upload(script, 1);
        let store = Store { encrypts, ..store };
        let mut session = connect(&store, 1);
        session.window = Arc::new(Window::new(&session.options, 1, 1, None, None));
        session.options.retries = 2;
        let began = tokio::time::Instant::now();
        let copied = copy(&session, "object", input(&data), true, None).await;
        let (ends, ok) = match (encrypts, tries) {
            (true, _) => ((2, 0), true),
            (false, 2) => ((1, 0), true),
            _ => ((0, 1), false),
        };
        assert_eq!(copied.is_ok(), ok, "{copied:?}");
        assert_eq!(store.seen.tries(LATE), tries);
        // With the pauses before the retries.
        let limit = client::HEADER_TIMEOUT * (tries as u32) + Duration::from_secs(10);
        assert!(began.elapsed() < limit, "{:?}", began.elapsed());
        assert_eq!(store.seen.ends(), ends);
    }
}
