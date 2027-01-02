use super::*;
use crate::s3::{
    client::{upload_try, Socket},
    stall::{in_flight, InFlight, Line},
    tuning::{is_second_try, tries, ControlSamples},
};
use aws_sdk_s3::operation::put_object::PutObjectError;
use aws_smithy_runtime_api::client::orchestrator::HttpRequest;
use aws_smithy_types::body::SdkBody;
use std::io::Read as _;
use std::{
    cell::Cell,
    io::Write as _,
    net::{TcpListener, TcpStream},
};

/// What the service does with an attempt at a file that it has.
#[derive(Clone, Copy, Debug)]
enum Does {
    /// It answers after so many milliseconds, or never.
    Answers(u64),
    Never,
    /// It says after so many that something has its name, or that somebody else has done something
    /// to that at the same moment.
    Refuses(u64),
    Conflicts(u64),
    /// It fails after so many, or has too much to do, or does not allow it.
    Fails(u64),
    Busy(u64),
    Denies(u64),
    /// The file has changed when it is read for this one, after so many.
    Changed(u64),
    /// It has not got everything yet.
    Waits,
    /// It gets the last of it only after so many milliseconds, and answers after so many more.
    Gets(u64, u64),
    /// Its answer comes after so many, and takes half a second to get through here.
    Comes(u64),
    /// Other requests go by the same connection, and get something all the time. This one does not.
    Shares,
}
use Does::*;

/// The uploads of a copy.
struct Files {
    budget: Arc<Budget>,
    began: Instant,
    /// A second attempt takes a new connection.
    takes_new: bool,
    /// The service refuses a file once something has its name.
    on_condition: bool,
    /// Whether the connection of each attempt was reset, once nobody waits for that any more.
    resets: std::cell::RefCell<Vec<bool>>,
}
struct Connected<'a>(&'a Files, Socket);
impl Drop for Connected<'_> {
    fn drop(&mut self) {
        self.0.resets.borrow_mut().push(self.1.is_given_up());
    }
}
impl Files {
    /// So many others were answered after `usual`.
    fn new(others: usize, usual: Duration) -> Self {
        Self::with(Budget::new(None, None), others, usual)
    }
    fn with(budget: Budget, others: usize, usual: Duration) -> Self {
        let budget = Arc::new(budget);
        budget.configure(64, 256, false);
        let control = ControlSamples::default();
        control.observe(Duration::from_millis(5));
        budget.follow(Arc::new(control), || (0, 0));
        for _ in 0..others {
            budget.new_file_waited(1 << 20, Some(usual));
        }
        Self {
            budget,
            began: Instant::now(),
            takes_new: true,
            on_condition: true,
            resets: Default::default(),
        }
    }
    /// The service is a `round` trip away. So many `others` of a megabyte are there already, and
    /// `left` files are not. All began at the same time, each over a connection of its own.
    fn far(budget: Budget, round: u64, others: usize, left: u64) -> Self {
        let budget = Arc::new(budget);
        budget.configure(64, 256, false);
        let (control, round) = (ControlSamples::default(), Duration::from_millis(round));
        control.observe(round);
        control.ahead.set_round(round);
        budget.follow(Arc::new(control), || (0, 0));
        budget.expect_files(others);
        let under_way = (0..others + left as usize).map(|_| budget.file_under_way());
        let under_way: Vec<_> = under_way.collect();
        for other in under_way.into_iter().take(others) {
            budget.new_file_waited(1 << 20, Some(USUAL));
            budget.carried(1 << 20);
            drop(other);
            budget.file_settled();
        }
        budget.unfinished.store(left, Relaxed);
        Self {
            budget,
            began: Instant::now(),
            takes_new: false,
            on_condition: true,
            resets: Default::default(),
        }
    }
    /// Upload one for which the service does this. Returns which attempt was answered, or the
    /// error, how many there were, and after how many milliseconds.
    async fn upload(&self, does: &[Does]) -> (Result<usize, String>, usize, u128) {
        let slot = self.budget.acquire().await;
        self.upload_in(&slot, IfSilent::GoesTwice, does).await
    }
    async fn upload_in(
        &self,
        slot: &Permit,
        if_silent: IfSilent,
        does: &[Does],
    ) -> (Result<usize, String>, usize, u128) {
        let sent = Cell::new(0);
        let send = |_| {
            let attempt = sent.get() + 1;
            sent.set(attempt);
            service(self, attempt, does[attempt - 1])
        };
        let uploads = slot.run(slot.upload_file(1 << 20, if_silent, self.on_condition, send));
        let result = match Doubled::current() {
            Some(_) => uploads.await,
            None => upload_try((0, false), Next::Retries, uploads).await,
        };
        let result = match result {
            Ok(result) => result,
            Err(error) => return (Err(error.to_string()), sent.get(), self.took()),
        };
        let result = result.map_err(|error| {
            if fails_condition(&error) {
                return "refused".to_owned();
            }
            match error.raw_response() {
                Some(response) => response.status().to_string(),
                None => format!("{:?}", anyhow::Error::from(error)),
            }
        });
        (result, sent.get(), self.took())
    }
    fn took(&self) -> u128 {
        self.began.elapsed().as_millis()
    }
}
async fn service(files: &Files, attempt: usize, does: Does) -> Sent<usize, PutObjectError> {
    assert_eq!(is_second_try(), attempt == 2 && files.takes_new);
    if let Changed(ms) = does {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        anyhow::bail!("the source has changed");
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    // The system would give the other end more and more room otherwise.
    socket2::SockRef::from(&listener).set_recv_buffer_size(64 << 10)?;
    let mut stream = TcpStream::connect(listener.local_addr()?)?;
    let (mut peer, _) = listener.accept()?;
    let mut request = HttpRequest::new(SdkBody::empty());
    request.set_method("PUT").unwrap();
    request.set_uri("https://service/bucket/file")?;
    let counted = in_flight(&mut request, tries());
    let InFlight::Upload(upload) = &counted else {
        panic!("it is no upload");
    };
    let mut left = 0;
    if matches!(does, Waits | Gets(..)) {
        // More than the system can send while nobody reads it. It can still move some to the other
        // end after it has taken no more.
        stream.set_nonblocking(true)?;
        let mut full = 0;
        while full < 5 {
            full += 1;
            while let Ok(written) = stream.write(&[0; 1 << 20]) {
                (left, full) = (left + written, 0);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let connected = Connected(files, Socket::on(&stream));
    let line = match does {
        Shares => Line::Shared,
        _ => Line::Known,
    };
    upload.goes_by(line(connected.1.clone()), true);
    let after = |ms| tokio::time::sleep(Duration::from_millis(ms));
    match does {
        Answers(ms) => after(ms).await,
        Comes(ms) => {
            after(ms).await;
            upload.lets_go();
            after(500).await;
        }
        Shares => loop {
            after(1900).await;
            peer.write_all(b"ping")?;
        },
        Gets(sending, ms) => {
            after(sending).await;
            peer.read_exact(&mut vec![0; left])?;
            // The system can take a moment to confirm the last of it.
            std::thread::sleep(Duration::from_millis(20));
            after(ms).await;
        }
        Refuses(ms) | Conflicts(ms) | Fails(ms) | Busy(ms) | Denies(ms) => {
            after(ms).await;
            let status = match does {
                Refuses(_) => 412,
                Conflicts(_) => 409,
                Fails(_) => 500,
                Busy(_) => 503,
                _ => 403,
            };
            // As the interceptor of a real client does.
            crate::s3::tuning::attempted(Some(status), Duration::ZERO);
            let response = HttpResponse::new(status.try_into().unwrap(), SdkBody::empty());
            let error = aws_sdk_s3::error::ErrorMetadata::builder();
            let error = match does {
                Conflicts(_) => error.code("ConditionalRequestConflict"),
                _ => error,
            };
            let error = PutObjectError::generic(error.build());
            return Ok(Err(SdkError::service_error(error, response)));
        }
        Never | Waits | Changed(_) => std::future::pending().await,
    }
    crate::s3::tuning::attempted(Some(200), Duration::ZERO);
    Ok(Ok(attempt))
}
const USUAL: Duration = Duration::from_millis(80);

#[tokio::test(start_paused = true)]
async fn a_file_that_gets_no_answer_has_a_second_attempt() {
    for (others, usual, least) in [
        (50, USUAL, 1000),
        (50, Duration::from_millis(20), 1000),
        // So long is usual there.
        (50, Duration::from_millis(400), 1600),
        (1, USUAL, 1000),
        // Nobody knows what is.
        (0, USUAL, 5000),
    ] {
        let files = Files::new(others, usual);
        let (result, attempts, took) = files.upload(&[Never, Answers(90)]).await;
        assert_eq!((result, attempts), (Ok(2), 2));
        assert!((least + 90..least + 700).contains(&took), "{others} {took}");
        assert_eq!(files.budget.state.lock().unwrap().active, 0);
    }
    // Much smaller ones do not tell either.
    let files = Files::new(0, USUAL);
    for _ in 0..50 {
        files
            .budget
            .new_file_waited(1000, Some(Duration::from_millis(2)));
    }
    let (result, _, took) = files.upload(&[Never, Answers(90)]).await;
    assert_eq!(result, Ok(2));
    assert!((5090..5700).contains(&took), "{took}");
}

#[tokio::test(start_paused = true)]
async fn the_first_answer_counts() {
    let refused = || Err("refused".to_owned());
    for (does, answers, attempts) in [
        // Nobody needs another.
        ([Answers(900), Never], Ok(1), 1),
        ([Answers(1500), Never], Ok(1), 2),
        // One of them was stored before the other one.
        ([Refuses(1500), Answers(900)], Ok(2), 2),
        ([Answers(1800), Refuses(100)], Ok(1), 2),
        // The answer to the one that was stored got lost.
        ([Never, Refuses(100)], refused(), 2),
        ([Refuses(1500), Never], refused(), 2),
        ([Refuses(1500), Refuses(900)], refused(), 2),
        ([Refuses(1500), Fails(900)], refused(), 2),
        ([Fails(1500), Refuses(900)], refused(), 2),
        // While one goes on, it does not matter that the other one has failed.
        ([Fails(1500), Answers(900)], Ok(2), 2),
        ([Busy(1500), Answers(900)], Ok(2), 2),
        ([Conflicts(1500), Answers(900)], Ok(2), 2),
        ([Denies(1500), Answers(900)], Ok(2), 2),
        ([Answers(1800), Denies(100)], Ok(1), 2),
        ([Never, Changed(0)], Err("the source has changed".into()), 2),
        (
            [Refuses(1500), Changed(900)],
            Err("the source has changed".into()),
            2,
        ),
        // A usual retry is better than to wait for a silent one.
        ([Never, Fails(100)], Err("500".into()), 2),
        ([Never, Busy(100)], Err("503".into()), 2),
        ([Never, Conflicts(100)], Err("409".into()), 2),
        ([Fails(1500), Fails(900)], Err("500".into()), 2),
    ] {
        let files = Files::new(50, USUAL);
        let (result, sent, took) = files.upload(&does).await;
        assert_eq!((&result, sent), (&answers, attempts), "{does:?}");
        assert!(took < 3000, "{does:?} {took}");
        let state = files.budget.state.lock().unwrap();
        let left = (state.active, state.refused, state.silent.seconds);
        assert_eq!(left, (0, 0, 0), "{does:?}");
    }
}

/// An error that says nothing about the other attempt leaves that all of its time.
#[tokio::test(start_paused = true)]
async fn another_error_ends_only_its_own_attempt() {
    for (does, answers) in [
        ([Answers(20_000), Denies(100)], Ok(1)),
        ([Denies(1500), Answers(20_000)], Ok(2)),
        ([Never, Denies(100)], Err("no answer for 30 s")),
        ([Denies(1500), Never], Err("no answer for 30 s")),
    ] {
        let files = Files::new(50, USUAL);
        let (result, sent, _) = files.upload(&does).await;
        assert_eq!(sent, 2, "{does:?}");
        match (result, answers) {
            (Err(error), Err(says)) => assert!(error.contains(says), "{does:?} {error}"),
            (result, answers) => assert_eq!(result.ok(), answers.ok(), "{does:?}"),
        }
    }
}

/// The time to send a file says nothing about how long the service takes.
#[tokio::test(start_paused = true)]
async fn what_is_usual_counts_from_when_the_service_has_a_file() {
    let files = Files::new(0, USUAL);
    for _ in 0..4 {
        let (result, ..) = files.upload(&[Gets(10_100, 80)]).await;
        assert_eq!(result, Ok(1));
    }
    let answers = |files: &Files| files.budget.state.lock().unwrap().silent.answers.usual(1);
    let usual = answers(&files).unwrap();
    assert!(
        usual >= Duration::from_millis(80) && usual <= LOOKS,
        "{usual:?}"
    );
    // Nor does it bring a second attempt any sooner.
    let (result, sent, _) = files.upload(&[Gets(30_000, 500)]).await;
    assert_eq!((result, sent), (Ok(1), 1));
}

/// If no retry follows, a silent attempt can still be answered. Another one that fails does not
/// end it then.
#[tokio::test(start_paused = true)]
async fn on_the_last_try_the_first_attempt_goes_on() {
    // This one has as long as any, but is not the last one.
    let files = Files::new(50, USUAL);
    let upload = files.upload(&[Never, Fails(100)]);
    let (result, ..) = upload_try((1, true), Next::Retries, upload).await;
    assert_eq!(result, Err("500".into()));
    for second in [Fails(100), Busy(100), Conflicts(100)] {
        let files = Files::new(50, USUAL);
        let does = [Answers(60_000), second];
        let (result, sent, _) = upload_try((1, true), Next::Nothing, files.upload(&does)).await;
        assert_eq!((result, sent), (Ok(1), 2), "{second:?}");
    }
}

/// The usual retries follow. The time for an answer is as for a part, from when the last attempt
/// began.
#[tokio::test(start_paused = true)]
async fn an_upload_fails_if_no_attempt_is_answered_for_long() {
    let others = |usual| Files::new(50, Duration::from_millis(usual));
    let fixed = |others| Files::with(Budget::new(Some(8), None), others, USUAL);
    let last = u32::MAX;
    for (files, failed, second, least) in [
        (others(80), 0, Some(1), 30),
        (others(80), 1, Some(1), 60),
        (others(80), last, Some(1), 1200),
        (others(2000), 0, Some(8), 30),
        // It is over before there would be another attempt.
        (others(8000), 0, None, 32),
        (others(50_000), 0, None, 200),
        // Nobody knows what is usual.
        (Files::new(0, USUAL), 0, Some(5), 1200),
        // There are no second attempts.
        (fixed(50), 0, None, 30),
        (fixed(0), 0, None, 1200),
    ] {
        let began = Instant::now();
        let upload = files.upload(&[Never, Never]);
        let next = match failed == last {
            true => Next::Nothing,
            false => Next::Retries,
        };
        let (result, sent, _) = upload_try((failed, failed == last), next, upload).await;
        let (error, took) = (result.unwrap_err(), began.elapsed().as_secs());
        let says = format!("no answer for {least} s");
        assert!(error.contains(&says), "{error}");
        assert_eq!(sent, 1 + usize::from(second.is_some()), "{least}");
        let least = least + second.unwrap_or(0);
        assert!((least..least + 3).contains(&took), "{least} {took}");
    }
    // The copy has another way, so it does not wait for long, though nobody knows what is usual.
    let began = Instant::now();
    let upload = Files::new(0, USUAL);
    let upload = upload.upload(&[Never, Never]);
    let (result, sent, _) = upload_try((0, false), Next::OtherWay, upload).await;
    assert!(result.unwrap_err().contains("no answer for 30 s"));
    assert_eq!((sent, began.elapsed().as_secs()), (2, 35));
    // If that happens to many, it may take the others as long.
    let files = Files::new(16, USUAL);
    for _ in 0..20 {
        let upload = files.upload(&[Never, Never]);
        assert!(upload.await.0.is_err());
    }
    let (result, ..) = files.upload(&[Answers(100_000)]).await;
    assert_eq!(result, Ok(1));
}

/// The time in which this process was paused does not count. The answer may be there by now.
#[tokio::test(start_paused = true)]
async fn a_pause_is_no_wait() {
    let files = Files::new(50, USUAL);
    let hour = Duration::from_secs(60 * 60);
    let pause = async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        tokio::time::advance(hour).await;
    };
    let (upload, ()) = tokio::join!(files.upload(&[Never, Answers(0)]), pause);
    assert_eq!((upload.0, upload.1), (Ok(2), 2));
    let after = upload.2 - hour.as_millis() - 600;
    assert!((500..1000).contains(&after), "{after}");
}

/// Nor does it say how long the service takes, if it has answered others meanwhile.
#[tokio::test(start_paused = true)]
async fn a_pause_is_not_usual() {
    let files = Files::new(0, USUAL);
    for _ in 0..4 {
        let pause = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            tokio::time::advance(Duration::from_secs(60 * 60)).await;
        };
        let (upload, ()) = tokio::join!(files.upload(&[Answers(600)]), pause);
        assert_eq!(upload.0, Ok(1));
    }
    let began = Instant::now();
    assert_eq!(files.upload(&[Never, Answers(0)]).await.0, Ok(2));
    let took = began.elapsed();
    assert!(took < Duration::from_secs(8), "{took:?}");
}

/// It is not silent as long as a slow line still takes the second attempt.
#[tokio::test(start_paused = true)]
async fn the_second_attempt_has_the_time_that_it_takes_to_send() {
    let files = Files::new(50, USUAL);
    let (result, sent, _) = files.upload(&[Never, Gets(90_000, 50)]).await;
    assert_eq!((result, sent), (Ok(2), 2));
}

/// Those that have to wait for their turn hear of each one that is done. They go on looking.
#[tokio::test(start_paused = true)]
async fn a_file_is_given_up_while_others_come_and_go() {
    // There is a second attempt under way, and none is left for this one.
    let files = Files::new(1, USUAL);
    files.budget.state.lock().unwrap().silent.came_twice = true;
    let began = Instant::now();
    let others = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            files.budget.second_done.notify_waiters();
        }
    };
    let (result, sent, _) = tokio::select! {
        upload = files.upload(&[Never]) => upload,
        () = others => unreachable!(),
    };
    assert!(result.unwrap_err().contains("no answer for 30 s"));
    assert_eq!((sent, began.elapsed().as_secs()), (1, 30));
}

/// It may be on a slow line, or replace something, or others may still be under way.
#[tokio::test(start_paused = true)]
async fn nothing_else_has_a_second_attempt() {
    let day = Duration::from_secs(24 * 60 * 60);
    let files = Files::new(50, USUAL);
    let slow = tokio::time::timeout(day, files.upload(&[Waits]));
    assert!(slow.await.is_err());
    let slot = files.budget.acquire().await;
    let other = files.upload_in(&slot, IfSilent::Waits, &[Never]);
    assert!(tokio::time::timeout(day, other).await.is_err());
    drop(slot);

    let files = Files::new(50, USUAL);
    let other = async {
        let other = in_flight(&mut HttpRequest::new(SdkBody::empty()), None);
        tokio::time::sleep(Duration::from_secs(20)).await;
        drop(other);
    };
    let (upload, ()) = tokio::join!(files.upload(&[Never, Answers(0)]), other);
    assert!((20_000..20_500).contains(&upload.2), "{}", upload.2);
}

/// Another batch may begin meanwhile.
#[tokio::test(start_paused = true)]
async fn second_attempts_of_the_last_batch_still_count() {
    let files = Files::new(50, USUAL);
    let next = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        files.budget.configure(64, 256, false);
        assert_eq!(files.budget.state.lock().unwrap().silent.seconds, 1);
    };
    let (upload, ()) = tokio::join!(files.upload(&[Never, Answers(3000)]), next);
    assert_eq!(upload.0, Ok(2));
    assert_eq!(files.budget.state.lock().unwrap().silent.seconds, 0);
}

#[tokio::test(start_paused = true)]
async fn few_files_are_sent_twice() {
    // At most three at a time, each of which takes a second.
    let files = Files::new(100, USUAL);
    let uploads = (0..6).map(|_| files.upload(&[Never, Answers(1000)]));
    let uploads = futures_util::future::join_all(uploads).await;
    let took: Vec<_> = uploads.iter().map(|(_, _, took)| took / 1000).collect();
    assert_eq!(took, [2, 2, 2, 3, 3, 3]);
    // The next ones go as soon as one is done.
    for (second, least) in [(Answers(40), 1800), (Refuses(40), 2800)] {
        let files = Files::new(1000, USUAL);
        let does = [Never, second];
        let uploads = (0..60).map(|_| files.upload(&does));
        let uploads = futures_util::future::join_all(uploads).await;
        let last = uploads.iter().map(|(_, _, took)| *took).max().unwrap();
        assert!((least..least + 400).contains(&last), "{second:?} {last}");
    }
    // At most an eighth of what was sent may be in vain, and always one.
    for (others, twice) in [(0, 1), (7, 1), (16, 3), (40, 6)] {
        let files = Files::new(others, USUAL);
        let uploads = (0..6).map(|_| files.upload(&[Never, Denies(0)]));
        let uploads = futures_util::future::join_all(uploads).await;
        let second = uploads.iter().filter(|(_, sent, _)| *sent == 2).count();
        assert_eq!(second, twice, "{others}");
    }
    // Also if all requests that may be in flight are silent, unless the user has set the limit.
    for (ceiling, second) in [(None, 2), (Some(64), 1)] {
        let files = Files::with(Budget::new(None, ceiling), 1000, USUAL);
        let uploads = (0..100).map(|_| files.upload(&[Never, Answers(40)]));
        let uploads = futures_util::future::join_all(uploads);
        let uploads = tokio::time::timeout(Duration::from_secs(20), uploads).await;
        assert_eq!(uploads.is_ok(), second == 2, "{ceiling:?}");
    }
    // The ones that are stored are not, nor those that tell that the first one was.
    for (others, second) in [(0, Answers(40)), (16, Answers(40)), (16, Refuses(40))] {
        let files = Files::new(others, USUAL);
        let does = [Never, second];
        let uploads = (0..60).map(|_| files.upload(&does));
        let uploads = futures_util::future::join_all(uploads).await;
        assert!(uploads.iter().all(|(_, sent, _)| *sent == 2), "{others}");
        let last = uploads.iter().map(|(_, _, took)| *took).max().unwrap();
        assert!(last < 9000, "{others} {last}");
    }
}

/// Those that were refused count towards a limit of the user's, as they come back.
#[tokio::test(start_paused = true)]
async fn a_second_attempt_keeps_to_the_limit_of_the_user() {
    let files = Files::with(Budget::new(None, Some(3)), 50, USUAL);
    let refused = async {
        let slot = files.budget.acquire().await;
        let wait = Duration::from_secs(20);
        slot.run(async {
            crate::s3::tuning::attempted(Some(503), wait);
            // The service takes as many as before again.
            {
                let mut state = files.budget.state.lock().unwrap();
                (state.pressure, state.limit) = (None, 3);
            }
            slot.back_off(wait).await;
        })
        .await;
    };
    let most = Cell::new(0);
    let counts = async {
        loop {
            let (now, waits) = {
                let state = files.budget.state.lock().unwrap();
                (state.active + state.refused, state.refused > 0)
            };
            most.set(most.get().max(now));
            assert!(!waits || now <= 3);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let does = [Never, Answers(40)];
    let uploads = async {
        // The other one goes first.
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::join!(files.upload(&does), files.upload(&does))
    };
    let ((first, second), ()) = tokio::select! {
        done = async { tokio::join!(uploads, refused) } => done,
        () = counts => unreachable!(),
    };
    assert_eq!((first.0, second.0), (Ok(2), Ok(2)));
    assert_eq!(most.get(), 3);
}

/// Where each answer takes longer than a file waits that nobody knows about, the first attempt is
/// still answered first. That tells how long it takes.
#[tokio::test(start_paused = true)]
async fn a_first_attempt_that_is_answered_late_tells_what_is_usual() {
    let files = Files::new(0, USUAL);
    // Many more could go twice.
    for _ in 0..30 {
        files
            .budget
            .state
            .lock()
            .unwrap()
            .overdue
            .sent(3 << 20, true);
    }
    let mut twice = 0;
    for _ in 0..8 {
        let (result, sent, _) = files.upload(&[Answers(8000), Answers(8000)]).await;
        assert_eq!(result, Ok(1));
        twice += sent - 1;
    }
    assert_eq!(twice, 1);
}

/// Some services store a file at once and answer late. Then a second attempt may be refused, and the
/// next request tells how long it takes.
#[tokio::test(start_paused = true)]
async fn what_is_usual_shows_after_a_refusal() {
    let files = Files::new(0, USUAL);
    let twice = Cell::new(0);
    for _ in 0..8 {
        let uploads = (0..4).map(|_| async {
            let slot = files.budget.acquire().await;
            let does = [Answers(20_000), Refuses(40)];
            let (result, sent, _) = files.upload_in(&slot, IfSilent::GoesTwice, &does).await;
            twice.set(twice.get() + sent - 1);
            if result.is_err() {
                let again = IfSilent::GoesAgain;
                let (result, sent, _) = files.upload_in(&slot, again, &[Answers(20_000)]).await;
                assert_eq!((result, sent), (Ok(1), 1));
            }
        });
        futures_util::future::join_all(uploads).await;
    }
    assert!(twice.get() <= 4, "{}", twice.get());
}

/// An answer can come in pieces, and the first of them right before the time is up.
#[tokio::test]
async fn an_answer_that_has_begun_to_come_has_time_to_get_here() {
    use aws_smithy_runtime_api::client::{
        http::{HttpClient as _, HttpConnector as _, HttpConnectorSettings},
        runtime_components::RuntimeComponentsBuilder,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/b/k", listener.local_addr().unwrap());
    // So it has 40 seconds.
    let files = Files::new(50, Duration::from_secs(10));
    let budget = files.budget.clone();
    let service = tokio::spawn(async move {
        let mut connection = listener.accept().await.unwrap().0;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(connection.read_u8().await.unwrap());
        }
        connection.read_exact(&mut [0; 100]).await.unwrap();
        // The system can take a moment to confirm the last of it.
        std::thread::sleep(Duration::from_millis(50));
        tokio::time::pause();
        tokio::time::sleep(Duration::from_millis(39_900)).await;
        connection.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
        // It also has that time if others show meanwhile that less is usual.
        for _ in 0..50 {
            budget.new_file_waited(1 << 20, Some(USUAL));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let rest = b"Content-Length: 0\r\n\r\n";
        // The client may be gone.
        let _ = connection.write_all(rest).await;
        std::future::pending::<()>().await;
    });
    let client = crate::s3::client::http_client();
    let components = RuntimeComponentsBuilder::for_tests().build().unwrap();
    let client = client.http_connector(&HttpConnectorSettings::builder().build(), &components);
    let send = |_| async {
        let request = http::Request::put(&url).header("content-length", 100);
        let request = request.body(SdkBody::from(vec![0; 100])).unwrap();
        let mut request = HttpRequest::try_from(request).unwrap();
        let _in_flight = in_flight(&mut request, tries());
        let answer = client.call(request).await;
        let answer = answer.map(|answer| answer.status().as_u16());
        Ok(answer.map_err(SdkError::<PutObjectError, HttpResponse>::dispatch_failure))
    };
    let slot = files.budget.acquire().await;
    let uploads = slot.run(slot.upload_file(1 << 20, IfSilent::GoesAgain, false, send));
    let result = upload_try((0, false), Next::Retries, uploads).await;
    assert_eq!(result.unwrap().unwrap(), 200);
    service.abort();
}

/// Those that must not have a second attempt fail after a while all the same, and come again.
#[tokio::test(start_paused = true)]
async fn a_file_can_be_given_up_without_a_second_attempt() {
    let files = Files::new(50, USUAL);
    let slot = files.budget.acquire().await;
    let (result, sent, took) = files.upload_in(&slot, IfSilent::GoesAgain, &[Never]).await;
    assert!(result.unwrap_err().contains("no answer for 30 s"));
    assert_eq!((sent, took / 1000), (1, 30));
    // The next one must not meet it at the service.
    assert_eq!(*files.resets.borrow(), [true]);
    // Unless the answer is just coming.
    let does = [Comes(29_900)];
    let (result, ..) = files.upload_in(&slot, IfSilent::GoesAgain, &does).await;
    assert_eq!(result, Ok(1));
}

/// What others get over a connection that they share with it is no answer. They keep the connection.
#[tokio::test(start_paused = true)]
async fn a_file_is_given_up_while_others_use_its_connection() {
    let files = Files::new(50, USUAL);
    let slot = files.budget.acquire().await;
    let upload = files.upload_in(&slot, IfSilent::GoesAgain, &[Shares]);
    let upload = tokio::time::timeout(Duration::from_secs(60), upload).await;
    let (result, sent, took) = upload.expect("it is given up");
    assert!(result.unwrap_err().contains("no answer for 30 s"));
    assert_eq!((sent, took / 1000), (1, 30));
    assert_eq!(*files.resets.borrow(), [false]);
}

/// Whether this system tells how much the other end of a connection takes at a time.
fn tells() -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    stream.set_nonblocking(true).unwrap();
    while stream.write(&[0; 1 << 20]).is_ok() {}
    (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(1));
        crate::conn::sending(&stream).is_some()
    })
}

/// Far away, a file that the service holds up has another attempt at once over a connection that
/// is up to speed, once no others are left.
#[tokio::test(start_paused = true)]
async fn a_file_that_is_held_up_far_away_has_a_second_attempt() {
    if !tells() {
        return;
    }
    let usual = || Budget::new(None, None);
    for (budget, round, others, left, attempts) in [
        (usual(), 100, 1, 1, 2),
        // Nearby, a few more round trips take no time.
        (usual(), 10, 1, 1, 1),
        // No other connection is up to speed.
        (usual(), 100, 0, 1, 1),
        // Another file still needs that one.
        (usual(), 100, 1, 2, 1),
        // The user's own number leaves room, or does not.
        (Budget::new(Some(2), None), 100, 1, 1, 2),
        (Budget::new(Some(1), None), 100, 1, 1, 1),
    ] {
        let files = Files::far(budget, round, others, left);
        let (result, sent, took) = files.upload(&[Gets(2000, 90), Answers(90)]).await;
        let case = format!("{round} ms, {others} others, {left} left");
        assert_eq!((result, sent), (Ok(attempts), attempts), "{case}");
        let expected = if attempts == 2 { 140..200 } else { 2090..2400 };
        assert!(expected.contains(&took), "{case}: {took}");
        let state = files.budget.state.lock().unwrap();
        assert_eq!((state.active, state.silent.seconds), (0, 0), "{case}");
        // The one that did not count comes last.
        let resets = [false, true];
        assert_eq!(*files.resets.borrow(), resets[..attempts], "{case}");
    }
}

/// Without the condition, either of them could replace what somebody else has stored since. And
/// one that is to keep what is there never goes twice.
#[tokio::test(start_paused = true)]
async fn a_file_that_is_held_up_goes_once_unless_it_is_new() {
    use IfSilent::*;
    for if_silent in [GoesTwice, GoesAgain, HelperSees, IfSilent::Waits] {
        let mut files = Files::far(Budget::new(None, None), 100, 1, 1);
        files.on_condition = false;
        let slot = files.budget.acquire().await;
        assert!(!files.budget.may_help());
        let does = [Gets(2000, 90), Answers(90)];
        let upload = files.upload_in(&slot, if_silent, &does);
        // But it counts like any other. Those that are new need to know that no others are left.
        let counts = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            files.budget.may_help()
        };
        let ((result, sent, _), counts) = tokio::join!(upload, counts);
        assert_eq!((result, sent), (Ok(1), 1), "{if_silent:?}");
        assert!(counts && files.budget.may_help(), "{if_silent:?}");
    }
}

/// It is well on its way, so another attempt that fails changes nothing.
#[tokio::test(start_paused = true)]
async fn a_file_that_is_held_up_goes_on_if_its_second_attempt_fails() {
    if !tells() {
        return;
    }
    for second in [
        Fails(50),
        Busy(50),
        Denies(50),
        Refuses(50),
        Conflicts(50),
        Never,
    ] {
        let files = Files::far(Budget::new(None, None), 100, 1, 1);
        let (result, sent, took) = files.upload(&[Gets(3000, 90), second]).await;
        assert_eq!((result, sent), (Ok(1), 2), "{second:?}");
        assert!((3090..3400).contains(&took), "{second:?}: {took}");
    }
}

/// Files that are held up send at most an eighth of the data again, or one file.
#[tokio::test(start_paused = true)]
async fn files_that_are_held_up_send_little_twice() {
    if !tells() {
        return;
    }
    for (others, seconds) in [(4, 1), (16, 2), (80, 8)] {
        let files = Files::far(Budget::new(None, None), 100, others, 8);
        let uploads = (0..8).map(|_| files.upload(&[Gets(2000, 90), Answers(90)]));
        let sent = futures_util::future::join_all(uploads).await;
        let twice = sent.iter().filter(|(_, sent, _)| *sent == 2).count();
        assert_eq!(twice, seconds, "{others}");
    }
}

/// Where the other attempts are no faster or fail, there are no more of them.
#[tokio::test(start_paused = true)]
async fn files_that_are_held_up_go_once_if_that_does_not_help() {
    if !tells() {
        return;
    }
    for fails in [Never, Conflicts(50)] {
        let files = Files::far(Budget::new(None, None), 100, 80, 1);
        for (second, attempts) in [
            (Answers(90), 2),
            (fails, 2),
            (fails, 2),
            (fails, 2),
            (fails, 1),
        ] {
            let (_, sent, _) = files.upload(&[Gets(1000, 90), second]).await;
            assert_eq!(sent, attempts, "{second:?}");
        }
    }
}

/// The last of the others may need no upload, or go in parts.
#[tokio::test(start_paused = true)]
async fn a_file_is_helped_once_the_last_of_the_others_is_done() {
    if !tells() {
        return;
    }
    let files = Files::far(Budget::new(None, None), 100, 2, 2);
    let other = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        files.budget.file_settled();
    };
    let upload = files.upload(&[Gets(3000, 90), Answers(90)]);
    let ((result, sent, took), ()) = tokio::join!(upload, other);
    assert_eq!((result, sent), (Ok(2), 2));
    assert!((590..700).contains(&took), "{took}");
}

/// Several files can be done before any of them is settled, and the last one can begin late.
#[test]
fn files_look_once_no_others_are_left() {
    let budget = Budget::new(None, None);
    budget.expect_files(4);
    let first = budget.file_under_way();
    let (second, third) = (budget.file_under_way(), budget.file_under_way());
    for done in [first, second] {
        budget.carried(1 << 20);
        drop(done);
        assert!(!budget.may_help());
    }
    let fourth = budget.file_under_way();
    assert!(budget.may_help());
    (0..2).for_each(|_| budget.file_settled());
    assert!(budget.may_help());
    drop((third, fourth));
    // Small ones do not show what a connection can do.
    let budget = Budget::new(None, None);
    budget.expect_files(2);
    let (first, _second) = (budget.file_under_way(), budget.file_under_way());
    budget.carried(200 << 10);
    drop(first);
    assert!(!budget.may_help());
}

/// However the wait for both attempts ends, nothing more of them gets to the service.
#[tokio::test(start_paused = true)]
async fn attempts_that_nobody_waits_for_are_reset() {
    if !tells() {
        return;
    }
    let second = Changed(50);
    let files = Files::far(Budget::new(None, None), 100, 1, 1);
    let (result, sent, _) = files.upload(&[Gets(3000, 90), second]).await;
    assert_eq!((result, sent), (Err("the source has changed".into()), 2));
    assert_eq!(*files.resets.borrow(), [true]);
    // Both are under way when the wait for them ends.
    let files = Files::far(Budget::new(None, None), 100, 1, 1);
    let upload = files.upload(&[Gets(3000, 90), Waits]);
    let cancelled = tokio::time::timeout(Duration::from_secs(1), upload).await;
    assert!(cancelled.is_err());
    assert_eq!(*files.resets.borrow(), [true, true]);
}

/// Nothing more of the attempt that did not count gets to the service.
#[test]
fn an_attempt_that_does_not_count_is_reset() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let mut request = HttpRequest::new(SdkBody::empty());
    request.set_method("PUT").unwrap();
    request.set_uri("https://service/bucket/file").unwrap();
    let tries = stall::Tries::default();
    let counted = in_flight(&mut request, Some(tries.clone()));
    let InFlight::Upload(upload) = &counted else {
        panic!("it is no upload");
    };
    stream.set_nonblocking(true).unwrap();
    let mut written = 0;
    while let Ok(more) = stream.write(&[0; 1 << 20]) {
        written += more;
    }
    let socket = Socket::on(&stream);
    let line = || Line::Known(socket.clone());
    // Another request may use the connection of one that has its answer.
    upload.goes_by(line(), true);
    upload.lets_go();
    tries.end_rest();
    assert!(!socket.is_given_up());
    // So may others at the same time.
    upload.goes_by(Line::Shared(socket.clone()), true);
    tries.end_rest();
    assert!(!socket.is_given_up());
    upload.goes_by(line(), true);
    tries.end_rest();
    assert!(socket.is_given_up());
    drop(stream);
    let mut got = Vec::new();
    let end = peer.read_to_end(&mut got).unwrap_err();
    assert_eq!(end.kind(), std::io::ErrorKind::ConnectionReset);
    assert!(got.len() < written, "{} of {written}", got.len());
}
