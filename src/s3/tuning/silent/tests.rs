//! Only Linux tells what has arrived at the service.
#![cfg(target_os = "linux")]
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
    /// The file has changed when it is read for this one.
    Changed,
    /// It has not got everything yet.
    Waits,
    /// It gets the last of it only after so many milliseconds, and answers after so many more.
    Gets(u64, u64),
}
use Does::*;

/// The uploads of a copy.
struct Files {
    budget: Arc<Budget>,
    began: Instant,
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
            budget.new_file_waited(1 << 20, usual);
        }
        Self {
            budget,
            began: Instant::now(),
        }
    }
    /// Upload one for which the service does this. Returns which attempt was answered, or the
    /// error, how many there were, and after how many milliseconds.
    async fn upload(&self, does: &[Does]) -> (Result<usize, String>, usize, u128) {
        let slot = self.budget.acquire().await;
        self.upload_in(&slot, true, does).await
    }
    async fn upload_in(
        &self,
        slot: &Permit,
        if_new: bool,
        does: &[Does],
    ) -> (Result<usize, String>, usize, u128) {
        let sent = Cell::new(0);
        let send = |_| {
            let attempt = sent.get() + 1;
            sent.set(attempt);
            service(attempt, does[attempt - 1])
        };
        let uploads = slot.run(slot.upload_file(1 << 20, if_new, send));
        let result = match Doubled::current() {
            Some(_) => uploads.await,
            None => upload_try(0, false, uploads).await,
        };
        let result = match result {
            Ok(result) => result,
            Err(error) => return (Err(error.to_string()), sent.get(), self.took()),
        };
        let result = result.map_err(|error| {
            if has_taken_name(&error) {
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
async fn service(attempt: usize, does: Does) -> Sent<usize, PutObjectError> {
    // That takes a new connection.
    assert_eq!(is_second_try(), attempt == 2);
    if matches!(does, Changed) {
        anyhow::bail!("the source has changed");
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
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
        // More than the system can send while nobody reads it.
        stream.set_nonblocking(true)?;
        while let Ok(written) = stream.write(&[0; 1 << 20]) {
            left += written;
        }
    }
    upload.goes_by(Line::Known(Socket::on(&stream)), true);
    let after = |ms| tokio::time::sleep(Duration::from_millis(ms));
    match does {
        Answers(ms) => after(ms).await,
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
        Never | Waits | Changed => std::future::pending().await,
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
        (50, Duration::from_millis(400), 4000),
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
        files.budget.new_file_waited(1000, Duration::from_millis(2));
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
        // Or else its error counts, as no other one would do.
        ([Never, Denies(100)], Err("403".into()), 2),
        ([Never, Changed], Err("the source has changed".into()), 2),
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
    for second in [Fails(100), Busy(100), Conflicts(100)] {
        let files = Files::new(50, USUAL);
        let does = [Answers(60_000), second];
        let (result, sent, _) = upload_try(1, true, files.upload(&does)).await;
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
        (others(2000), 0, Some(20), 30),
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
        let (result, sent, _) = upload_try(failed, failed == last, upload).await;
        let (error, took) = (result.unwrap_err(), began.elapsed().as_secs());
        let says = format!("no answer for {least} s");
        assert!(error.contains(&says), "{error}");
        assert_eq!(sent, 1 + usize::from(second.is_some()), "{least}");
        let least = least + second.unwrap_or(0);
        assert!((least..least + 3).contains(&took), "{least} {took}");
    }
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

/// It may be on a slow line, or replace something, or others may still be under way.
#[tokio::test(start_paused = true)]
async fn nothing_else_has_a_second_attempt() {
    let day = Duration::from_secs(24 * 60 * 60);
    let files = Files::new(50, USUAL);
    let slow = tokio::time::timeout(day, files.upload(&[Waits]));
    assert!(slow.await.is_err());
    let slot = files.budget.acquire().await;
    let other = files.upload_in(&slot, false, &[Never]);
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
    let files = Files::new(1000, USUAL);
    let uploads = (0..60).map(|_| files.upload(&[Never, Answers(40)]));
    let uploads = futures_util::future::join_all(uploads).await;
    let last = uploads.iter().map(|(_, _, took)| *took).max().unwrap();
    assert!((1800..2200).contains(&last), "{last}");
    // And at most an eighth of what was sent, but always one.
    for (others, twice) in [(0, 1), (7, 1), (16, 2), (40, 5)] {
        let files = Files::new(others, USUAL);
        let uploads = (0..6).map(|_| files.upload(&[Never, Answers(0)]));
        let uploads = futures_util::future::join_all(uploads).await;
        let second = uploads.iter().filter(|(_, sent, _)| *sent == 2).count();
        assert_eq!(second, twice, "{others}");
    }
}
