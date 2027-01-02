use super::*;
use crate::s3::{
    stall::{in_flight, InFlight},
    tuning::{attempted, Permit},
};
use futures_util::FutureExt as _;
use std::sync::Mutex;

const LIMIT: usize = 32;
const MS: Duration = Duration::from_millis(1);

/// A service that is 5 ms away, and the uploads that it has all of.
struct Service {
    budget: Arc<Budget>,
    has: Arc<Mutex<Vec<UploadInFlight>>>,
}
/// An upload in flight.
struct Sent {
    permit: Permit,
    upload: UploadInFlight,
    _in_flight: InFlight,
}
impl Service {
    fn new(most: usize) -> Self {
        let service = Self {
            budget: Arc::new(Budget::new(None, None)),
            has: Arc::default(),
        };
        service.begin(most);
        service
    }
    /// A batch of uploads, of which up to `most` may make room.
    fn begin(&self, most: usize) {
        self.budget.configure(LIMIT, LIMIT, false);
        self.leave_out(most);
    }
    fn leave_out(&self, most: usize) {
        self.leave_out_if(SENDING, most);
    }
    /// The same if so many uploads may send.
    fn leave_out_if(&self, sends: usize, most: usize) {
        let has = self.has.clone();
        let is_there = move |upload: &UploadInFlight| {
            let has = has.lock().unwrap();
            has.iter().any(|one| one.is(upload))
        };
        self.budget.leave_out(5 * MS, (sends, most), is_there);
    }
    /// Send one if there is a slot.
    fn send(&self) -> Option<Sent> {
        let permit = self.budget.acquire().now_or_never()?;
        let (upload, _in_flight) = attempt(&permit);
        Some(Sent {
            permit,
            upload,
            _in_flight,
        })
    }
    fn fill(&self) -> Vec<Sent> {
        std::iter::from_fn(|| self.send()).collect()
    }
    fn gets<'a>(&self, sent: impl IntoIterator<Item = &'a Sent>) {
        let uploads = sent.into_iter().map(|sent| sent.upload.clone());
        self.has.lock().unwrap().extend(uploads);
    }
}
fn attempt(permit: &Permit) -> (UploadInFlight, InFlight) {
    let request = http::Request::put("https://example.test/a");
    let request = request.body(aws_smithy_types::body::SdkBody::from("body"));
    let in_flight = in_flight(&mut request.unwrap().try_into().unwrap(), None);
    let InFlight::Upload(upload) = &in_flight else {
        panic!("it is an upload");
    };
    let sends = permit.run(async { sends_upload(upload) });
    sends.now_or_never().unwrap();
    (upload.clone(), in_flight)
}

/// Uploads that wait make room for as many others, up to three times the limit and to what the
/// files that can be open allow.
#[tokio::test(start_paused = true)]
async fn uploads_that_wait_make_room() {
    for (waiting, most, more) in [(20, 99, 20), (20, 9, 9), (15, 99, 0)] {
        let case = format!("{waiting} of at most {most}");
        let service = Service::new(most);
        let sent = service.fill();
        assert_eq!(sent.len(), LIMIT);
        service.gets(&sent[..waiting]);
        tokio::time::sleep(80 * MS).await;
        assert_eq!(service.budget.waiting(), 0, "{case}");
        // Whoever waits for a slot gets one.
        let next = tokio::time::timeout(8 * MS, service.budget.acquire()).await;
        assert_eq!(next.is_ok(), more > 0, "{case}");
        assert_eq!(service.budget.waiting(), more, "{case}");
        assert_eq!(service.budget.room(), LIMIT + more, "{case}");
        let others = service.fill().len() + usize::from(next.is_ok());
        assert_eq!(others, more, "{case}");
    }
    // No more than the limit again until as many have their answers, and then three times as many.
    let service = Service::new(999);
    let mut sent = service.fill();
    for (answered, more) in [
        (0, LIMIT),
        (0, 0),
        (LIMIT, LIMIT),
        (0, LIMIT),
        (0, LIMIT),
        (0, 0),
    ] {
        sent.drain(..answered);
        service.gets(&sent);
        tokio::time::sleep(90 * MS).await;
        let others = service.fill();
        assert_eq!(others.len(), more, "{}", sent.len());
        sent.extend(others);
    }
}

/// The room for another is gone at once when an upload has its answer, as that frees its slot.
#[tokio::test(start_paused = true)]
async fn an_answer_does_not_make_room_twice() {
    let service = Service::new(99);
    let mut waiting = service.fill();
    service.gets(&waiting);
    tokio::time::sleep(90 * MS).await;
    let sending = service.fill();
    assert_eq!(sending.len(), LIMIT);
    // All of these answers come between two looks.
    waiting.truncate(LIMIT / 2);
    assert_eq!(service.fill().len(), 0);
    assert_eq!(service.budget.waiting(), LIMIT / 2);
    drop(sending);
    assert_eq!(service.fill().len(), LIMIT);
}

/// Under a higher limit, only so many may send at the same time as a fast path needs.
#[tokio::test(start_paused = true)]
async fn no_more_send_than_a_fast_path_needs() {
    const HIGHER: usize = 256;
    for (sends, waiting, more) in [
        (SENDING, HIGHER - SENDING, 0),
        (SENDING, HIGHER - SENDING + 5, 5),
        (SENDING_SMALL, 200, 136),
    ] {
        let service = Service::new(999);
        service.budget.configure(HIGHER, HIGHER, false);
        service.leave_out_if(sends, 999);
        let sent = service.fill();
        assert_eq!(sent.len(), HIGHER);
        service.gets(&sent[..waiting]);
        tokio::time::sleep(90 * MS).await;
        assert_eq!(service.fill().len(), more, "{sends} {waiting}");
    }
}

/// Only what most uploads have to wait for makes room. Otherwise, those are stragglers.
#[tokio::test(start_paused = true)]
async fn stragglers_make_no_room() {
    let service = Service::new(99);
    let sent = service.fill();
    // One has waited for long while the others have just been sent.
    service.gets(&sent[..1]);
    tokio::time::sleep(80 * MS).await;
    service.gets(&sent[1..]);
    tokio::time::sleep(8 * MS).await;
    assert_eq!(service.budget.waiting(), 0);
    drop(sent);
    // That makes 31 soon and one late. 31 more that are late are not most.
    let sent = service.fill();
    service.gets(&sent[..30]);
    tokio::time::sleep(90 * MS).await;
    assert_eq!(service.budget.waiting(), 0);
    service.gets(&sent[30..]);
    tokio::time::sleep(90 * MS).await;
    assert_eq!(service.budget.waiting(), LIMIT);
}

fn waits() -> Waits {
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    let task = runtime.unwrap().spawn(async {});
    Waits {
        batch: 0,
        long: LEAST,
        sends: SENDING,
        most: 999,
        sending: Vec::new(),
        there: VecDeque::new(),
        soon: 0,
        late: 0,
        first: (Duration::ZERO, 0),
        wave: LIMIT as u32,
        lately: Duration::ZERO,
        slower: false,
        makes_room: false,
        watch: task.abort_handle(),
    }
}

/// What was long ago counts for less: a service can answer sooner later on.
#[test]
fn earlier_answers_count_for_less() {
    let mut waits = waits();
    let mut makes_room = |late, answers| {
        (0..answers).for_each(|_| waits.count(late));
        waits.judge(Instant::now());
        waits.makes_room
    };
    assert!(makes_room(true, 10_000));
    assert!(!makes_room(false, RECENT));
}

/// If more uploads only make all of them wait longer, there are no more than the limit again. That
/// stays so, as they may only be faster because there are fewer.
#[test]
fn a_service_that_gets_slower_gets_fewer() {
    let mut waits = waits();
    for (ms, count, times) in [
        (90, LIMIT / 2, 1),
        (110, LIMIT / 2, 3),
        (190, 99, 3),
        (250, 99, 1),
        (100, 99, 1),
    ] {
        (0..count).for_each(|_| waits.answered(ms * MS));
        // These do not wait for the service to store anything.
        (0..count).for_each(|_| waits.answered(10 * MS));
        assert_eq!(waits.most_of(LIMIT), times * LIMIT, "{ms}");
    }
}

/// An upload that is sent again has to get there again.
#[tokio::test(start_paused = true)]
async fn another_attempt_does_not_wait_yet() {
    let service = Service::new(99);
    let sent = service.fill();
    service.gets(&sent);
    tokio::time::sleep(90 * MS).await;
    assert_eq!(service.budget.waiting(), LIMIT);
    let again = attempt(&sent[0].permit);
    assert_eq!(service.budget.waiting(), LIMIT - 1);
    tokio::time::sleep(8 * MS).await;
    assert_eq!(service.budget.waiting(), LIMIT - 1);
    service.has.lock().unwrap().push(again.0.clone());
    tokio::time::sleep(8 * MS).await;
    assert_eq!(service.budget.waiting(), LIMIT);
}

/// One that failed has not waited for its answer, and is not in flight until it goes again.
#[tokio::test(start_paused = true)]
async fn a_failed_attempt_makes_no_room() {
    for (status, waits) in [
        (Some(200), LIMIT),
        (Some(400), LIMIT - 1),
        (Some(500), LIMIT - 1),
        (None, LIMIT - 1),
    ] {
        let service = Service::new(99);
        let sent = service.fill();
        service.gets(&sent);
        tokio::time::sleep(90 * MS).await;
        let ends = async { attempted(status, Duration::ZERO) };
        sent[0].permit.run(ends).await;
        tokio::time::sleep(8 * MS).await;
        assert_eq!(service.budget.waiting(), waits, "{status:?}");
    }
    // Nor does that say anything of how long others wait.
    let service = Service::new(99);
    let sent = service.fill();
    service.gets(&sent);
    tokio::time::sleep(10 * MS).await;
    for sent in &sent {
        let fails = async { attempted(Some(500), Duration::ZERO) };
        sent.permit.run(fails).await;
    }
    tokio::time::sleep(90 * MS).await;
    assert_eq!(service.budget.waiting(), 0);
}

/// A batch that was not told to leaves none out, whatever the one before it did. Nor does any
/// once the service has refused a request.
#[tokio::test(start_paused = true)]
async fn all_count_in_other_batches_and_after_a_refusal() {
    let service = Service::new(99);
    let waits = async || {
        let sent = service.fill();
        service.gets(&sent);
        tokio::time::sleep(90 * MS).await;
        (service.budget.waiting(), sent)
    };
    let (waiting, sent) = waits().await;
    assert_eq!(waiting, LIMIT);
    let refused = async { attempted(Some(503), Duration::ZERO) };
    sent[0].permit.run(refused).await;
    assert_eq!(service.budget.waiting(), 0);
    assert!(!service.budget.leaves_out());
    drop(sent);

    service.begin(99);
    let (waiting, sent) = waits().await;
    assert_eq!(waiting, LIMIT);
    service.budget.configure(LIMIT, 256, false);
    tokio::time::sleep(8 * MS).await;
    assert_eq!(service.budget.waiting(), 0);
    drop(sent);
    // The next batch begins with none.
    service.begin(99);
    assert_eq!(service.budget.waiting(), 0);
    assert_eq!(waits().await.0, LIMIT);
}

/// Where 96 can send anyway, a lower limit only seems to do as well, and a higher one not to pay.
#[tokio::test(start_paused = true)]
async fn the_limit_does_not_go_down_while_enough_send() {
    const START: usize = 160;
    let service = Arc::new(Service::new(999));
    service.budget.configure(START, 256, true);
    service.leave_out(999);
    // More than that take longer.
    let path = Arc::new(tokio::sync::Semaphore::new(SENDING));
    let uploads = (0..600).map(|_| {
        let (service, path) = (service.clone(), path.clone());
        tokio::spawn(async move {
            loop {
                let mut permit = service.budget.acquire().await;
                let (upload, in_flight) = attempt(&permit);
                let sends = path.acquire().await;
                tokio::time::sleep(50 * MS).await;
                drop(sends);
                service.has.lock().unwrap().push(upload);
                tokio::time::sleep(170 * MS).await;
                permit.completed(1 << 20);
                drop((permit, in_flight));
            }
        })
    });
    let uploads: Vec<_> = uploads.collect();
    tokio::time::sleep(1000 * MS).await;
    let mut limit = START;
    for _ in 0..40 {
        tokio::time::sleep(200 * MS).await;
        let waiting = service.budget.waiting();
        assert!(waiting > 0);
        let before = std::mem::replace(&mut limit, service.budget.limit());
        assert!(limit >= before, "{before} {limit}, {waiting} wait");
    }
    uploads.iter().for_each(|upload| upload.abort());
}
