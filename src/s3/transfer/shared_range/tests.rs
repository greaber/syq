//! Downloads whose ranges several requests bring, with the code of real copies, but scripted
//! connections and a virtual clock.
use super::super::{fast, subtrees, Engine};
use super::*;
use crate::s3::part_sum::PartCheck;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use std::{
    future::Future,
    sync::{atomic::Ordering::Relaxed, Mutex},
    time::Duration,
};
use tokio::time::Sleep;

const PART: u64 = 1 << 20;
const PARTS: u64 = 12;

fn data() -> Bytes {
    let number = |i: u32| i.wrapping_mul(2_654_435_761).to_le_bytes();
    (0..(PART * PARTS) as u32 / 4).flat_map(number).collect()
}

/// As good as random, but the same for each `seed`.
#[derive(Clone, Debug)]
struct Random(Arc<Mutex<u64>>);
impl Random {
    fn below(&self, most: u64) -> u64 {
        let mut state = self.0.lock().unwrap();
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*state >> 33) % most
    }
    fn one_in(&self, some: u64) -> bool {
        self.below(some) == 0
    }
}

/// The ranges that were asked for.
type Asked = Arc<Mutex<Vec<Range<u64>>>>;

/// What the service does with a request for a range.
#[derive(Default)]
struct Reply {
    /// The milliseconds until it answers, if it ever does.
    after: Option<u64>,
    /// It refuses it, and wants to be left alone for so many seconds.
    refuses: Option<u64>,
    /// Bytes per second, and how many come before the connection breaks.
    speed: u64,
    breaks: Option<u64>,
    /// The checksum that it sends, and a byte that comes wrong.
    sum: Option<ChecksumAlgorithm>,
    wrong: Option<usize>,
    /// It sends one more byte than it was asked for.
    more: bool,
    changed: bool,
}
const SLOW: u64 = 64 << 10;
const FAST: u64 = 40 << 20;
fn usual() -> Reply {
    Reply {
        after: Some(30),
        speed: FAST,
        ..Reply::default()
    }
}

type Replies = dyn Fn(usize, &Range<u64>, &Random) -> Reply + Send + Sync;

/// A service that is 20 ms away, and does what `replies` says for the nth request.
#[derive(Clone)]
struct Store {
    data: Bytes,
    random: Random,
    replies: Arc<Replies>,
    asked: Asked,
}
impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store")
    }
}
struct Body {
    data: Bytes,
    random: Random,
    /// Bytes per second, and how many come before the connection breaks.
    speed: u64,
    breaks: Option<u64>,
    next: Pin<Box<Sleep>>,
}
impl http_body::Body for Body {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        if self.data.is_empty() {
            return Poll::Ready(None);
        }
        ready!(self.next.as_mut().poll(cx));
        let most = (self.speed / 100).max(2);
        let size = (1 + self.random.below(most)).min(self.data.len() as u64);
        if let Some(left) = &mut self.breaks {
            let Some(after) = left.checked_sub(size) else {
                return Poll::Ready(Some(Err(std::io::ErrorKind::ConnectionReset.into())));
            };
            *left = after;
        }
        let next =
            tokio::time::Instant::now() + Duration::from_secs_f64(size as f64 / self.speed as f64);
        self.next.as_mut().reset(next);
        Poll::Ready(Some(Ok(Frame::data(self.data.split_to(size as usize)))))
    }
}
impl HttpConnector for Store {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let range = request.headers().get("range").unwrap();
        let (from, to) = range
            .strip_prefix("bytes=")
            .unwrap()
            .split_once('-')
            .unwrap();
        let range = from.parse().unwrap()..to.parse::<u64>().unwrap() + 1;
        let nth = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(range.clone());
            asked.len() - 1
        };
        let reply = (self.replies)(nth, &range, &self.random);
        let (random, size) = (self.random.clone(), self.data.len());
        let data = self.data.slice(range.start as usize..range.end as usize);
        HttpConnectorFuture::new(async move {
            let Some(after) = reply.after else {
                return std::future::pending().await;
            };
            tokio::time::sleep(Duration::from_millis(after)).await;
            if let Some(seconds) = reply.refuses {
                let error = SdkBody::from("<Error><Code>SlowDown</Code></Error>");
                let mut response = HttpResponse::new(503.try_into().unwrap(), error);
                let headers = response.headers_mut();
                headers.insert("retry-after", seconds.to_string());
                return Ok(response);
            }
            let mut sends = data.to_vec();
            reply.wrong.into_iter().for_each(|byte| sends[byte] ^= 1);
            sends.extend(reply.more.then_some(0));
            let body = SdkBody::from_body_1_x(Body {
                speed: reply.speed,
                breaks: reply.breaks,
                next: Box::pin(tokio::time::sleep(Duration::ZERO)),
                data: sends.into(),
                random,
            });
            let mut response = HttpResponse::new(206.try_into().unwrap(), body);
            let etag = if reply.changed {
                "\"another\""
            } else {
                "\"object\""
            };
            let headers = response.headers_mut();
            headers.insert("etag", etag);
            headers.insert("content-length", (range.end - range.start).to_string());
            let part = format!("bytes {}-{}/{size}", range.start, range.end - 1);
            headers.insert("content-range", part);
            if let Some(sum) = reply.sum {
                let mut sum = sum.into_impl();
                sum.update(&data);
                let name = sum.header_name();
                let sum = base64::engine::general_purpose::STANDARD.encode(sum.finalize());
                headers.insert(name, sum);
            }
            Ok(response)
        })
    }
}

/// Some connections move hardly anything, and some requests have a `fault`.
fn random(fault: &'static str) -> impl Fn(usize, &Range<u64>, &Random) -> Reply {
    move |_, range, random| {
        let some = |name, one_in| fault == name && random.one_in(one_in);
        let sums = some("sums", 2);
        Reply {
            after: (!some("silent", 6)).then(|| 20 + random.below(20)),
            refuses: some("refuses", 5).then_some(0),
            speed: if random.one_in(4) { SLOW } else { FAST },
            breaks: some("breaks", 5).then(|| random.below(range.end - range.start)),
            // One that takes over the end of another's range.
            changed: fault == "changes" && range.start % PART != 0,
            sum: sums.then_some(ChecksumAlgorithm::Crc64Nvme),
            wrong: (sums && random.one_in(4))
                .then(|| random.below(range.end - range.start) as usize),
            ..Reply::default()
        }
    }
}

/// A copy of the object, and what it holds and what is asked for.
fn copy(
    seed: u64,
    retries: &str,
    replies: impl Fn(usize, &Range<u64>, &Random) -> Reply + Send + Sync + 'static,
) -> (Engine, Object, Bytes, Asked) {
    let store = Store {
        data: data(),
        random: Random(Arc::new(Mutex::new(seed))),
        replies: Arc::new(replies),
        asked: Arc::default(),
    };
    let (data, asked) = (store.data.clone(), store.asked.clone());
    let mut engine: Engine = super::super::tests::engine(&[
        "cp",
        "--s3-retries",
        retries,
        "--from",
        "s3://bucket",
        "object",
        "--as",
        "copy",
    ]);
    engine.client = Client::from_conf(
        aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "fixture",
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(store.clone())
            }))
            .build(),
    );
    let progress = engine.progress.clone();
    progress.bytes_total.store(data.len() as u64, Relaxed);
    engine.tuning.observe_control(Duration::from_millis(20));
    engine.tuning.configure(16, 16, false);
    engine
        .tuning
        .follow_requests(move || (progress.bytes_left(), 1));
    let object = Object {
        key: "object".into(),
        size: data.len() as u64,
        etag: "\"object\"".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
    };
    (engine, object, data, asked)
}

/// Download the object in parts, all at once. Returns what was asked for, and the seconds that
/// took.
async fn download(copy: (Engine, Object, Bytes, Asked)) -> Result<(Vec<Range<u64>>, f64)> {
    download_by(PART, copy).await
}
async fn download_by(
    part: u64,
    (engine, object, data, asked): (Engine, Object, Bytes, Asked),
) -> Result<(Vec<Range<u64>>, f64)> {
    let started = tokio::time::Instant::now();
    let siblings = fast::Siblings::default();
    let check = PartCheck::from(crate::hashing::HashAlgorithm::Blake3);
    let parts = (0..object.size / part).map(|index| {
        let (engine, object, siblings, data) = (&engine, &object, &siblings, &data);
        async move {
            let (offset, mut chunks) = (index * part, Vec::new());
            let mut tree = subtrees::Part::new(offset, part);
            let (hash, _) = engine
                .download_fast_range_into(
                    object,
                    fast::DownloadSink::Memory(&mut chunks),
                    offset,
                    part,
                    None,
                    None,
                    Some((check, part)),
                    Some(&mut tree),
                    None,
                    Some(siblings),
                )
                .await?;
            let data = data.slice(offset as usize..(offset + part) as usize);
            assert!(chunks.concat() == data, "{index}");
            let mut sum = check.sum();
            sum.update(&data);
            assert_eq!(hash, sum.finish());
            Ok::<_, anyhow::Error>(tree.finish())
        }
    });
    let trees = futures_util::future::try_join_all(parts).await?;
    let took = started.elapsed().as_secs_f64();
    let trees: Vec<_> = trees.into_iter().flatten().collect();
    assert_eq!(
        subtrees::merge(&trees, object.size),
        *blake3::hash(&data).as_bytes()
    );
    // All slots are free again, once requests that nobody waits for have ended.
    tokio::time::sleep(Duration::from_millis(1)).await;
    let slots = engine.tuning.requests.in_flight();
    assert_eq!(slots, 0, "{took} {:?}", asked.lock().unwrap());
    let asked = asked.lock().unwrap().clone();
    Ok((asked, took))
}

#[tokio::test(start_paused = true)]
async fn whatever_connections_do_all_bytes_arrive_in_order() {
    for fault in ["", "silent", "breaks", "refuses", "sums"] {
        let mut taken_over = 0;
        for seed in 0..40 {
            let (asked, took) = download(copy(seed, "20", random(fault))).await.unwrap();
            taken_over += asked.iter().filter(|range| range.start % PART != 0).count();
            // A connection that crawls would take 16 seconds for a part.
            let most = match fault {
                // Some get no answer several times in a row. In the end, syq waits a minute.
                "silent" => 70.0,
                // The next try may have to wait long.
                "refuses" => f64::INFINITY,
                _ => 8.0,
            };
            assert!(took < most, "{fault} {seed}: {took} {asked:?}");
        }
        assert!(taken_over > 40, "{fault}: {taken_over}");
    }
}

/// The first request for the first part crawls. Others take the end of that over. Those are
/// answered as `others` says, and the first one with what `first` says. Returns what the
/// others asked for.
async fn crawls(
    retries: &str,
    first: fn() -> Reply,
    others: impl Fn(usize) -> Reply + Send + Sync + 'static,
) -> Result<(Vec<Range<u64>>, f64)> {
    let replies = move |nth, _: &Range<u64>, _: &Random| match nth {
        0 => Reply {
            speed: SLOW,
            ..first()
        },
        nth if nth < PARTS as usize => usual(),
        nth => others(nth - PARTS as usize),
    };
    let copied = download(copy(1, retries, replies)).await;
    copied.map(|(asked, took)| (asked[PARTS as usize..].to_vec(), took))
}
/// Whether the range had to come again from its start.
fn again(asked: &[Range<u64>]) -> bool {
    assert!(asked[0].start > 0, "{asked:?}");
    asked.last() == Some(&(0..PART))
}
fn sums(sum: ChecksumAlgorithm) -> Reply {
    Reply {
        sum: Some(sum),
        ..usual()
    }
}

/// The bytes that a request passed on before its checksum turned out to differ are wrong.
#[tokio::test(start_paused = true)]
async fn what_a_request_brought_that_fails_in_the_end_comes_again() {
    let wrong = |nth| Reply {
        sum: (nth == 0).then_some(ChecksumAlgorithm::Crc32),
        wrong: (nth == 0).then_some(700_000),
        ..usual()
    };
    let (asked, _) = crawls("1", usual, wrong).await.unwrap();
    assert!(again(&asked), "{asked:?}");
}

/// The SDK compares that only at the end of an answer. The first request does not get there.
#[tokio::test(start_paused = true)]
async fn all_that_requests_brought_together_has_the_checksum_of_the_first() {
    let right = || sums(ChecksumAlgorithm::Crc64Nvme);
    let wrong = || Reply {
        wrong: Some(10),
        ..sums(ChecksumAlgorithm::Crc64Nvme)
    };
    for (first, comes_again) in [(right as fn() -> _, false), (wrong, true)] {
        let (asked, took) = crawls("1", first, |_| usual()).await.unwrap();
        assert_eq!(again(&asked), comes_again, "{asked:?}");
        assert!(took < 1.0, "{took}");
    }
}

/// Others would take long to compute twice. Such a request brings all by itself, unless it is
/// much slower than all others for a second.
#[tokio::test(start_paused = true)]
async fn a_request_with_a_slow_checksum_stays_whole() {
    let first = || sums(ChecksumAlgorithm::Sha256);
    let (asked, took) = crawls("1", first, |_| usual()).await.unwrap();
    assert!(asked.len() == 1 && took > 1.0, "{took} {asked:?}");
}

/// The user allowed one retry. What helps the first request is none, so the range still has
/// it. And the service is left alone for as long as it says.
#[tokio::test(start_paused = true)]
async fn a_request_that_cannot_help_is_no_retry() {
    let first = || sums(ChecksumAlgorithm::Crc64Nvme);
    for (first, seconds, least) in [
        (usual as fn() -> _, 2, 3.0),
        (usual, 4, 6.0),
        (first, 2, 3.0),
    ] {
        let started = tokio::time::Instant::now();
        let refuses = move |_| Reply {
            refuses: (started.elapsed() < Duration::from_secs(seconds)).then_some(3),
            ..usual()
        };
        let (asked, took) = crawls("1", first, refuses).await.unwrap();
        assert!((least..least + 2.0).contains(&took), "{took} {asked:?}");
        // The range's own request goes on where it was, unless it is refused as well. But only
        // all of it together shows whether that is right if the service sent a checksum.
        let comes_again = seconds > 3 || first().sum.is_some();
        assert_eq!(again(&asked), comes_again, "{asked:?}");
        assert_eq!(asked.last().unwrap().end, PART);
    }
    let refuses = |_| Reply {
        refuses: Some(0),
        ..usual()
    };
    assert!(crawls("1", usual, refuses).await.is_err());
}

/// Others cannot help with so little. It goes again once it takes much longer than all of them.
#[tokio::test(start_paused = true)]
async fn a_small_request_that_stalls_goes_again() {
    const SMALL: u64 = 8 << 10;
    let (_, usually) = download_by(SMALL, copy(1, "1", |_, _, _| usual()))
        .await
        .unwrap();
    for (after, speed) in [(None, FAST), (Some(30), 1)] {
        let stalls = move |nth, _: &Range<u64>, _: &Random| match nth {
            700 => Reply {
                after,
                speed,
                ..usual()
            },
            _ => usual(),
        };
        let (asked, took) = download_by(SMALL, copy(1, "1", stalls)).await.unwrap();
        let again = asked.len() as u64 - PART * PARTS / SMALL;
        assert!(again == 1 && took < usually + 2.0, "{usually} {took}");
    }
}

/// Nobody can hide that by passing on only what was asked for.
#[tokio::test(start_paused = true)]
async fn more_than_was_asked_for_is_an_error() {
    let replies = |nth, _: &Range<u64>, _: &Random| Reply {
        more: nth == 3,
        ..usual()
    };
    let error = download(copy(1, "1", replies)).await.unwrap_err();
    assert!(error.to_string().contains("exceeded length"), "{error:#}");
}

/// The first request waits only for others once it has given all away, and does not need its
/// slot for that.
#[tokio::test(start_paused = true)]
async fn requests_without_an_answer_do_not_take_all_slots() {
    let last = PARTS as usize - 1;
    for limit in [1, 2] {
        let silent = move |nth, _: &Range<u64>, _: &Random| Reply {
            after: (nth < last || nth > last + 2).then_some(30),
            ..usual()
        };
        let copy = copy(1, "1", silent);
        copy.0.tuning.configure(limit, limit, false);
        let (asked, took) = download(copy).await.unwrap();
        assert!(
            asked.len() == last + 4 && took < 6.0,
            "{limit} {took} {asked:?}"
        );
    }
}

/// The service may need long for some range. It would never answer if each request for that
/// was given up before.
#[tokio::test(start_paused = true)]
async fn an_answer_that_takes_half_a_minute_comes_in_the_end() {
    let slow = |_, range: &Range<u64>, _: &Random| Reply {
        after: Some(if range.start < PART { 35_000 } else { 30 }),
        ..usual()
    };
    let (asked, took) = download(copy(1, "1", slow)).await.unwrap();
    assert!(
        asked.len() < PARTS as usize + 6 && took < 45.0,
        "{took} {asked:?}"
    );
}

/// Whether one that takes over finds that, or the range's own request afterwards.
#[tokio::test(start_paused = true)]
async fn an_object_that_changes_meanwhile_fails() {
    let error = download(copy(1, "20", random("changes")))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("ETag differs"), "{error:#}");
}

/// Gives away all behind `keeps` more bytes while the first `piece` of them comes.
struct Giving {
    data: Bytes,
    flight: Arc<Flight>,
    piece: usize,
    keeps: u64,
}
impl http_body::Body for Giving {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        if self.data.is_empty() {
            return Poll::Ready(None);
        }
        // As another thread may just now. What comes was not counted yet.
        self.flight.gives_away(self.keeps);
        let size = self.piece.min(self.data.len());
        Poll::Ready(Some(Ok(Frame::data(self.data.split_to(size)))))
    }
}

#[tokio::test(start_paused = true)]
async fn an_end_can_be_given_away_while_it_comes() {
    for (piece, keeps) in [(5000, 1), (5000, 4999), (5000, 5000), (1, 1), (900_000, 7)] {
        let (engine, object, data, asked) = copy(3, "20", random(""));
        let slot = engine.tuning.requests.acquire().await;
        let flight = Arc::new(slot.flight(PART, PART, false, false).unwrap());
        let own = SdkBody::from_body_1_x(Giving {
            data: data.slice(PART as usize..2 * PART as usize),
            flight: flight.clone(),
            piece,
            keeps,
        });
        let source = Source {
            client: engine.client.clone(),
            bucket: "bucket".into(),
            object,
            version: None,
        };
        let answer = ByteStream::new(own).into();
        let body = shared(Some(answer), PART, flight.clone(), source.into());
        let bytes = body.collect().await.unwrap().into_bytes();
        assert!(
            bytes == data.slice(PART as usize..2 * PART as usize),
            "{piece} {keeps}"
        );
        assert_eq!(flight.brought(), keeps.min(piece as u64), "{piece} {keeps}");
        assert!(!asked.lock().unwrap().is_empty());
    }
}
