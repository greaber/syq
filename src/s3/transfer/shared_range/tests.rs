//! Downloads whose ranges several requests bring, with the code of real copies, but scripted
//! connections and a virtual clock.
use super::super::{fast, subtrees};
use super::*;
use crate::s3::part_sum::PartCheck;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use std::{
    future::Future,
    sync::{atomic::Ordering::Relaxed, LazyLock, Mutex},
    time::Duration,
};
use tokio::time::Sleep;

const PART: u64 = 1 << 20;
const PARTS: u64 = 12;

fn data() -> Bytes {
    // Every seed reads the same immutable object. Only the replies vary.
    static DATA: LazyLock<Bytes> = LazyLock::new(|| {
        let number = |i: u32| i.wrapping_mul(2_654_435_761).to_le_bytes();
        (0..(PART * PARTS) as u32 / 4).flat_map(number).collect()
    });
    DATA.clone()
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
    /// Bytes per second, and how many come before the connection breaks. After the first few, or
    /// as many as `at_once`, it may pause for so many milliseconds.
    speed: u64,
    breaks: Option<u64>,
    at_once: Option<u64>,
    pauses: Option<u64>,
    /// The checksum that it sends, whether that is of all of the object, and a byte that comes
    /// wrong.
    sum: Option<ChecksumAlgorithm>,
    of_all: bool,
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

/// A service that is 20 ms away, and does what `replies` says for the nth request. It tells
/// the version of the object, but refuses requests that name one.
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
    at_once: Option<u64>,
    pauses: Option<u64>,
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
        let usual = 1 + self.random.below(most);
        let size = self.at_once.take().unwrap_or(usual);
        let mut size = size.min(self.data.len() as u64);
        if let Some(left) = &mut self.breaks {
            if *left == 0 {
                return Poll::Ready(Some(Err(std::io::ErrorKind::ConnectionReset.into())));
            }
            size = size.min(*left);
            *left -= size;
        }
        let pause = Duration::from_millis(self.pauses.take().unwrap_or_default());
        let took = pause + Duration::from_secs_f64(size as f64 / self.speed as f64);
        let next = tokio::time::Instant::now() + took;
        self.next.as_mut().reset(next);
        Poll::Ready(Some(Ok(Frame::data(self.data.split_to(size as usize)))))
    }
}
impl HttpConnector for Store {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        if request.uri().contains("versionId=") {
            let error = SdkBody::from("<Error><Code>AccessDenied</Code></Error>");
            let refused = HttpResponse::new(403.try_into().unwrap(), error);
            return HttpConnectorFuture::ready(Ok(refused));
        }
        let range = request.headers().get("range").unwrap();
        let (from, to) = range
            .strip_prefix("bytes=")
            .unwrap()
            .split_once('-')
            .unwrap();
        let range = from.parse().unwrap()..to.parse::<u64>().unwrap() + 1;
        assert!(!range.is_empty(), "{range:?}");
        let nth = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(range.clone());
            asked.len() - 1
        };
        let reply = (self.replies)(nth, &range, &self.random);
        let (random, size) = (self.random.clone(), self.data.len());
        let all = self.data.clone();
        let data = all.slice(range.start as usize..range.end as usize);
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
                at_once: reply.at_once,
                pauses: reply.pauses,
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
            headers.insert("x-amz-version-id", "v1");
            headers.insert("content-length", (range.end - range.start).to_string());
            let part = format!("bytes {}-{}/{size}", range.start, range.end - 1);
            headers.insert("content-range", part);
            if let Some(sum) = reply.sum {
                let mut sum = sum.into_impl();
                sum.update(if reply.of_all { &all } else { &data });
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
    engine.client =
        Client::from_conf(
            aws_sdk_s3::config::Builder::new()
                .behavior_version_latest()
                // Match the copy client. The SDK's minimum-throughput check
                // measures wall time even while this clock is paused. The
                // copy has its own idle timer, driven by the virtual clock.
                .stalled_stream_protection(
                    aws_sdk_s3::config::StalledStreamProtectionConfig::disabled(),
                )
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
        metageneration: None,
    };
    (engine, object, data, asked)
}

/// Download the object in parts, all at once. Returns what was asked for, and the seconds that
/// took.
async fn download(copy: (Engine, Object, Bytes, Asked)) -> Result<(Vec<Range<u64>>, f64)> {
    download_by(PART, &copy).await
}
async fn download_by(
    part: u64,
    (engine, object, data, asked): &(Engine, Object, Bytes, Asked),
) -> Result<(Vec<Range<u64>>, f64)> {
    let started = tokio::time::Instant::now();
    let siblings = fast::Siblings::default();
    let check = PartCheck::from(crate::hashing::HashAlgorithm::Blake3);
    let parts = (0..object.size / part).map(|index| {
        let siblings = &siblings;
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
        *blake3::hash(data).as_bytes()
    );
    // All slots are free again, once requests that nobody waits for have ended.
    tokio::time::sleep(Duration::from_millis(1)).await;
    let slots = engine.tuning.requests.in_flight();
    assert_eq!(slots, 0, "{took} {:?}", asked.lock().unwrap());
    let asked = asked.lock().unwrap().clone();
    Ok((asked, took))
}

// Run each fault as a separate test. The 400 downloads together can
// exceed the test deadline on macOS, even with a virtual clock.
async fn check_order(fault: &'static str) {
    for limited in [false, true] {
        let mut taken_over = 0;
        for seed in 0..40 {
            let mut copy = copy(seed, "20", random(fault));
            copy.0.options.automatic_concurrency = !limited;
            copy.0.options.concurrency = PARTS as usize;
            let (asked, took) = download(copy).await.unwrap();
            taken_over += asked.iter().filter(|range| range.start % PART != 0).count();
            // Nobody waits for a connection that crawls, which would take 16 seconds for a part.
            // But syq may wait a minute for an answer, or the next try may have to wait long. And
            // after three failures of others, nobody helps a range any more.
            let done = took < 8.0 || !fault.is_empty();
            assert!(done, "{seed}: {took} {asked:?}");
        }
        assert!(taken_over > 40, "{fault}: {taken_over}");
    }
}

#[tokio::test(start_paused = true)]
async fn all_bytes_arrive_in_order_with_slow_connections() {
    check_order("").await;
}
#[tokio::test(start_paused = true)]
async fn all_bytes_arrive_in_order_with_silent_connections() {
    check_order("silent").await;
}
#[tokio::test(start_paused = true)]
async fn all_bytes_arrive_in_order_with_broken_connections() {
    check_order("breaks").await;
}
#[tokio::test(start_paused = true)]
async fn all_bytes_arrive_in_order_with_refused_requests() {
    check_order("refuses").await;
}
#[tokio::test(start_paused = true)]
async fn all_bytes_arrive_in_order_with_checksums() {
    check_order("sums").await;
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

/// Naming the version of an object needs a permission of its own.
#[tokio::test(start_paused = true)]
async fn others_help_without_the_permission_for_versions() {
    let replies = |nth, _: &Range<u64>, _: &Random| Reply {
        speed: if nth == 0 { SLOW } else { FAST },
        ..usual()
    };
    let mut copy = copy(1, "1", replies);
    copy.1.version = Some("v1".into());
    let (asked, took) = download(copy).await.unwrap();
    assert!(
        asked.len() > PARTS as usize && took < 0.5,
        "{took} {asked:?}"
    );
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

/// Nobody depends on others that are refused, are answered late or never. The first request goes
/// on by itself, whatever checksum it has. That costs no retry, and nothing comes again.
#[tokio::test(start_paused = true)]
async fn a_request_goes_on_if_others_cannot_help() {
    let checked = || sums(ChecksumAlgorithm::Crc64Nvme);
    for first in [usual as fn() -> _, checked] {
        for after in [Some(60_000), None] {
            let late = move |_| Reply { after, ..usual() };
            let (asked, took) = crawls("1", first, late).await.unwrap();
            assert!(asked.len() <= 3, "{asked:?}");
            // As long as it takes by itself.
            assert!((15.9..19.0).contains(&took), "{after:?} {took}");
        }
        // The service says for how long it wants to be left alone. Then another one helps, or
        // the range goes on with a new request, as it is much slower than others.
        let refused_once = |nth| Reply {
            refuses: (nth == 0).then_some(3),
            ..usual()
        };
        let (_, took) = crawls("1", first, refused_once).await.unwrap();
        assert!((3.0..5.0).contains(&took), "{took}");
    }
    // It also counts if the first one breaks off meanwhile.
    let breaks = || Reply {
        breaks: Some(38_000),
        ..usual()
    };
    let refused_once = |nth| Reply {
        refuses: (nth == 0).then_some(10),
        ..usual()
    };
    let (_, took) = crawls("1", breaks, refused_once).await.unwrap();
    assert!((10.0..11.0).contains(&took), "{took}");
}

/// So a copy takes no longer than without them if one request is only somewhat slow, also if just
/// the first one of those that could help it is late.
#[tokio::test(start_paused = true)]
async fn late_helpers_do_not_hold_up_a_copy() {
    for (speed, slow, all) in [(FAST, FAST / 10, true), (FAST / 4, FAST / 20, false)] {
        for after in [Some(2000), Some(10_000), None] {
            let mut took = [0.0; 2];
            for (took, retries) in took.iter_mut().zip(["0", "1"]) {
                let helpers = std::sync::atomic::AtomicUsize::new(0);
                let replies = move |nth, range: &Range<u64>, _: &Random| {
                    let helps = !range.start.is_multiple_of(PART);
                    let late = helps && (helpers.fetch_add(1, Relaxed) == 0 || all);
                    Reply {
                        after: if late { after } else { Some(30) },
                        speed: if nth == 11 { slow } else { speed },
                        ..usual()
                    }
                };
                let copy = copy(1, retries, replies);
                copy.0.tuning.configure(8, 8, false);
                let asked;
                (asked, *took) = download_by(PART, &copy).await.unwrap();
                assert_eq!(asked.len() > PARTS as usize, retries == "1", "{asked:?}");
            }
            assert!(took[1] < took[0] + 0.05, "{slow} {after:?} {took:?}");
        }
    }
}

/// The first answer to the last retry may be slow. But it must not fail because of others.
#[tokio::test(start_paused = true)]
async fn the_last_retry_gets_no_help() {
    let replies = |nth, range: &Range<u64>, _: &Random| Reply {
        breaks: match range.start % PART {
            0 => (nth == 0).then_some(0),
            _ => Some(1000),
        },
        speed: if nth > 0 && range.start == 0 {
            SLOW
        } else {
            FAST
        },
        ..usual()
    };
    let (asked, took) = download(copy(1, "1", replies)).await.unwrap();
    assert!(asked.len() == PARTS as usize + 1, "{asked:?}");
    assert!((16.0..20.0).contains(&took), "{took}");
}

/// If others fail after they have begun, what came may be wrong, and all of the range comes
/// again. After three times, it gets no more help. Its own retry is still left.
#[tokio::test(start_paused = true)]
async fn others_that_fail_leave_a_range_its_retries() {
    for stalls in [false, true] {
        let own = std::sync::atomic::AtomicUsize::new(0);
        let replies = move |_, range: &Range<u64>, _: &Random| {
            let nth = (range.start == 0).then(|| own.fetch_add(1, Relaxed));
            let helps = !range.start.is_multiple_of(PART);
            Reply {
                speed: if nth < Some(3) && nth.is_some() {
                    SLOW
                } else {
                    FAST
                },
                // By then, the first request has ended.
                breaks: (nth == Some(3) || helps && !stalls).then_some(100_000),
                at_once: (helps && stalls).then_some(100_000),
                pauses: (helps && stalls).then_some(100_000),
                // Nobody can help one with such a checksum.
                sum: (helps && stalls).then_some(ChecksumAlgorithm::Sha256),
                ..usual()
            }
        };
        let (asked, took) = download(copy(1, "1", replies)).await.unwrap();
        let own = asked.iter().filter(|range| **range == (0..PART)).count();
        assert_eq!(own, 5, "{asked:?}");
        assert!(stalls == (took > 180.0) && took < 200.0, "{took}");
    }
}

/// The service also says so to one that helps another one that helps. That may have a checksum
/// of its own.
#[tokio::test(start_paused = true)]
async fn the_service_is_left_alone_for_as_long_as_it_says() {
    for sum in [None, Some(ChecksumAlgorithm::Crc32)] {
        let last = PARTS as usize - 1;
        let replies = move |nth, _: &Range<u64>, _: &Random| Reply {
            speed: if nth == last || nth == last + 1 {
                SLOW
            } else {
                FAST
            },
            sum: sum.filter(|_| nth == last + 1),
            refuses: (nth == last + 2).then_some(10),
            ..usual()
        };
        let copy = copy(1, "1", replies);
        copy.0.tuning.configure(1, 1, false);
        let (asked, took) = download(copy).await.unwrap();
        assert!((10.0..13.0).contains(&took), "{sum:?} {took} {asked:?}");
    }
}

/// Whoever is told to leave the service alone does not hold up the end of the copy.
#[tokio::test(start_paused = true)]
async fn a_cancelled_copy_does_not_wait_for_others() {
    // Another one is refused, or one that helps that one.
    for helpers in [0, 1] {
        let last = PARTS as usize - 1;
        let replies = move |nth, _: &Range<u64>, _: &Random| Reply {
            speed: if (last..=last + helpers).contains(&nth) {
                SLOW
            } else {
                FAST
            },
            refuses: (nth == last + helpers + 1).then_some(20),
            ..usual()
        };
        let copy = copy(1, "1", replies);
        copy.0.tuning.configure(1, 1, false);
        let cancels = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(copy.3.lock().unwrap().len(), last + helpers + 2);
            copy.0.cancel();
            tokio::time::Instant::now()
        };
        let (copied, cancelled) = tokio::join!(download_by(PART, &copy), cancels);
        assert!(copied.is_err());
        assert!(cancelled.elapsed() < Duration::from_millis(150));
    }
}

/// If the path or the service got slow, others are no faster. The first ones may not tell.
#[tokio::test(start_paused = true)]
async fn a_slow_request_is_not_replaced_again_and_again() {
    let replies = |_, range: &Range<u64>, _: &Random| match range.start {
        start if start >= 8 * PART => Reply {
            after: Some(160),
            speed: PART,
            ..usual()
        },
        _ => usual(),
    };
    let copy = copy(1, "1", replies);
    copy.0.tuning.configure(1, 1, false);
    let (asked, took) = download_by(4 * PART, &copy).await.unwrap();
    // The last 4 MiB take 4 seconds in any case.
    assert!(asked.len() <= 3 + 5, "{asked:?}");
    assert!(took < 5.8, "{took}");
}

/// Nor if it answers at once, but then makes everybody wait for the rest.
#[tokio::test(start_paused = true)]
async fn an_answer_that_pauses_each_time_does_not_lead_to_ever_more_requests() {
    for (slots, last) in [(4, 2 * PART), (8, 2 * PART), (12, PART)] {
        let mut took = [0.0; 2];
        for (took, retries) in took.iter_mut().zip(["0", "1"]) {
            let replies = move |_, range: &Range<u64>, _: &Random| Reply {
                pauses: (range.start >= PART * PARTS - last).then_some(250),
                ..usual()
            };
            let copy = copy(1, retries, replies);
            copy.0.tuning.configure(slots, slots, false);
            let asked;
            (asked, *took) = download_by(last, &copy).await.unwrap();
            assert!(asked.len() as u64 <= PART * PARTS / last + 8, "{asked:?}");
        }
        assert!(took[1] < took[0] + 0.5, "{slots} {took:?}");
    }
}

/// One may break off while another one behind it was told to wait, or an earlier one.
#[tokio::test(start_paused = true)]
async fn the_service_is_left_alone_for_as_long_as_it_says_to_any() {
    let (engine, object, data, _) = copy(1, "1", |_, _, _| usual());
    let slot = engine.tuning.requests.acquire().await;
    let rest = |chunks: Vec<Result<Bytes, Failure>>| {
        let (sender, receiver) = mpsc::channel(9);
        chunks.into_iter().for_each(|chunk| {
            assert!(sender.try_send(chunk).is_ok());
        });
        Rest {
            size: 1000,
            chunks: receiver,
            came: VecDeque::new(),
            further: 0,
            twice: 0,
            begun: false,
            _task: JoinSet::new(),
            _ahead: None,
        }
    };
    let failure = |seconds| {
        let delay = Duration::from_secs(seconds);
        Err(Failure {
            error: "refused".into(),
            delay,
        })
    };
    for (earlier, seconds) in [
        (0, [0, 20, 2]),
        (0, [20, 0, 0]),
        (0, [0; 3]),
        (30, [0, 20, 2]),
    ] {
        let flight = Arc::new(slot.flight(PART, PART, false, false).unwrap());
        flight.gives_away(1000);
        flight.takes_back(PART - 1000, true);
        flight.leaves_alone(Duration::from_secs(earlier));
        let rests = seconds.map(|seconds| rest(vec![Ok(data.slice(..9)), failure(seconds)]));
        let source = Source::new(&engine, &object);
        let mut shared = SharedRange {
            own: None,
            sum: None,
            start: 0,
            flight: flight.clone(),
            rests: rests.into(),
            beyond: 0,
            source: source.into(),
        };
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        assert!(matches!(
            shared.poll_chunk(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(matches!(
            shared.poll_chunk(&mut cx),
            Poll::Ready(Some(Err(_)))
        ));
        let longest = seconds.into_iter().chain([earlier]).max().unwrap();
        let longest = Duration::from_secs(longest);
        assert_eq!(
            (flight.failed_behind(), flight.quiet()),
            (Some(true), longest)
        );
    }
}

/// The service may need longer for some ranges, however often it is asked for them. Then others
/// do not help, and the copy takes no longer than without them.
#[tokio::test(start_paused = true)]
async fn slow_answers_do_not_take_longer_with_others() {
    const SMALL: u64 = PART * 3 / 16;
    for (slots, one_in) in [(64, 1), (16, 4), (16, 8), (8, 16)] {
        let mut took = [0.0; 2];
        for (took, retries) in took.iter_mut().zip(["0", "1"]) {
            let replies = move |_, range: &Range<u64>, _: &Random| Reply {
                after: Some(match range.start / SMALL {
                    0..6 => 30,
                    nth if ((nth * 2_654_435_761) >> 7).is_multiple_of(one_in) => 1000,
                    _ => 30,
                }),
                ..usual()
            };
            // Without retries, nobody helps.
            let copy = copy(1, retries, replies);
            copy.0.tuning.configure(slots, slots, false);
            let asked;
            (asked, *took) = download_by(SMALL, &copy).await.unwrap();
            assert!(asked.len() <= 64 + 8, "{slots} {one_in} {}", asked.len());
        }
        assert!(took[1] < 1.1 * took[0], "{slots} {one_in} {took:?}");
    }
}

/// If its object may have no more requests, nothing comes while another one waits for the same
/// answer.
#[tokio::test(start_paused = true)]
async fn a_request_that_was_slow_to_be_answered_is_not_replaced() {
    let mut took = [0.0; 2];
    for (took, retries) in took.iter_mut().zip(["0", "1"]) {
        let replies = |nth, _: &Range<u64>, _: &Random| Reply {
            after: Some(if nth < 11 { 30 } else { 600 }),
            speed: if nth < 11 { FAST } else { FAST / 10 },
            ..usual()
        };
        let mut copy = copy(1, retries, replies);
        copy.0.options.automatic_concurrency = false;
        copy.0.options.concurrency = 12;
        let asked;
        (asked, *took) = download_by(PART, &copy).await.unwrap();
        assert_eq!(asked.len(), PARTS as usize, "{asked:?}");
    }
    assert!(took[1] < took[0] + 0.05, "{took:?}");
}

/// Some services send the checksum of all of an object with a part of it.
#[tokio::test(start_paused = true)]
async fn checksums_can_be_left_alone() {
    use aws_sdk_s3::config::ResponseChecksumValidation::WhenRequired;
    for left_alone in [true, false] {
        let of_all = |nth, _: &Range<u64>, _: &Random| Reply {
            speed: if nth == 0 { SLOW } else { FAST },
            of_all: true,
            ..sums(ChecksumAlgorithm::Crc32)
        };
        let mut copy = copy(1, "1", of_all);
        if left_alone {
            let config = copy.0.client.config().to_builder();
            let config = config.response_checksum_validation(WhenRequired);
            copy.0.client = Client::from_conf(config.build());
        }
        let copied = download_by(PART, &copy).await;
        assert_eq!(copied.is_ok(), left_alone);
        assert!(!left_alone || copy.3.lock().unwrap().len() > PARTS as usize);
    }
}

/// Only its end would have shown that.
#[tokio::test(start_paused = true)]
async fn what_a_slow_request_brought_comes_again_if_it_may_be_wrong() {
    let replies = |nth, _: &Range<u64>, _: &Random| match nth {
        0 => Reply {
            speed: SLOW,
            wrong: Some(10),
            ..sums(ChecksumAlgorithm::Sha256)
        },
        _ => usual(),
    };
    let (asked, _) = download(copy(1, "1", replies)).await.unwrap();
    assert_eq!(asked.last(), Some(&(0..PART)));
}

/// Others cannot help with so little. It goes again once it takes much longer than all of them.
#[tokio::test(start_paused = true)]
async fn a_small_request_that_stalls_goes_again() {
    const SMALL: u64 = 8 << 10;
    let (_, usually) = download_by(SMALL, &copy(1, "1", |_, _, _| usual()))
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
        let (asked, took) = download_by(SMALL, &copy(1, "1", stalls)).await.unwrap();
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

/// The service may need long for some range. That is asked for once more at most.
#[tokio::test(start_paused = true)]
async fn an_answer_that_takes_half_a_minute_comes_in_the_end() {
    let slow = |_, range: &Range<u64>, _: &Random| Reply {
        after: Some(if range.start < PART { 35_000 } else { 30 }),
        ..usual()
    };
    let (asked, took) = download(copy(1, "1", slow)).await.unwrap();
    assert!(
        asked.len() <= PARTS as usize + 1 && took < 38.0,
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
        if !self.flight.shares() {
            self.flight.gives_away(self.keeps);
        }
        let size = self.piece.min(self.data.len());
        Poll::Ready(Some(Ok(Frame::data(self.data.split_to(size)))))
    }
}

/// Others may begin or break off just when the first request has brought all by itself.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_others_once_all_is_there() {
    for breaks in [Some(0), Some(8000), None] {
        let replies = move |_, _: &Range<u64>, _: &Random| Reply {
            speed: SLOW,
            breaks,
            ..usual()
        };
        let (engine, object, data, asked) = copy(3, "20", replies);
        let slot = engine.tuning.requests.acquire().await;
        let flight = Arc::new(slot.flight(PART, PART, false, false).unwrap());
        let own = SdkBody::from_body_1_x(Giving {
            data: data.slice(..PART as usize),
            flight: flight.clone(),
            piece: 400_000,
            keeps: 1000,
        });
        let source = Source::new(&engine, &object);
        let mut body = shared(ByteStream::new(own).into(), 0, flight, source.into());
        let mut brought = 0;
        while brought < PART as usize {
            brought += body.next().await.unwrap().unwrap().len();
        }
        // The file may take a while to write.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let asked = asked.lock().unwrap().clone();
        assert!(asked.len() == 1 && asked[0] == (1000..PART), "{asked:?}");
        let ends = tokio::time::timeout(Duration::from_millis(1), body.next());
        assert!(ends.await.unwrap().is_none(), "{breaks:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_end_can_be_given_away_while_it_comes() {
    let all = PART as usize;
    let cases = [
        (5000, 1),
        (5000, 4999),
        (5000, 5000),
        (1, 1),
        (900_000, 7),
        (all, 7),
    ];
    // The first request goes on, or its object may have no more.
    let cases = cases.map(|case| [(case, false), (case, true)]).concat();
    for ((piece, keeps), replaced) in cases {
        let (engine, object, data, asked) = copy(3, "20", random(""));
        let slot = engine.tuning.requests.acquire().await;
        let flight = Arc::new(slot.flight(PART, PART, false, replaced).unwrap());
        let data = data.slice(all..2 * all);
        let own = SdkBody::from_body_1_x(Giving {
            data: data.clone(),
            flight: flight.clone(),
            piece,
            keeps,
        });
        let source = Source::new(&engine, &object);
        let answer = ByteStream::new(own).into();
        let body = shared(answer, PART, flight.clone(), source.into());
        let bytes = body.collect().await.unwrap().into_bytes();
        assert!(bytes == data, "{piece} {keeps} {replaced}");
        assert!(flight.brought() >= keeps, "{piece} {keeps} {replaced}");
        // Nobody asks for what came meanwhile.
        let asked = asked.lock().unwrap().len();
        assert_eq!(
            asked,
            usize::from(replaced && piece < all),
            "{piece} {keeps}"
        );
    }
}

/// The first request may give something away at any time, and others may be slow, late, refused
/// or break off. The reader has other things to do at times.
#[tokio::test(start_paused = true)]
async fn ends_can_be_given_away_at_any_time() {
    const SPEEDS: [u64; 4] = [SLOW, 4 * SLOW, PART, FAST];
    for seed in 0..200 {
        let random = Random(Arc::new(Mutex::new(seed)));
        let (faults, replaced) = (random.one_in(2), random.one_in(4));
        let replies = move |_, range: &Range<u64>, random: &Random| {
            let some = |one_in| faults && random.one_in(one_in);
            Reply {
                after: Some([5, 30, 200, 3000][random.below(4) as usize]),
                refuses: some(6).then(|| random.below(4)),
                speed: SPEEDS[random.below(4) as usize],
                breaks: some(5).then(|| random.below(range.end - range.start)),
                pauses: random.one_in(5).then(|| random.below(3000)),
                ..Reply::default()
            }
        };
        let (engine, object, data, asked) = copy(seed, "20", replies);
        let slot = engine.tuning.requests.acquire().await;
        let flight = Arc::new(slot.flight(PART, PART, false, replaced).unwrap());
        flight.holds(slot);
        let data = data.slice(..PART as usize);
        let own = SdkBody::from_body_1_x(Body {
            data: data.clone(),
            random: random.clone(),
            speed: SPEEDS[random.below(4) as usize],
            breaks: None,
            at_once: None,
            pauses: Some(random.below(500)),
            next: Box::pin(tokio::time::sleep(Duration::ZERO)),
        });
        let (gives, chance) = (flight.clone(), random.clone());
        let mut others = JoinSet::new();
        others.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1 + chance.below(300))).await;
                gives.may_give(chance.below(PART / 4), chance.one_in(4));
            }
        });
        let source = Source::new(&engine, &object);
        let mut body = shared(
            ByteStream::new(own).into(),
            0,
            flight.clone(),
            source.into(),
        );
        let (mut came, mut failed) = (0, false);
        while let Some(chunk) = body.next().await {
            let Ok(chunk) = chunk else {
                failed = true;
                break;
            };
            assert!(data[came..].starts_with(&chunk), "{seed} {came}");
            came += chunk.len();
            if random.one_in(30) {
                tokio::time::sleep(Duration::from_millis(random.below(400))).await;
            }
        }
        // Only what comes behind the end of the first request can fail.
        let all = came == PART as usize;
        let may_fail = faults && flight.failed_behind().is_some() && !all;
        assert!(if failed { may_fail } else { all }, "{seed} {came}");
        drop((body, flight, others));
        tokio::time::sleep(Duration::from_millis(1)).await;
        let slots = engine.tuning.requests.in_flight();
        assert_eq!(slots, 0, "{seed} {:?}", asked.lock().unwrap());
    }
}
