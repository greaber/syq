//! Downloads whose ranges several requests bring, with the code of real copies, but scripted
//! connections and a virtual clock.
use super::super::{fast, subtrees, Engine};
use super::*;
use crate::s3::part_sum::PartCheck;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use futures_util::FutureExt;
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

/// A service that is 20 ms away. Each connection moves 40 MiB in a second, but some move
/// hardly anything.
#[derive(Clone, Debug)]
struct Store {
    data: Bytes,
    random: Random,
    fault: &'static str,
    /// The ranges that were asked for.
    asked: Arc<Mutex<Vec<Range<u64>>>>,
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
        self.asked.lock().unwrap().push(range.clone());
        // One that takes over the end of another's range.
        let takes_over = range.start % PART != 0;
        let Self {
            random,
            data,
            fault,
            ..
        } = self.clone();
        let size = data.len();
        HttpConnectorFuture::new(async move {
            if fault == "silent" && random.one_in(6) {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(Duration::from_millis(20 + random.below(20))).await;
            if fault == "refuses" && random.one_in(5) {
                let error = SdkBody::from("<Error><Code>SlowDown</Code></Error>");
                return Ok(HttpResponse::new(503.try_into().unwrap(), error));
            }
            let body = Body {
                speed: if random.one_in(4) { 64 << 10 } else { 40 << 20 },
                breaks: (fault == "breaks" && random.one_in(5))
                    .then(|| random.below(range.end - range.start)),
                next: Box::pin(tokio::time::sleep(Duration::ZERO)),
                data: data.slice(range.start as usize..range.end as usize),
                random,
            };
            let body = SdkBody::from_body_1_x(body);
            let mut response = HttpResponse::new(206.try_into().unwrap(), body);
            let etag = match fault == "changes" && takes_over {
                true => "\"another\"",
                false => "\"object\"",
            };
            let headers = response.headers_mut();
            headers.insert("etag", etag);
            headers.insert("content-length", (range.end - range.start).to_string());
            let part = format!("bytes {}-{}/{size}", range.start, range.end - 1);
            headers.insert("content-range", part);
            Ok(response)
        })
    }
}

/// A copy of the object, and what it holds and what is asked for.
fn copy(seed: u64, fault: &'static str) -> (Engine, Object, Bytes, Arc<Mutex<Vec<Range<u64>>>>) {
    let store = Store {
        data: data(),
        random: Random(Arc::new(Mutex::new(seed))),
        fault,
        asked: Arc::default(),
    };
    let (data, asked) = (store.data.clone(), store.asked.clone());
    let mut engine: Engine = super::super::tests::engine(&[
        "cp",
        "--s3-retries",
        "20",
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
async fn download(seed: u64, fault: &'static str) -> Result<(Vec<Range<u64>>, f64)> {
    let (engine, object, data, asked) = copy(seed, fault);
    let started = tokio::time::Instant::now();
    let siblings = fast::Siblings::default();
    let check = PartCheck::from(crate::hashing::HashAlgorithm::Blake3);
    let parts = (0..PARTS).map(|index| {
        let (engine, object, siblings, data) = (&engine, &object, &siblings, &data);
        async move {
            let (offset, mut chunks) = (index * PART, Vec::new());
            let mut tree = subtrees::Part::new(offset, PART);
            let (hash, _) = engine
                .download_fast_range_into(
                    object,
                    fast::DownloadSink::Memory(&mut chunks),
                    offset,
                    PART,
                    None,
                    None,
                    Some((check, PART)),
                    Some(&mut tree),
                    None,
                    Some(siblings),
                )
                .await?;
            let part = data.slice(offset as usize..(offset + PART) as usize);
            assert!(chunks.concat() == part, "{index}");
            let mut sum = check.sum();
            sum.update(&part);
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
    // All slots are free again.
    let slots: Vec<_> = (0..16)
        .map(|_| engine.tuning.requests.acquire().now_or_never())
        .collect();
    assert!(fault == "refuses" || slots.iter().all(Option::is_some));
    let asked = asked.lock().unwrap().clone();
    Ok((asked, took))
}

#[tokio::test(start_paused = true)]
async fn whatever_connections_do_all_bytes_arrive_in_order() {
    for fault in ["", "silent", "breaks", "refuses"] {
        let mut taken_over = 0;
        for seed in 0..40 {
            let (asked, took) = download(seed, fault).await.unwrap();
            taken_over += asked.iter().filter(|range| range.start % PART != 0).count();
            // A connection that crawls would take 16 seconds for a part, and syq would wait for
            // an answer for a minute. Some get none several times in a row.
            let most = if fault == "silent" { 10.0 } else { 4.0 };
            assert!(
                fault == "refuses" || took < most,
                "{fault} {seed}: {took} {asked:?}"
            );
        }
        assert!(taken_over > 40, "{fault}: {taken_over}");
    }
}

/// Whether one that takes over finds that, or the range's own request afterwards.
#[tokio::test(start_paused = true)]
async fn an_object_that_changes_meanwhile_fails() {
    let error = download(1, "changes").await.unwrap_err();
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
        let (engine, object, data, asked) = copy(3, "");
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
        let body = shared(
            Some(ByteStream::new(own)),
            PART,
            flight.clone(),
            source.into(),
        );
        let bytes = body.collect().await.unwrap().into_bytes();
        assert!(
            bytes == data.slice(PART as usize..2 * PART as usize),
            "{piece} {keeps}"
        );
        assert_eq!(flight.brought(), keeps.min(piece as u64), "{piece} {keeps}");
        assert!(!asked.lock().unwrap().is_empty());
    }
}
