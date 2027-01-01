//! A range of an object that several requests bring, because one of them gave the end of it
//! away. Whoever reads it gets all of it in order, as if one had brought it.
//!
//! What came in front of a failed request is right. But the bytes of a request that fails
//! after some have been passed on may be wrong, as a checksum at its end can show. Then all
//! of the range has to come again.
use super::{Engine, Permanent};
use crate::s3::{
    client::{self, Object},
    retry,
    source_version::SourceVersion,
    tuning::{Flight, Permit, Piece, VAIN},
};
use anyhow::Result;
use aws_sdk_s3::{operation::get_object::GetObjectOutput, primitives::ByteStream, Client};
use aws_smithy_checksums::{http::HttpChecksum, ChecksumAlgorithm};
use aws_smithy_runtime_api::box_error::BoxError;
use aws_smithy_types::body::SdkBody;
use base64::Engine as _;
use bytes::Bytes;
use http_body::{Body, Frame};
use std::{
    collections::VecDeque,
    ops::Range,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit},
    task::JoinSet,
    time::Instant,
};

/// The chunks of some kilobytes each that a request reads ahead, if it runs beside the one
/// for what is in front of it, or if it only continues that one.
const AHEAD: usize = 4096;
const IN_TURN: usize = 16;
/// The first request ends once another one has got further, if that has brought at least so
/// much. The first few bytes tell little, since the service may pause after them.
const ENOUGH: u64 = 64 << 10;

/// What it takes to ask for a part of an object.
pub(super) struct Source {
    client: Client,
    bucket: String,
    object: Object,
    /// The version that the user named.
    version: Option<String>,
    /// Whether requests name that of the object.
    source_version: Arc<SourceVersion>,
    /// Whether the copy is to end.
    cancelled: Arc<AtomicBool>,
}

impl Source {
    pub fn new(engine: &Engine, object: &Object) -> Self {
        Self {
            client: engine.client.clone(),
            bucket: engine.options.bucket.clone(),
            object: object.clone(),
            version: engine.options.source_version.clone(),
            source_version: engine.source_version.clone(),
            cancelled: engine.cancelled.clone(),
        }
    }

    /// Wait for the `delay`, unless the copy ends meanwhile.
    async fn is_left_alone(&self, delay: Duration) -> Result<(), BoxError> {
        let until = Instant::now() + delay;
        while !self.cancelled.load(Relaxed) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            tokio::time::sleep(left.min(Duration::from_millis(100))).await;
        }
        Err("S3 copy cancelled".into())
    }
}

/// What a request for a range brings.
pub(super) struct Answer {
    pub body: ByteStream,
    /// What it adds up to, if the service said that.
    sum: Option<Sum>,
    /// It has a checksum that would take long to compute twice. The SDK does so, but compares
    /// it only at the end of what this request brings.
    pub whole: bool,
}
impl Answer {
    /// Whether only the end of it shows if all of it is right.
    pub fn is_checked(&self) -> bool {
        self.whole || self.sum.is_some()
    }
}
struct Sum {
    so_far: Box<dyn HttpChecksum>,
    expected: Vec<u8>,
}
impl Answer {
    /// The user may have told the `client` to leave checksums alone, which some services send
    /// for something else.
    pub fn new(answer: GetObjectOutput, client: &Client) -> Self {
        use aws_sdk_s3::config::ResponseChecksumValidation::WhenRequired;
        let left_alone = client.config().response_checksum_validation() == Some(&WhenRequired);
        if left_alone {
            let (body, sum, whole) = (answer.body, None, false);
            return Self { body, sum, whole };
        }
        use ChecksumAlgorithm::{Crc32, Crc32c, Crc64Nvme};
        // Those of an object that was sent in parts cannot be decoded, and say nothing about
        // its contents.
        let decode = |sum: &str| base64::engine::general_purpose::STANDARD.decode(sum).ok();
        let crcs = [
            (Crc64Nvme, answer.checksum_crc64_nvme()),
            (Crc32c, answer.checksum_crc32_c()),
            (Crc32, answer.checksum_crc32()),
        ];
        let crc = crcs.into_iter().find_map(|(crc, sum)| Some((crc, sum?)));
        let hash = answer.checksum_sha1().or(answer.checksum_sha256());
        Self {
            whole: crc.is_none() && hash.and_then(decode).is_some(),
            sum: crc.and_then(|(crc, sum)| {
                Some(Sum {
                    so_far: crc.into_impl(),
                    expected: decode(sum)?,
                })
            }),
            body: answer.body,
        }
    }
}
#[cfg(test)]
impl From<ByteStream> for Answer {
    fn from(body: ByteStream) -> Self {
        let (sum, whole) = (None, false);
        Self { body, sum, whole }
    }
}

/// Check that `response` brings `range` of the `object` that was planned.
pub(super) fn check(
    response: &GetObjectOutput,
    object: &Object,
    version: Option<&str>,
    range: &Range<u64>,
) -> Result<()> {
    let (planned, received) = (object.version.as_deref(), response.version_id());
    client::check_planned_version(&object.key, version, planned, received)
        .map_err(|error| Permanent(error.to_string()))?;
    let length = range.end - range.start;
    let part = || format!("bytes {}-{}/{}", range.start, range.end - 1, object.size);
    if response.content_length() != Some(length as i64)
        || response.e_tag() != Some(object.etag.as_str())
        || (length > 0 && response.content_range() != Some(part().as_str()))
    {
        if response.e_tag() == Some(object.etag.as_str()) {
            crate::s3::surprises::check_bytes(response.content_range(), range.start, range.end);
        }
        return Err(Permanent("S3 response length, range, or ETag differs".into()).into());
    }
    Ok(())
}

/// What another request brings, and the room in memory for it if it runs ahead.
struct Rest {
    size: u64,
    chunks: mpsc::Receiver<Result<Bytes, Failure>>,
    /// What came that has not been passed on, how many bytes that is, and how many the first
    /// request had brought as well.
    came: VecDeque<Bytes>,
    further: u64,
    twice: u64,
    /// Whether some of it has been passed on.
    begun: bool,
    _task: JoinSet<()>,
    _ahead: Option<OwnedSemaphorePermit>,
}
impl Rest {
    /// The first request has brought the first `beyond` bytes of this as well. Ready once there
    /// is more than that, and `enough` bytes in all or all of them, or if this fails before.
    /// `None` if nothing more comes.
    fn poll_further(
        &mut self,
        beyond: u64,
        enough: u64,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<(), Failure>>> {
        loop {
            while let Some(first) = self.came.front_mut() {
                let twice = (beyond - self.twice).min(first.len() as u64);
                self.twice += twice;
                self.further -= twice;
                _ = first.split_to(twice as usize);
                if !first.is_empty() {
                    break;
                }
                self.came.pop_front();
            }
            if self.further > 0 && self.further + self.twice >= enough.min(self.size) {
                return Poll::Ready(Some(Ok(())));
            }
            match ready!(self.chunks.poll_recv(cx)) {
                Some(Ok(chunk)) => {
                    self.further += chunk.len() as u64;
                    self.came.push_back(chunk);
                }
                Some(Err(failure)) => return Poll::Ready(Some(Err(failure))),
                None => return Poll::Ready(None),
            }
        }
    }
    fn next(&mut self) -> Option<Bytes> {
        let next = self.came.pop_front()?;
        self.further -= next.len() as u64;
        self.begun = true;
        Some(next)
    }
    /// For how long the service should be left alone at least, if this has failed.
    fn quiet(&mut self) -> Duration {
        let failures = std::iter::from_fn(|| self.chunks.try_recv().ok()).filter_map(Result::err);
        failures
            .map(|failure| failure.delay)
            .max()
            .unwrap_or_default()
    }
}
/// Why it did not bring all, and for how long the service should be left alone.
struct Failure {
    error: BoxError,
    delay: Duration,
}
impl<E: Into<BoxError>> From<E> for Failure {
    fn from(error: E) -> Self {
        let (error, delay) = (error.into(), Duration::ZERO);
        Self { error, delay }
    }
}

struct SharedRange {
    /// What the first request brings. It goes on until the next one of the others has got
    /// further, so that nobody waits for those.
    own: Option<SdkBody>,
    /// What all of it adds up to.
    sum: Option<Sum>,
    /// Where that begins in the object.
    start: u64,
    flight: Arc<Flight>,
    /// What comes behind it, in order, and how much of that the first request had brought as
    /// well when it ended.
    rests: VecDeque<Rest>,
    beyond: u64,
    source: Arc<Source>,
}

/// What is at `start` of the object and behind it, as far as the request of `flight` was to
/// go, which has got this `answer`.
pub(super) fn shared(
    answer: Answer,
    start: u64,
    flight: Arc<Flight>,
    source: Arc<Source>,
) -> ByteStream {
    ByteStream::new(SdkBody::from_body_1_x(SharedRange {
        own: Some(answer.body.into_inner()),
        sum: answer.sum,
        start,
        flight,
        rests: VecDeque::new(),
        beyond: 0,
        source,
    }))
}

impl SharedRange {
    /// The first request ends here. The service may still send more on its connection, so
    /// nobody else can use that.
    fn ends(&mut self) {
        self.own = None;
        self.beyond = self.flight.ends();
    }
    /// The first request is to bring the next one of the `rests` after all, as it already has,
    /// or as that `failed` before it got any further.
    fn takes_back(&mut self, failed: bool) {
        if let Some(mut rest) = self.rests.pop_front() {
            // The service may have told it to leave it alone.
            self.flight.leaves_alone(rest.quiet());
            self.flight.takes_back(rest.size, failed);
        }
    }
    /// One of them has failed for good. The service may have told others to leave it alone.
    fn fails(&mut self, error: BoxError) -> Poll<Option<Result<Bytes, BoxError>>> {
        let quiet = self.rests.iter_mut().map(Rest::quiet).max();
        self.flight.leaves_alone(quiet.unwrap_or_default());
        Poll::Ready(Some(Err(error)))
    }
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, BoxError>>> {
        while let Some(own) = &mut self.own {
            let (beyond, given) = self.flight.reads(cx);
            if let Some(piece) = given {
                let size = piece.range.end - piece.range.start;
                if beyond >= Some(size) {
                    // All of it has come meanwhile.
                    piece.slot.into_iter().for_each(Permit::unused);
                    self.flight.takes_back(size, false);
                    continue;
                }
                let slot = piece.slot.is_none().then(|| self.flight.slot());
                if piece.replaces() {
                    self.ends();
                }
                let rest = ask(self.source.clone(), self.start, piece, slot.flatten());
                self.rests.push_front(rest);
                continue;
            }
            // Those behind that have begun already.
            if let Some(rest) = self.rests.front_mut() {
                // Before its turn, it only matters whether it has begun. And if nobody else can have
                // a slot, that of the first request is worth more than being sure.
                let sure = beyond.is_some() && self.flight.has_room();
                let enough = if sure { ENOUGH } else { 1 };
                match rest.poll_further(beyond.unwrap_or(0), enough, cx) {
                    Poll::Ready(Some(Err(failure))) => {
                        self.flight.leaves_alone(failure.delay);
                        self.takes_back(true);
                        continue;
                    }
                    _ if beyond >= Some(rest.size) => {
                        self.takes_back(false);
                        continue;
                    }
                    Poll::Ready(None) => {
                        self.takes_back(true);
                        continue;
                    }
                    Poll::Ready(Some(Ok(()))) if beyond.is_some() => {
                        self.ends();
                        break;
                    }
                    Poll::Ready(Some(Ok(()))) => self.flight.has_help(),
                    Poll::Pending => {}
                }
            }
            let frame = match ready!(Pin::new(own).poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => return self.fails(error),
                None => return Poll::Ready(None),
            };
            if let Ok(chunk) = frame.into_data() {
                self.flight.arrived(chunk.len());
                return Poll::Ready(Some(Ok(chunk)));
            }
        }
        while let Some(rest) = self.rests.front_mut() {
            match ready!(rest.poll_further(self.beyond, 1, cx)) {
                Some(Ok(())) => return Poll::Ready(rest.next().map(Ok)),
                Some(Err(failure)) => {
                    self.flight.fails_behind(rest.begun || self.sum.is_some());
                    self.flight.leaves_alone(failure.delay);
                    return self.fails(failure.error);
                }
                None => {
                    self.beyond = self.beyond.saturating_sub(rest.size);
                    self.rests.pop_front();
                }
            }
        }
        Poll::Ready(None)
    }
}
impl Body for SharedRange {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        let chunk = ready!(this.poll_chunk(cx)).transpose()?;
        let Some(chunk) = chunk else {
            // The SDK has compared nothing if the first request did not bring all.
            let right = this
                .sum
                .take()
                .is_none_or(|sum| sum.so_far.finalize()[..] == sum.expected[..]);
            let wrong = || Err("the range differs from the checksum of the service".into());
            return Poll::Ready((!right).then(wrong));
        };
        if let Some(sum) = &mut this.sum {
            sum.so_far.update(&chunk);
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }
}

/// Have another request bring `piece` of what is at `start` of the object and behind it, with
/// its own `slot` or that of the piece.
fn ask(source: Arc<Source>, start: u64, mut piece: Piece, slot: Option<Permit>) -> Rest {
    let (ahead, size) = (piece.ahead.take(), piece.range.end - piece.range.start);
    let (sender, chunks) = mpsc::channel(if ahead.is_some() { AHEAD } else { IN_TURN });
    let mut task = JoinSet::new();
    task.spawn(Box::pin(async move {
        if let Err(failure) = bring(source, start, piece, slot, &sender).await {
            // Nobody may wait for it any more.
            let _ = sender.send(Err(failure)).await;
        }
    }));
    Rest {
        size,
        chunks,
        came: VecDeque::new(),
        further: 0,
        twice: 0,
        begun: false,
        _task: task,
        _ahead: ahead,
    }
}

async fn bring(
    source: Arc<Source>,
    start: u64,
    mut piece: Piece,
    slot: Option<Permit>,
    sender: &mpsc::Sender<Result<Bytes, Failure>>,
) -> Result<(), Failure> {
    let mut slot = piece.slot.take().or(slot).ok_or("nobody has a slot")?;
    let mut range = start + piece.range.start..start + piece.range.end;
    for _ in 0..VAIN {
        let flight = Arc::new(piece.flight(&slot, range.end - range.start));
        let brought = fetch(&source, &mut range, slot, Some(&flight), sender).await;
        let quiet = flight.quiet();
        if flight.failed_behind() != Some(false) {
            return brought.map_err(|failure| Failure {
                delay: failure.delay.max(quiet),
                ..failure
            });
        }
        // This one had given some away as well, which it has to bring by itself.
        source.is_left_alone(quiet).await?;
        slot = flight.another_slot().await;
    }
    fetch(&source, &mut range, slot, None, sender).await
}

/// Pass on what a request for `range` brings, which begins behind that then. Others can help
/// it if there is a `flight`.
async fn fetch(
    source: &Arc<Source>,
    range: &mut Range<u64>,
    mut slot: Permit,
    flight: Option<&Arc<Flight>>,
    sender: &mpsc::Sender<Result<Bytes, Failure>>,
) -> Result<(), Failure> {
    let (start, object) = (range.start, &source.object);
    let part = format!("bytes={}-{}", start, range.end - 1);
    let version = object.version.as_deref();
    let request = source.source_version.request(version, |version| {
        source
            .client
            .get_object()
            .bucket(&source.bucket)
            .key(&object.key)
            .range(&part)
            .set_version_id(version)
            .customize()
            .config_override(client::without_sdk_retries())
            .send()
    });
    let response = slot.run(request).await.map_err(|error| Failure {
        delay: retry::error_delay(0, &error),
        error: client::get_error(error).into(),
    })?;
    check(&response, object, source.version.as_deref(), range)?;
    let answer = Answer::new(response, &source.client);
    let (mut body, slot) = match flight.filter(|flight| flight.answered(answer.whole)) {
        Some(flight) => {
            flight.holds(slot);
            (shared(answer, start, flight.clone(), source.clone()), None)
        }
        None => (answer.body, Some(&mut slot)),
    };
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        range.start += chunk.len() as u64;
        if sender.send(Ok(chunk)).await.is_err() {
            return Ok(());
        }
    }
    if range.start != range.end {
        return Err("S3 body truncated".into());
    }
    match (slot, flight) {
        (Some(slot), flight) => {
            let bytes = range.end - start;
            if let Some(flight) = flight {
                flight.arrived(bytes as usize);
            }
            slot.completed(bytes);
        }
        (None, flight) => flight.into_iter().for_each(|flight| flight.frees()),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
