//! A range of an object that several requests bring, because one of them gave the end of it
//! away. Whoever reads it gets all of it in order, as if one had brought it.
use super::Permanent;
use crate::s3::{
    client::{self, Object},
    tuning::{Flight, Permit},
};
use anyhow::Result;
use aws_sdk_s3::{operation::get_object::GetObjectOutput, primitives::ByteStream, Client};
use aws_smithy_runtime_api::box_error::BoxError;
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use http_body::Frame;
use std::{
    collections::VecDeque,
    ops::Range,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit},
    task::JoinSet,
};

/// The chunks of some kilobytes each that a request reads ahead, if it runs beside the one
/// for what is in front of it, or if it only continues that one.
const AHEAD: usize = 4096;
const IN_TURN: usize = 16;

/// What it takes to ask for a part of an object.
pub(super) struct Source {
    pub client: Client,
    pub bucket: String,
    pub object: Object,
    /// The version that the user named.
    pub version: Option<String>,
}

/// Check that `response` brings `range` of the `object` that was planned.
pub(super) fn check(
    response: &GetObjectOutput,
    object: &Object,
    version: Option<&str>,
    range: &Range<u64>,
) -> Result<()> {
    client::check_version(version.or(object.version.as_deref()), response.version_id())
        .map_err(|error| Permanent(error.to_string()))?;
    let length = range.end - range.start;
    let part = || format!("bytes {}-{}/{}", range.start, range.end - 1, object.size);
    if response.content_length() != Some(length as i64)
        || response.e_tag() != Some(object.etag.as_str())
        || (length > 0 && response.content_range() != Some(part().as_str()))
    {
        return Err(Permanent("S3 response length, range, or ETag differs".into()).into());
    }
    Ok(())
}

/// What another request brings, and the room in memory for it if it runs ahead.
struct Rest {
    chunks: mpsc::Receiver<Result<Bytes, BoxError>>,
    _task: JoinSet<()>,
    _ahead: Option<OwnedSemaphorePermit>,
}

struct SharedRange {
    /// What the first request brings, until it has brought all that it is still to bring.
    own: Option<SdkBody>,
    /// Where that begins in the object, and how much of it has been read.
    start: u64,
    read: u64,
    flight: Arc<Flight>,
    /// What comes behind it, in order.
    rests: VecDeque<Rest>,
    source: Arc<Source>,
}

/// What is at `start` of the object and behind it, as far as the request of `flight` was to
/// go. It had given all of that away if it has no `body`.
pub(super) fn shared(
    body: Option<ByteStream>,
    start: u64,
    flight: Arc<Flight>,
    source: Arc<Source>,
) -> ByteStream {
    ByteStream::new(SdkBody::from_body_1_x(SharedRange {
        own: body.map(ByteStream::into_inner),
        start,
        read: 0,
        flight,
        rests: VecDeque::new(),
        source,
    }))
}

impl http_body::Body for SharedRange {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        let (until, given) = this.flight.reads(cx);
        if let Some(piece) = given {
            let range = this.start + piece.range.start..this.start + piece.range.end;
            let replaced = this.flight.is_replaced();
            let rest = ask(
                this.source.clone(),
                range,
                piece.ahead,
                (piece.slot, replaced),
            );
            this.rests.push_front(rest);
        }
        while let Some(own) = &mut this.own {
            if this.read >= until && !this.rests.is_empty() {
                // The service may still send more on this connection, so nobody else can use it.
                this.own = None;
                break;
            }
            let Some(frame) = ready!(Pin::new(own).poll_frame(cx)) else {
                return Poll::Ready(None);
            };
            let Ok(mut chunk) = frame?.into_data() else {
                continue;
            };
            if !this.rests.is_empty() {
                chunk.truncate((until - this.read).min(chunk.len() as u64) as usize);
            }
            this.read += chunk.len() as u64;
            this.flight.arrived(chunk.len());
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        while let Some(rest) = this.rests.front_mut() {
            match ready!(rest.chunks.poll_recv(cx)) {
                Some(chunk) => {
                    if chunk.is_err() {
                        this.flight.fails_behind();
                    }
                    return Poll::Ready(Some(chunk.map(Frame::data)));
                }
                None => _ = this.rests.pop_front(),
            }
        }
        Poll::Ready(None)
    }
}

/// Have another request bring `range` of the object, in this slot. That one can only be
/// replaced in turn if the first one could.
fn ask(
    source: Arc<Source>,
    range: Range<u64>,
    ahead: Option<OwnedSemaphorePermit>,
    slot: (Permit, bool),
) -> Rest {
    let (sender, chunks) = mpsc::channel(if ahead.is_some() { AHEAD } else { IN_TURN });
    let mut task = JoinSet::new();
    task.spawn(Box::pin(async move {
        if let Err(error) = bring(source, range, slot, &sender).await {
            // Nobody may wait for it any more.
            let _ = sender.send(Err(error.into())).await;
        }
    }));
    Rest {
        chunks,
        _task: task,
        _ahead: ahead,
    }
}

async fn bring(
    source: Arc<Source>,
    range: Range<u64>,
    (mut slot, replaced): (Permit, bool),
    sender: &mpsc::Sender<Result<Bytes, BoxError>>,
) -> Result<()> {
    let length = range.end - range.start;
    let flight = Arc::new(slot.piece(length, replaced));
    let object = &source.object;
    let request = source
        .client
        .get_object()
        .bucket(&source.bucket)
        .key(&object.key)
        .range(format!("bytes={}-{}", range.start, range.end - 1))
        .set_version_id(object.version.clone())
        .customize()
        .config_override(client::without_sdk_retries())
        .send();
    let body = tokio::select! {
        biased;
        response = slot.run(request) => {
            let response = response.map_err(client::get_error)?;
            check(&response, object, source.version.as_deref(), &range)?;
            Some(response.body)
        }
        () = flight.given_up() => None,
    };
    let mut body = shared(body, range.start, flight.clone(), source.clone());
    let mut came = 0;
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        came += chunk.len() as u64;
        if sender.send(Ok(chunk)).await.is_err() {
            return Ok(());
        }
    }
    anyhow::ensure!(came == length, "S3 body truncated");
    slot.completed(flight.brought());
    Ok(())
}

#[cfg(test)]
mod tests;
