use super::{wire::Reply, *};
use std::task::Waker;

enum Slot {
    Awaiting(oneshot::Sender<Answer>),
    Reading(Writer),
    Closed,
}

impl Slot {
    fn apply(
        &mut self,
        id: u8,
        reply: Reply<'_>,
        control: &mpsc::UnboundedSender<Update>,
        headers: &mut wire::Template,
    ) -> Result<()> {
        match (std::mem::replace(self, Slot::Closed), reply) {
            (Slot::Awaiting(tx), Reply::Reset(reason)) => {
                let _ = tx.send(Err(reset_error(reason.into())));
            }
            (
                Slot::Awaiting(tx),
                Reply::Head {
                    status,
                    fields,
                    complete,
                },
            ) => {
                let mut head = http::Response::builder()
                    .status(status)
                    .version(http::Version::HTTP_2)
                    .body(())?;
                fields.remember(headers)?;
                if tx.is_closed() {
                    return Ok(());
                }
                *head.headers_mut() = fields.decode(headers)?;
                let body = if let Some(data) = complete {
                    ensure!(data.len() <= SHORT);
                    SdkBody::from(Bytes::copy_from_slice(data))
                } else {
                    let shared = Arc::new(Mutex::new(Buffer::default()));
                    *self = Self::Reading(Writer(Arc::downgrade(&shared)));
                    SdkBody::from_body_1_x(Download {
                        shared,
                        consumed: 0,
                        cancel: Some(Cancel {
                            id,
                            control: control.clone(),
                        }),
                    })
                };
                if tx.send(Ok(head.map(|_| body))).is_err() {
                    // The caller disappeared while we built the response.
                    *self = Self::Closed;
                }
            }
            // If headers have arrived, a reset is a body error. Closing the
            // writer without an explicit End makes the reader observe it.
            (Slot::Reading(_), Reply::Reset(_)) | (Slot::Closed, _) => {}
            (Slot::Reading(mut writer), reply) => {
                if writer.push(reply)? {
                    *self = Self::Reading(writer);
                }
            }
            _ => anyhow::bail!("missing storage response headers"),
        }
        Ok(())
    }
}

pub(super) async fn responses(
    calls: Vec<Call>,
    control: mpsc::UnboundedSender<Update>,
    response: h2::client::ResponseFuture,
) -> Result<()> {
    let mut slots: Vec<_> = calls
        .into_iter()
        .map(|call| Slot::Awaiting(call.answer))
        .collect();
    let mut headers = wire::Template::default();
    let read = async {
        let mut stream = response.await?.into_body();
        let mut reader = wire::Reader::default();
        while let Some(data) = reader.next(&mut stream, wire::REPLY).await? {
            let (id, reply): (u8, Reply<'_>) = wire::unpack(&data)?;
            let slot = slots
                .get_mut(id as usize)
                .context("invalid storage response number")?;
            let finished = matches!(
                reply,
                Reply::Head {
                    complete: Some(_),
                    ..
                } | Reply::End
                    | Reply::Reset(_)
            );
            slot.apply(id, reply, &control, &mut headers)?;
            if finished {
                let _ = control.send(Update::Finished(id));
            }
        }
        anyhow::Ok(())
    }
    .await;
    // A stream reset can occur after the outer headers. It affects
    // unanswered requests only. A clean EOF without a reply is also an
    // interrupted operation, not evidence that the whole session died.
    let reset = match &read {
        Ok(()) => Some(h2::Reason::INTERNAL_ERROR),
        Err(e) => e
            .downcast_ref::<h2::Error>()
            .filter(|e| e.is_reset())
            .map(|e| e.reason().unwrap_or(h2::Reason::INTERNAL_ERROR)),
    };
    if let Some(reason) = reset {
        for slot in &mut slots {
            if matches!(slot, Slot::Awaiting(_)) {
                slot.apply(0, Reply::Reset(reason.into()), &control, &mut headers)?;
            }
        }
    }
    read
}

// Keep one bounded byte buffer per unfinished response. Reserving queue
// entries per DATA frame would either stall on many tiny frames or need
// room for tens of thousands of frames per response.
#[derive(Default)]
struct Buffer {
    bytes: BytesMut,
    trailers: Option<http::HeaderMap>,
    end: Option<bool>,
    reader: Option<Waker>,
}

// Only the reader owns the buffer. A cancelled download releases its
// queued bytes even if a sibling keeps the group alive.
struct Writer(std::sync::Weak<Mutex<Buffer>>);

impl Writer {
    fn push(&mut self, reply: Reply<'_>) -> Result<bool> {
        let Some(shared) = self.0.upgrade() else {
            return Ok(false);
        };
        let mut buf = shared.lock().unwrap();
        match reply {
            Reply::Data(bytes) if buf.trailers.is_none() => {
                ensure!(bytes.len() <= SHORT && buf.bytes.len() + bytes.len() <= WINDOW);
                buf.bytes.extend_from_slice(bytes);
            }
            Reply::Trailers(fields) if buf.trailers.is_none() => {
                buf.trailers = Some(fields.decode(&wire::Template::default())?);
            }
            Reply::End => {
                buf.end = Some(true);
                return Ok(false);
            }
            _ => anyhow::bail!("unexpected storage response"),
        }
        let reader = buf.reader.take();
        drop(buf);
        if let Some(waker) = reader {
            waker.wake();
        }
        Ok(true)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        let mut buf = shared.lock().unwrap();
        // An interrupted stream must never look like a clean EOF.
        buf.end.get_or_insert(false);
        let reader = buf.reader.take();
        drop(buf);
        if let Some(waker) = reader {
            waker.wake();
        }
    }
}

struct Download {
    shared: Arc<Mutex<Buffer>>,
    consumed: usize,
    cancel: Option<Cancel>,
}
impl Body for Download {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        let this = &mut *self;
        let Some(cancel) = &this.cancel else {
            return Poll::Ready(None);
        };
        let mut buf = this.shared.lock().unwrap();
        if !buf.bytes.is_empty() {
            let n = buf.bytes.len().min(SHORT);
            let bytes = buf.bytes.split_to(n).freeze();
            drop(buf);
            this.consumed += n;
            if this.consumed >= SHORT {
                this.consumed -= SHORT;
                let _ = cancel.control.send(Update::Credit(cancel.id));
            }
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        let Some(complete) = buf.end else {
            buf.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let trailers = buf.trailers.take();
        drop(buf);
        // Trailers and errors can both be the reader's last poll. The
        // response has already ended, so neither needs a withdrawal.
        this.cancel.take().unwrap().disarm();
        if complete {
            Poll::Ready(trailers.map(|fields| Ok(Frame::trailers(fields))))
        } else {
            Poll::Ready(Some(Err(std::io::Error::other(
                "storage response interrupted",
            ))))
        }
    }

    fn is_end_stream(&self) -> bool {
        self.cancel.is_none()
    }
}

#[cfg(test)]
#[tokio::test]
async fn the_sdk_can_finish_at_trailers_without_withdrawing_the_request() {
    let (control, mut updates) = mpsc::unbounded_channel();
    let mut fields = http::HeaderMap::new();
    fields.insert("x-result", "ok".parse().unwrap());
    let body = SdkBody::from_body_1_x(Download {
        shared: Arc::new(Mutex::new(Buffer {
            trailers: Some(fields),
            end: Some(true),
            ..Buffer::default()
        })),
        consumed: 0,
        cancel: Some(Cancel { id: 0, control }),
    });
    let bytes = aws_smithy_types::byte_stream::ByteStream::new(body);
    assert!(bytes.collect().await.unwrap().into_bytes().is_empty());
    assert!(updates.recv().await.is_none());
}
