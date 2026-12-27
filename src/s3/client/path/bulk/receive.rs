use super::{wire::Reply, *};
use bytes::BytesMut;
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
        control: &mpsc::UnboundedSender<u8>,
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
                *head.headers_mut() = fields.decode(headers)?;
                let body = if let Some(data) = complete {
                    ensure!(data.len() <= SHORT);
                    SdkBody::from(Bytes::copy_from_slice(data))
                } else {
                    let writer = Writer::default();
                    let shared = writer.shared.clone();
                    *self = Self::Reading(writer);
                    SdkBody::from_body_1_x(Download {
                        shared,
                        consumed: 0,
                        cancel: Some(Cancel {
                            id,
                            control: control.clone(),
                        }),
                    })
                };
                let _ = tx.send(Ok(head.map(|_| body)));
            }
            // If headers have arrived, a reset is a body error. Closing the
            // queue without an explicit End makes the reader observe it.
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
    control: mpsc::UnboundedSender<u8>,
    response: h2::client::ResponseFuture,
) -> Result<()> {
    let mut slots: Vec<_> = calls
        .into_iter()
        .map(|call| Slot::Awaiting(call.answer))
        .collect();
    let mut headers = wire::Template::default();
    let mut stream = match response.await {
        Ok(r) => r.into_body(),
        Err(e) => {
            if let Some(reason) = e.reason().filter(|_| e.is_reset()) {
                for slot in &mut slots {
                    slot.apply(0, Reply::Reset(reason.into()), &control, &mut headers)?;
                }
            }
            return Err(e.into());
        }
    };
    let mut reader = wire::Reader::default();
    while let Some(data) = reader.next(&mut stream, wire::REPLY).await? {
        let (id, reply): (u8, Reply<'_>) = wire::unpack(&data)?;
        let slot = slots
            .get_mut(id as usize)
            .context("invalid storage response number")?;
        slot.apply(id, reply, &control, &mut headers)?;
    }
    Ok(())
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

#[derive(Default)]
struct Writer {
    shared: Arc<Mutex<Buffer>>,
    trailers: bool,
}

impl Writer {
    fn push(&mut self, reply: Reply<'_>) -> Result<bool> {
        let mut buf = self.shared.lock().unwrap();
        match reply {
            Reply::Data(bytes) if !self.trailers => {
                ensure!(bytes.len() <= SHORT && buf.bytes.len() + bytes.len() <= WINDOW);
                buf.bytes.extend_from_slice(bytes);
            }
            Reply::Trailers(fields) if !self.trailers => {
                buf.trailers = Some(fields.decode(&wire::Template::default())?);
                self.trailers = true;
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
        let mut buf = self.shared.lock().unwrap();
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
                let _ = cancel.control.send(cancel.id | wire::CREDIT);
            }
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        if let Some(fields) = buf.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(fields))));
        }
        let Some(complete) = buf.end else {
            buf.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        drop(buf);
        let mut cancel = this.cancel.take().unwrap();
        if complete {
            cancel.disarm();
            Poll::Ready(None)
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
