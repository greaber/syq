use super::{wire::Reply, *};

enum Slot {
    Awaiting(oneshot::Sender<Answer>),
    Reading(mpsc::Sender<Option<Frame<Bytes>>>),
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
                    // One extra place for End, which consumes no credit.
                    let (frames, receiver) = mpsc::channel(CREDITS + 1);
                    *self = Self::Reading(frames);
                    SdkBody::from_body_1_x(Download {
                        receiver,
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
            (Slot::Reading(tx), reply) => {
                let frame = match reply {
                    Reply::Data(bytes) if bytes.len() <= SHORT => {
                        Some(Frame::data(Bytes::copy_from_slice(bytes)))
                    }
                    Reply::Trailers(fields) => {
                        Some(Frame::trailers(fields.decode(&wire::Template::default())?))
                    }
                    Reply::End => None,
                    _ => anyhow::bail!("unexpected storage response"),
                };
                let more = frame.is_some();
                match tx.try_send(frame) {
                    Ok(()) if more => *self = Slot::Reading(tx),
                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        anyhow::bail!("storage response exceeded credit")
                    }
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

struct Download {
    receiver: mpsc::Receiver<Option<Frame<Bytes>>>,
    cancel: Option<Cancel>,
}
impl Body for Download {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        if self.cancel.is_none() {
            return Poll::Ready(None);
        }
        let result = match ready!(self.receiver.poll_recv(cx)) {
            Some(Some(frame)) => {
                let cancel = self.cancel.as_ref().unwrap();
                let _ = cancel.control.send(cancel.id | wire::CREDIT);
                Some(Ok(frame))
            }
            Some(None) => {
                self.cancel.take().unwrap().disarm();
                None
            }
            None => {
                self.cancel.take();
                Some(Err(std::io::Error::other("storage response interrupted")))
            }
        };
        Poll::Ready(result)
    }

    fn is_end_stream(&self) -> bool {
        self.cancel.is_none()
    }
}
