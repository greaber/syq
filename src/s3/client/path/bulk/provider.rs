use super::{wire::Reply, *};
use tokio::sync::{Notify, Semaphore};

struct Control {
    cancel: Notify,
    credit: Semaphore,
}

struct Response<'a> {
    id: u8,
    control: &'a Control,
    records: mpsc::Sender<Bytes>,
    request_headers: &'a wire::Template,
    response_headers: &'a Mutex<wire::Template>,
}

impl Response<'_> {
    async fn emit(&self, reply: Reply<'_>) -> Result<()> {
        self.records
            .send(wire::pack(&(self.id, reply), wire::REPLY)?)
            .await?;
        Ok(())
    }

    async fn head(
        &self,
        status: u16,
        headers: &http::HeaderMap,
        complete: Option<&[u8]>,
    ) -> Result<()> {
        wire::check_headers(headers)?;
        // Reserve before locking. The first header block must enter the
        // queue before any reference to it, even on cancellation.
        let slot = self.records.reserve().await?;
        let mut table = self.response_headers.lock().unwrap();
        let reply = Reply::Head {
            status,
            fields: table.encode(headers),
            complete: complete.map(serde_bytes::Bytes::new),
        };
        let bytes = wire::pack(&(self.id, reply), wire::REPLY)?;
        table.first(headers);
        slot.send(bytes);
        Ok(())
    }

    async fn forward(
        &self,
        provider: &Provider,
        command: wire::Command<'_>,
        packet: &Bytes,
        permit: tuning::Permit,
    ) -> Result<()> {
        let (pool, request) = command.decode(packet, self.request_headers)?;
        if !provider.allows(&request) || !short(&request, pool, request.body().len()) {
            permit.unused();
            return self
                .emit(Reply::Reset(h2::Reason::REFUSED_STREAM.into()))
                .await;
        }
        let (reply, receipt) = provider
            .request(request.map(SdkBody::from), pool, Some(permit))
            .await?;
        let (head, mut body) = reply.into_parts();
        let status = head.status.as_u16();

        // Keep the common case to one record. Never wait for more bytes
        // before reporting response headers to the SDK's timeout machinery.
        let mut first = None;
        let complete = if body.is_end_stream() {
            Some(Bytes::new())
        } else {
            match body.frame().now_or_never() {
                Some(None) => Some(Bytes::new()),
                Some(Some(Ok(frame)))
                    if body.is_end_stream()
                        && frame.data_ref().is_some_and(|b| b.len() <= SHORT) =>
                {
                    Some(frame.into_data().unwrap())
                }
                Some(Some(Ok(frame))) => {
                    first = Some(Ok(frame));
                    None
                }
                Some(Some(Err(e))) => {
                    // The headers have arrived. Expose a failure on the body,
                    // just as when the first frame arrives one poll later.
                    first = Some(Err(e));
                    None
                }
                None => None,
            }
        };
        self.head(status, &head.headers, complete.as_deref())
            .await?;
        if complete.is_none() {
            loop {
                let frame = if let Some(frame) = first.take() {
                    frame
                } else {
                    let Some(frame) = body.frame().await else {
                        break;
                    };
                    frame
                }
                .map_err(|_| anyhow::anyhow!("storage response interrupted"))?;
                if let Some(data) = frame.data_ref() {
                    for chunk in data.chunks(SHORT) {
                        self.control
                            .credit
                            .acquire_many(chunk.len() as u32)
                            .await?
                            .forget();
                        self.emit(Reply::Data(chunk)).await?;
                    }
                } else if let Some(fields) = frame.trailers_ref() {
                    wire::check_headers(fields)?;
                    self.emit(Reply::Trailers(fields.into())).await?;
                }
            }
            self.emit(Reply::End).await?;
        }
        receipt.complete();
        Ok(())
    }

    async fn run(self, provider: &Provider, command: wire::Command<'_>, packet: &Bytes) {
        // A waiting request needs only its wire fields. Allocate the HTTP
        // request and provider future once the near-service budget admits it.
        let send = async {
            let permit = provider.room.acquire().await;
            Box::pin(self.forward(provider, command, packet, permit)).await
        };
        tokio::select! {
            biased;
            _ = self.control.cancel.notified() => {}
            outcome = send => if let Err(e) = outcome {
                let _ = self.emit(Reply::Reset(failure(&e).into())).await;
            }
        }
    }
}

async fn controls(input: &mut RecvStream, mut updates: Bytes, slots: &[Control]) -> Result<()> {
    loop {
        for &update in updates.iter() {
            // Calls cancelled before encoding are omitted from the list.
            // Their cancellation can still arrive with the other updates.
            let Some(slot) = slots.get((update & !wire::CREDIT) as usize) else {
                ensure!(update < COUNT as u8);
                continue;
            };
            if update & wire::CREDIT == 0 {
                slot.cancel.notify_one();
            } else {
                ensure!(slot.credit.available_permits() <= WINDOW - SHORT);
                slot.credit.add_permits(SHORT);
            }
        }
        let Some(next) = input.data().await else {
            return Ok(());
        };
        updates = next?;
        input.flow_control().release_capacity(updates.len())?;
    }
}

async fn write(mut sender: SendStream<Bytes>, mut records: mpsc::Receiver<Bytes>) -> Result<()> {
    while let Some(mut data) = records.recv().await {
        if let Ok(second) = records.try_recv() {
            let mut many = BytesMut::with_capacity(data.len() + second.len());
            many.extend_from_slice(&data);
            many.extend_from_slice(&second);
            while many.len() < 128 << 10 {
                let Ok(next) = records.try_recv() else { break };
                many.extend_from_slice(&next);
            }
            data = many.freeze();
        }
        mux::send(&mut sender, data, false).await?;
    }
    sender.send_data(Bytes::new(), true)?;
    Ok(())
}

pub(in super::super) async fn serve(
    provider: Arc<Provider>,
    mut input: RecvStream,
    mut response: h2::server::SendResponse<Bytes>,
) -> Result<()> {
    let mut reader = wire::Reader::default();
    let count = reader.count(&mut input).await?;
    let Ok(group) = provider.grouped.try_acquire_many(count as u32) else {
        // Never block with an unread body in the shared receive window.
        response.send_reset(PROVIDER_IO.into());
        return Ok(());
    };
    let data = reader
        .next(&mut input, (count * wire::COMMAND + 1).min(wire::REQUEST))
        .await?
        .context("missing storage requests")?;
    let mut commands: Vec<wire::Command<'_>> = wire::unpack(&data)?;
    let cancelled = reader.start(&mut input).await?;
    let mut seen = [false; COUNT];
    let mut request_headers = wire::Template::default();
    let response_headers = Mutex::new(wire::Template::default());
    for cmd in &commands {
        cmd.fields.remember(&mut request_headers)?;
        let id = cmd.id as usize;
        ensure!(id < COUNT && !std::mem::replace(&mut seen[id], true));
    }
    let n = 1 + commands
        .iter()
        .map(|cmd| cmd.id as usize)
        .max()
        .context("missing storage requests")?;
    let slots: Vec<_> = (0..n)
        .map(|_| Control {
            cancel: Notify::new(),
            credit: Semaphore::new(WINDOW),
        })
        .collect();
    // A cancelled first member may still supply the header template.
    commands.retain(|cmd| !cancelled[cmd.id as usize]);
    let (records, queue) = mpsc::channel(COUNT);
    let work = futures_util::future::join_all(commands.into_iter().map(|command| {
        Response {
            id: command.id,
            control: &slots[command.id as usize],
            records: records.clone(),
            request_headers: &request_headers,
            response_headers: &response_headers,
        }
        .run(&provider, command, &data)
    }));
    drop(records);
    let sender = response.send_response(http::Response::new(()), false)?;
    // The control reader must run even when the WAN writer is waiting
    // for capacity. Dropping this stream cancels all remaining futures.
    tokio::select! {
        biased;
        outcome = controls(&mut input,reader.remaining(), &slots) => return outcome,
        outcome = async {
            tokio::try_join!(async {work.await; anyhow::Ok(())}, write(sender,queue))?;
            anyhow::Ok(())
        } => outcome?,
    }
    // A client may still have credits in flight when we finish writing.
    // Send EOF first, release the requests and drain through the peer's EOF.
    // Dropping an open half instead resets every successful group.
    drop(data);
    drop(slots);
    drop(group);
    while let Some(chunk) = input.data().await {
        input.flow_control().release_capacity(chunk?.len())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_oversized_header_block_cannot_become_a_neighbors_template() {
        let (records, mut queue) = mpsc::channel(2);
        let control = Control {
            cancel: Notify::new(),
            credit: Semaphore::new(WINDOW),
        };
        let request = wire::Template::default();
        let response = Mutex::new(wire::Template::default());
        let make = |id| Response {
            id,
            control: &control,
            records: records.clone(),
            request_headers: &request,
            response_headers: &response,
        };
        let mut map = http::HeaderMap::new();
        let value = http::HeaderValue::from_bytes(&vec![b'a'; mux::HEADERS as usize]).unwrap();
        map.insert("x-result", value);
        let large = make(0);
        let err = large.head(200, &map, None).await.unwrap_err();
        large
            .emit(Reply::Reset(failure(&err).into()))
            .await
            .unwrap();
        map.insert("x-result", "small".parse().unwrap());
        make(1).head(200, &map, Some(b"ok")).await.unwrap();
        let record = queue.recv().await.unwrap();
        let (id, reply): (u8, Reply<'_>) = wire::unpack(&record[4..]).unwrap();
        assert_eq!(id, 0);
        assert!(matches!(reply, Reply::Reset(_)));
        let record = queue.recv().await.unwrap();
        let (id, reply): (u8, Reply<'_>) = wire::unpack(&record[4..]).unwrap();
        assert_eq!(id, 1);
        let Reply::Head {
            fields, complete, ..
        } = reply
        else {
            panic!("missing reply")
        };
        assert_eq!(fields.decode(&wire::Template::default()).unwrap(), map);
        assert_eq!(complete.unwrap().as_ref(), b"ok");
    }
}
