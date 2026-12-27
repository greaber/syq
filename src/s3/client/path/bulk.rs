//! A group contains only short requests already available to send. There
//! is no timer and no barrier across responses. Storage admission is still
//! per request. A stalled or cancelled body has its own credit and lifetime.
mod provider;
mod receive;
mod wire;

use super::*;
use anyhow::ensure;
use bytes::BytesMut;
use http::{header, Method, Request};
use std::sync::atomic::AtomicUsize;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};

pub(super) use provider::serve;
pub(super) const METHOD: &str = "SYQ-BATCH";
const COUNT: usize = 32;
const SHORT: usize = tuning::PATH_BUFFER as usize;
// A credit buys SHORT bytes, independent of how the service fragments a
// response. The whole first range fits even if the caller has not read yet.
const CREDITS: usize = 4;
const WINDOW: usize = CREDITS * SHORT;
/// Bound the objects sharing the link, independently of the HTTP/2 stream
/// limit and the number of connections near the service.
pub(super) const CAPACITY: usize = 16_384;

// Keep the latency and memory cost of a single small transfer unchanged.
// Count calls awaiting headers, including the initial individual requests.
#[derive(Clone)]
pub(super) struct Queue(Arc<Shared>);

struct Shared {
    channel: SendRequest<Bytes>,
    waiting: AtomicUsize,
    grouped: Arc<Semaphore>,
    pending: Mutex<Option<Group>>,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("short storage requests")
    }
}

pub(super) struct Ticket<'a>(&'a AtomicUsize);
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn short<B>(r: &Request<B>, pool: Pool, length: usize) -> bool {
    let h = r.headers();
    if length > SHORT
        || !transport::short_object(r, pool == Pool::Small, pool == Pool::Callback)
        || !transport::shareable(h)
        || h.contains_key(header::EXPECT)
        || h.contains_key(header::TRAILER)
        || h.get_all(header::CONTENT_LENGTH).iter().count() > 1
    {
        return false;
    }
    match *r.method() {
        Method::GET => {
            length == 0
                && (!h.contains_key(header::CONTENT_LENGTH) || super::content_length(h) == Some(0))
        }
        Method::PUT => super::content_length(h) == Some(length as u64),
        _ => false,
    }
}

pub(super) fn eligible(r: &Request<SdkBody>, pool: Pool) -> bool {
    if !matches!(pool, Pool::Small | Pool::Callback) {
        return false;
    }
    let body = r.body();
    let length = if body.is_end_stream() {
        0
    } else {
        let Some(n) = body.size_hint().exact().filter(|n| *n <= SHORT as u64) else {
            return false;
        };
        n as usize
    };
    if !short(r, pool, length) || (*r.method() == Method::GET && !body.is_end_stream()) {
        return false;
    }
    bound(r, length) <= wire::COMMAND
}

// Include postcard lengths, method, pool and id. Reserve space by the
// uncompressed size, independent of which requests are cancelled later.
fn bound<B>(r: &Request<B>, length: usize) -> usize {
    let fields = r
        .headers()
        .iter()
        .map(|(n, v)| n.as_str().len() + v.as_bytes().len() + 10)
        .sum::<usize>();
    let uri = r.uri();
    32 + fields
        + length
        + uri.scheme_str().map_or(0, str::len)
        + uri.authority().map_or(0, |v| v.as_str().len())
        + uri.path_and_query().map_or(0, |v| v.as_str().len())
}

type Answer = Result<http::Response<SdkBody>, ConnectorError>;

struct Call {
    request: Request<Bytes>,
    pool: Pool,
    answer: oneshot::Sender<Answer>,
}
struct Group {
    calls: Vec<Call>,
    bytes: usize,
    control: mpsc::UnboundedSender<u8>,
    updates: mpsc::UnboundedReceiver<u8>,
    room: OwnedSemaphorePermit,
}

struct Cancel {
    id: u8,
    control: mpsc::UnboundedSender<u8>,
}
impl Drop for Cancel {
    fn drop(&mut self) {
        if self.id < COUNT as u8 {
            let _ = self.control.send(self.id);
        }
    }
}

impl Queue {
    pub(super) fn new(channel: SendRequest<Bytes>) -> Self {
        Self(Arc::new(Shared {
            channel,
            waiting: AtomicUsize::new(0),
            grouped: Arc::new(Semaphore::new(CAPACITY)),
            pending: Mutex::new(None),
        }))
    }

    pub(super) fn enter(&self) -> Ticket<'_> {
        self.0.waiting.fetch_add(1, Ordering::Relaxed);
        Ticket(&self.0.waiting)
    }

    pub(super) fn busy(&self) -> bool {
        self.0.waiting.load(Ordering::Relaxed) > 8
    }

    pub(super) async fn submit(
        &self,
        request: Request<SdkBody>,
        pool: Pool,
    ) -> Result<HttpResponse, ConnectorError> {
        // Wait inside the caller's future, before collecting a body. A
        // cancelled waiter leaves neither a buffered PUT nor a detached
        // task behind. Keep its place through any replies still in flight.
        let room = self.0.grouped.clone().acquire_owned().await.unwrap();
        let (parts, body) = request.into_parts();
        let data = http_body_util::Limited::new(body, SHORT)
            .collect()
            .await
            .map_err(|_| ConnectorError::io("short storage request interrupted".into()))?;
        if data.trailers().is_some() {
            return Err(Permanent::connector(
                "unexpected trailers in a short storage request",
            ));
        }
        let request = Request::from_parts(parts, data.to_bytes());
        if !short(&request, pool, request.body().len()) {
            return Err(Permanent::connector(
                "wrong size for a short storage request",
            ));
        }
        let (answer, response) = oneshot::channel();
        let mut cancel = self.push(
            room,
            Call {
                request,
                pool,
                answer,
            },
        );
        let result = response
            .await
            .map_err(|_| Permanent::connector("the storage data path closed"))?;
        // A streaming answer takes over cancellation until its last frame.
        cancel.disarm();
        HttpResponse::try_from(result?).map_err(|e| ConnectorError::other(e.into(), None))
    }

    fn push(&self, room: OwnedSemaphorePermit, call: Call) -> Cancel {
        let size = bound(&call.request, call.request.body().len());
        let mut pending = self.0.pending.lock().unwrap();
        // Keep a full group in one DATA frame on the normal link. With a
        // split packet, every other stream can get a turn before storage
        // sees even the first complete group.
        if let Some(full) = pending.take_if(|g| g.bytes + size > wire::GROUP) {
            tokio::spawn(full.run(self.0.channel.clone()));
        }
        let group = match pending.as_mut() {
            Some(group) => {
                group.room.merge(room);
                group
            }
            None => {
                let (control, updates) = mpsc::unbounded_channel();
                pending.insert(Group {
                    calls: Vec::new(),
                    bytes: 0,
                    control,
                    updates,
                    room,
                })
            }
        };
        let cancel = Cancel {
            id: group.calls.len() as u8,
            control: group.control.clone(),
        };
        group.bytes += size;
        group.calls.push(call);
        match group.calls.len() {
            1 => {
                let queue = self.clone();
                let control = group.control.clone();
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    let group = queue
                        .0
                        .pending
                        .lock()
                        .unwrap()
                        .take_if(|g| g.control.same_channel(&control));
                    if let Some(group) = group {
                        group.run(queue.0.channel.clone()).await;
                    }
                });
            }
            COUNT => {
                let group = pending.take().unwrap();
                tokio::spawn(group.run(self.0.channel.clone()));
            }
            _ => {}
        }
        cancel
    }
}

impl Cancel {
    fn disarm(&mut self) {
        self.id = u8::MAX;
    }
}

impl Group {
    fn commands(&self) -> Result<Option<BytesMut>> {
        let names: Vec<_> = self
            .calls
            .iter()
            .map(|c| c.request.uri().to_string())
            .collect();
        let mut headers = wire::Template::default();
        let commands: Vec<_> = self
            .calls
            .iter()
            .zip(&names)
            .enumerate()
            .filter(|(_, (call, _))| !call.answer.is_closed())
            .map(|(id, (call, uri))| {
                let fields = headers.encode(call.request.headers());
                headers.first(call.request.headers());
                wire::Command {
                    id: id as u8,
                    callback: matches!(call.pool, Pool::Callback),
                    put: call.request.method() == Method::PUT,
                    uri,
                    fields,
                    data: call.request.body(),
                }
            })
            .collect();
        if commands.is_empty() {
            return Ok(None);
        }
        let data = wire::pack(&commands, wire::REQUEST)?;
        Ok(Some(data.into()))
    }

    async fn run(mut self, channel: SendRequest<Bytes>) {
        // A busy link can still receive isolated requests. One request
        // benefits from the existing HTTP/2 header table and flow control.
        if self.calls.len() == 1 {
            let Call {
                pool,
                request,
                mut answer,
            } = self.calls.pop().unwrap();
            tokio::select! {
                biased;
                _ = answer.closed() => {}
                result = super::individual(channel, request.map(SdkBody::from), pool) => {
                    let _ = answer.send(result);
                }
            }
            return;
        }
        // No diagnostics here: commands can contain signed URLs.
        let Ok(mut channel) = channel.ready().await else {
            return;
        };
        let Ok(Some(bytes)) = self.commands() else {
            return;
        };
        let request = Request::builder()
            .method(METHOD)
            .uri("https://syq.invalid/")
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap();
        let Ok((response, mut sender)) = channel.send_request(request, false) else {
            return;
        };
        let Self {
            calls,
            control,
            mut updates,
            room: _room,
            ..
        } = self;
        let count = calls.len();
        let receive = receive::responses(calls, control, response);
        tokio::pin!(receive);
        {
            let send = async {
                if !dispatch(&mut sender, bytes, &mut updates, count).await? {
                    return anyhow::Ok(());
                }
                while let Some(control) = updates.recv().await {
                    let mut data = BytesMut::from(&[control][..]);
                    while data.len() < COUNT {
                        let Ok(next) = updates.try_recv() else { break };
                        data.extend_from_slice(&[next]);
                    }
                    mux::send(&mut sender, data.freeze(), false).await?;
                }
                Ok(())
            };
            tokio::select! {
                biased;
                result = &mut receive => if result.is_err() {return},
                _ = send => {
                    // A reset may have arrived after the first poll. Preserve
                    // the helper error instead of reporting a dead session.
                    let _ = receive.now_or_never();
                    return;
                }
            }
        }
        let _ = sender.send_data(Bytes::new(), true);
    }
}

// A blocked command packet is still revocable. Keep a final dispatch
// byte in the unsent tail and insert any cancellations ahead of it. This
// normally takes one frame and never needs an acknowledgement from the peer.
async fn dispatch(
    sender: &mut SendStream<Bytes>,
    mut packet: BytesMut,
    updates: &mut mpsc::UnboundedReceiver<u8>,
    mut live: usize,
) -> Result<bool> {
    packet.extend_from_slice(&[wire::START]);
    while !packet.is_empty() {
        sender.reserve_capacity(packet.len());
        let writable = async {
            if sender.capacity() == 0 {
                std::future::poll_fn(|cx| sender.poll_capacity(cx))
                    .await
                    .context("storage stream closed")??;
            }
            anyhow::Ok(())
        };
        tokio::select! {
            biased;
            Some(id) = updates.recv() => {
                ensure!((id as usize) < COUNT);
                live -= 1;
                if live == 0 {
                    sender.send_reset(h2::Reason::CANCEL);
                    return Ok(false);
                }
                packet.truncate(packet.len() - 1);
                packet.extend_from_slice(&[id, wire::START]);
            }
            result = writable => {
                result?;
                let n = packet.len().min(sender.capacity());
                if n != 0 {
                    sender.send_data(packet.split_to(n).freeze(), false)?;
                }
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
