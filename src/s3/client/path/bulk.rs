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
    control: mpsc::UnboundedSender<Update>,
    updates: mpsc::UnboundedReceiver<Update>,
    room: OwnedSemaphorePermit,
}

// These messages are local. Only withdrawals and credit cross the wire.
enum Update {
    Withdraw(u8),
    Finished(u8),
    Credit(u8),
}

struct Cancel {
    id: u8,
    control: mpsc::UnboundedSender<Update>,
}
impl Drop for Cancel {
    fn drop(&mut self) {
        if self.id < COUNT as u8 {
            let _ = self.control.send(Update::Withdraw(self.id));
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
                let fields = headers.request(call.request.headers());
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
            let send = transmit(&mut sender, bytes, &mut updates, count);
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

// Keep the dispatch marker in the unsent tail while waiting for HTTP/2
// credit. After dispatch, withdrawal of one member races with admission at
// storage. An abandoned group can still reset its stream without credit.
async fn transmit(
    sender: &mut SendStream<Bytes>,
    mut packet: BytesMut,
    updates: &mut mpsc::UnboundedReceiver<Update>,
    mut live: usize,
) -> Result<()> {
    let mut dispatched = false;
    let mut finished = [false; COUNT];
    packet.extend_from_slice(&[wire::START]);
    loop {
        // try_recv cannot spuriously report an empty queue, even with
        // concurrent senders. Check again after every wait for capacity.
        let update = if let Ok(update) = updates.try_recv() {
            update
        } else if packet.is_empty() {
            updates.recv().await.context("storage requests closed")?
        } else if sender.capacity() == 0 {
            sender.reserve_capacity(packet.len());
            tokio::select! {
                update = updates.recv() => update.context("storage requests closed")?,
                ready = std::future::poll_fn(|cx| sender.poll_capacity(cx)) => {
                    ready.context("storage stream closed")??;
                    continue;
                }
            }
        } else {
            let bytes = if packet.len() <= sender.capacity() {
                // Release the command allocation with the last slice.
                dispatched = true;
                std::mem::take(&mut packet)
            } else {
                packet.split_to(sender.capacity())
            };
            sender.send_data(bytes.freeze(), false)?;
            continue;
        };
        let id = match update {
            Update::Credit(id) => {
                ensure!(dispatched);
                if !finished[id as usize] {
                    packet.extend_from_slice(&[id | wire::CREDIT]);
                }
                continue;
            }
            Update::Withdraw(id) | Update::Finished(id) => id,
        };
        // A dropped reader can race with its last reply. Count each call
        // once, regardless of which event reaches this task first.
        if std::mem::replace(&mut finished[id as usize], true) {
            continue;
        }
        live -= 1;
        let withdraw = matches!(update, Update::Withdraw(_));
        // Once the helper has received all withdrawals, let the last
        // reply and EOF arrive separately. Reset only if a withdrawal
        // still needs credit, including in a partially sent control packet.
        if live == 0
            && (withdraw || !dispatched || packet.iter().any(|byte| byte & wire::CREDIT == 0))
        {
            sender.send_reset(h2::Reason::CANCEL);
            return Ok(());
        }
        if withdraw {
            if dispatched {
                packet.extend_from_slice(&[id]);
            } else {
                packet.truncate(packet.len() - 1);
                packet.extend_from_slice(&[id, wire::START]);
            }
        }
    }
}

#[cfg(test)]
mod tests;
