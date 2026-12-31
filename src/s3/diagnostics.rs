//! Optional bounded request timings for performance investigations. No paths,
//! header values, endpoints or credentials are recorded.
use aws_smithy_types::config_bag::{Storable, StoreReplace};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
struct Trace {
    start: Instant,
    events: Mutex<Events>,
    upload_bytes: AtomicU64,
}
pub(super) fn enabled() -> bool {
    trace().is_some()
}
fn trace() -> Option<&'static Trace> {
    static TRACE: OnceLock<Option<Trace>> = OnceLock::new();
    TRACE
        .get_or_init(|| {
            (std::env::var("SYQ_S3_DIAGNOSTICS").as_deref() == Ok("1")).then(|| Trace {
                start: Instant::now(),
                events: Mutex::default(),
                upload_bytes: AtomicU64::new(0),
            })
        })
        .as_ref()
}

/// So many of the first events of each kind are kept, and of the last.
const KEPT: usize = 8192;

/// What happened, with a limit for each kind of event. A copy has thousands of some
/// kinds, which must not take the room of the few that explain it.
#[derive(Default)]
struct Events {
    count: u64,
    kinds: BTreeMap<String, Kind>,
}
#[derive(Default)]
struct Kind {
    /// With their place among all events.
    first: Vec<(u64, Value)>,
    last: VecDeque<(u64, Value)>,
    left_out: u64,
}
impl Events {
    fn add(&mut self, event: Value) {
        let kind = ["error", "phase", "operation"]
            .into_iter()
            .find(|name| !event[name].is_null());
        let kind = match kind {
            // Its place says that it failed, not how.
            Some("error") => "failed",
            Some(name) => event[name].as_str().unwrap_or("other"),
            None => "other",
        };
        if !self.kinds.contains_key(kind) {
            self.kinds.insert(kind.to_owned(), Kind::default());
        }
        let kind = self.kinds.get_mut(kind).expect("it was just added");
        let event = (self.count, event);
        self.count += 1;
        if kind.first.len() < KEPT {
            kind.first.push(event);
            return;
        }
        if kind.last.len() == KEPT {
            kind.last.pop_front();
            kind.left_out += 1;
        }
        kind.last.push_back(event);
    }
    /// The events that were kept, in order, and how many of each kind were not.
    fn report(&self) -> (Vec<&Value>, BTreeMap<&str, u64>) {
        let kinds = self.kinds.values();
        let mut events: Vec<_> = kinds
            .flat_map(|kind| kind.first.iter().chain(&kind.last))
            .collect();
        events.sort_unstable_by_key(|(place, _)| *place);
        let left_out = self.kinds.iter().filter(|(_, kind)| kind.left_out > 0);
        (
            events.into_iter().map(|(_, event)| event).collect(),
            left_out
                .map(|(name, kind)| (name.as_str(), kind.left_out))
                .collect(),
        )
    }
}

/// One attempt at a request, which leaves one event however it ends.
#[derive(Debug)]
pub(super) struct Attempt {
    trace: &'static Trace,
    /// When it began, and when it was sent, which is after it was signed.
    began: Instant,
    sent: OnceLock<Instant>,
    operation: &'static str,
    length: Option<u64>,
    upload: OnceLock<UploadProgress>,
    ended: AtomicBool,
}
impl std::fmt::Debug for Trace {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("trace")
    }
}
impl Storable for Attempt {
    type Storer = StoreReplace<Self>;
}
pub(super) fn request(
    request: &aws_smithy_runtime_api::client::orchestrator::HttpRequest,
) -> Option<Attempt> {
    trace().map(|trace| Attempt::new(trace, request))
}
impl Attempt {
    fn new(
        trace: &'static Trace,
        request: &aws_smithy_runtime_api::client::orchestrator::HttpRequest,
    ) -> Self {
        let query = request.uri().split_once('?').map_or("", |(_, q)| q);
        let operation = match (
            request.method(),
            query.contains("uploadId="),
            query.contains("uploads"),
            query.contains("list-type="),
        ) {
            ("PUT", true, _, _) => "UploadPart",
            ("POST", true, _, _) => "CompleteMultipartUpload",
            ("POST", _, true, _) => "CreateMultipartUpload",
            ("GET", _, _, true) => "ListObjects",
            ("HEAD", _, _, _) => "HeadObject",
            ("GET", _, _, _) => "GetObject",
            ("PUT", _, _, _) => "PutObject",
            _ => "other",
        };
        let length = request.headers().get("content-length");
        Self {
            trace,
            began: Instant::now(),
            sent: OnceLock::new(),
            operation,
            length: length.and_then(|s| s.parse().ok()),
            upload: OnceLock::new(),
            ended: AtomicBool::new(false),
        }
    }
    /// It is signed and goes to the transport now.
    pub(super) fn sends(
        &self,
        request: &mut aws_smithy_runtime_api::client::orchestrator::HttpRequest,
    ) {
        let start = *self.sent.get_or_init(Instant::now);
        let upload = matches!(self.operation, "PutObject" | "UploadPart");
        let Some(length) = self.length.filter(|_| upload) else {
            return;
        };
        let progress = self
            .upload
            .get_or_init(|| UploadProgress::new(length, start));
        let body = std::mem::replace(request.body_mut(), aws_smithy_types::body::SdkBody::empty());
        let observed = progress.clone();
        *request.body_mut() = body.map_preserve_contents(move |body| {
            aws_smithy_types::body::SdkBody::from_body_1_x(ObservedBody {
                body,
                progress: observed.clone(),
            })
        });
    }
    fn event(&self) -> (Instant, Value) {
        let start = *self.sent.get().unwrap_or(&self.began);
        let at = start.saturating_duration_since(self.trace.start);
        let event = json!({"operation":self.operation,"start_s":at.as_secs_f64(),"request_bytes":self.length});
        (start, event)
    }
    /// The headers of an answer arrived.
    pub(super) fn answered(&self, status: u16) {
        self.ended.store(true, Relaxed);
        let (start, mut event) = self.event();
        event["headers_s"] = json!(start.elapsed().as_secs_f64());
        event["status"] = json!(status);
        if let Some(progress) = self.upload.get() {
            let body = progress.state.lock().unwrap();
            event["body_handoff_bytes"] = json!(body.bytes);
            event["body_handoff_s"] = json!(body.finished.map(|d| d.as_secs_f64()));
            event["after_body_handoff_s"] = json!(body
                .finished
                .map(|d| start.elapsed().saturating_sub(d).as_secs_f64()));
        }
        self.trace.record(event);
    }
    /// It ended with `error`. There is an event already if it was answered.
    pub(super) fn failed(&self, error: &(dyn std::error::Error + 'static)) {
        if !self.ended.swap(true, Relaxed) {
            self.no_answer(&super::stall::Failure::new(None, error));
        }
    }
    fn no_answer(&self, failure: &super::stall::Failure) {
        let (start, mut event) = self.event();
        event["elapsed_s"] = json!(start.elapsed().as_secs_f64());
        event["error"] = json!(failure.class);
        event["os_error"] = json!(failure.os_error);
        // Without this, it failed before it could be sent.
        event["sent"] = json!(self.sent.get().is_some());
        if let Some(progress) = self.upload.get() {
            event["body_handoff_bytes"] = json!(progress.state.lock().unwrap().bytes);
        }
        self.trace.record(event);
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.ended.swap(true, Relaxed) {
            self.no_answer(&super::stall::Failure::given_up());
        }
    }
}

// "Handoff" means the body was read by the HTTP transport, not TCP delivery or
// a provider acknowledgment. Transport/TLS/kernel buffers can still hold bytes.
#[derive(Clone, Debug)]
pub(super) struct UploadProgress {
    length: u64,
    start: Instant,
    state: Arc<Mutex<UploadState>>,
}
#[derive(Debug, Default)]
struct UploadState {
    bytes: u64,
    finished: Option<Duration>,
}
impl UploadProgress {
    fn new(length: u64, start: Instant) -> Self {
        Self {
            length,
            start,
            state: Arc::new(Mutex::new(UploadState::default())),
        }
    }
    fn handed(&self, bytes: usize) {
        let mut state = self.state.lock().unwrap();
        state.bytes += bytes as u64;
        if state.bytes == self.length && state.finished.is_none() {
            state.finished = Some(self.start.elapsed());
        }
    }
}
struct ObservedBody {
    body: aws_smithy_types::body::SdkBody,
    progress: UploadProgress,
}
impl http_body::Body for ObservedBody {
    type Data = bytes::Bytes;
    type Error = aws_smithy_runtime_api::box_error::BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let result = std::task::ready!(std::pin::Pin::new(&mut self.body).poll_frame(cx));
        if let Some(Ok(frame)) = &result {
            if let Some(data) = frame.data_ref() {
                self.progress.handed(data.len());
            }
        } else if result.is_none() {
            self.progress.handed(0);
        }
        std::task::Poll::Ready(result)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::Body::size_hint(&self.body)
    }
}

pub(super) struct UploadBufferTrace(u64);
pub(super) fn upload_buffer(bytes: u64) -> Option<UploadBufferTrace> {
    let trace = trace()?;
    let live = trace.upload_bytes.fetch_add(bytes, Relaxed) + bytes;
    record(
        json!({"phase":"upload_buffers","at_s":trace.start.elapsed().as_secs_f64(),"live_bytes":live}),
    );
    Some(UploadBufferTrace(bytes))
}
impl Drop for UploadBufferTrace {
    fn drop(&mut self) {
        if let Some(trace) = trace() {
            let live = trace.upload_bytes.fetch_sub(self.0, Relaxed) - self.0;
            record(
                json!({"phase":"upload_buffers","at_s":trace.start.elapsed().as_secs_f64(),"live_bytes":live}),
            );
        }
    }
}

impl Trace {
    fn record(&self, event: Value) {
        self.events.lock().unwrap().add(event);
    }
}
pub(super) fn record(value: Value) {
    if let Some(trace) = trace() {
        trace.record(value);
    }
}
/// The body of an answer broke off.
pub(super) fn body_failed(failure: &super::stall::Failure) {
    if let Some(trace) = trace() {
        trace.record(json!({
            "phase": "response_body",
            "at_s": trace.start.elapsed().as_secs_f64(),
            "error": failure.class,
            "os_error": failure.os_error,
        }));
    }
}
/// The copy has made no progress for so long, while so many requests are to be sent
/// again and so many uploads are in flight. The user is told as well.
pub(super) fn stall(quiet: Duration, failing: usize, uploads: usize) {
    if let Some(trace) = trace() {
        trace.record(json!({
            "phase": "stall",
            "at_s": trace.start.elapsed().as_secs_f64(),
            "quiet_s": quiet.as_secs_f64(),
            "failing": failing,
            "uploads": uploads,
        }));
    }
}
/// So many `connections` were opened together, each of which arrived so much later than
/// the one before, after it was started `pace` later. If the path is `fast`, all go on to
/// TLS at once.
pub(super) fn connections_ahead(
    connections: usize,
    each: Duration,
    pace: Duration,
    round: Duration,
    fast: bool,
) {
    if let Some(trace) = trace() {
        record(json!({
            "phase": "connections_ahead",
            "at_s": trace.start.elapsed().as_secs_f64(),
            "connections": connections,
            "each_s": each.as_secs_f64(),
            "pace_s": pace.as_secs_f64(),
            "round_s": round.as_secs_f64(),
            "fast": fast,
        }));
    }
}
pub(super) fn start() -> Option<Instant> {
    trace().map(|_| Instant::now())
}
pub(super) fn elapsed(start: Option<Instant>, phase: &str, bytes: u64) {
    if let Some(start) = start {
        record(json!({"phase":phase,"elapsed_s":start.elapsed().as_secs_f64(),"bytes":bytes}));
    }
}
pub(super) fn planning(control: Option<Duration>, workers: usize, request_limit: usize) {
    if trace().is_some() {
        record(
            json!({"phase":"plan","control_s":control.map(|d| d.as_secs_f64()),"object_workers":workers,"request_limit":request_limit}),
        );
    }
}
pub(super) fn finish() {
    if let Some(trace) = trace() {
        let events = trace.events.lock().unwrap();
        let (events, left_out) = events.report();
        crate::output::diagnostic!(
            "S3_DIAGNOSTICS {}",
            json!({"events":events,"events_left_out":left_out,"elapsed_s":trace.start.elapsed().as_secs_f64()})
        );
    }
}

/// A measurement window of the S3 request limit and what it decided. Work is
/// bytes plus a fixed credit per request.
pub(super) fn request_window(
    before: usize,
    after: usize,
    sample: &super::tuning::Sample,
    completed: usize,
    elapsed: Duration,
) {
    if let Some(trace) = trace() {
        record(json!({
            "phase": "request_window",
            "at_s": trace.start.elapsed().as_secs_f64(),
            "before": before,
            "after": after,
            "in_flight": sample.in_flight,
            "time": sample.time,
            "rate": sample.rate,
            "completed": completed,
            "elapsed_s": elapsed.as_secs_f64(),
        }));
    }
}

/// The S3 request limit for an upload of tiny files after so many `checks` and `uploads`,
/// and the seconds that each connection seems to cost.
pub(super) fn request_opening(
    before: usize,
    after: usize,
    (checks, uploads): (usize, usize),
    costs: Option<(f64, f64)>,
) {
    if let Some(trace) = trace() {
        record(json!({
            "phase": "request_opening",
            "at_s": trace.start.elapsed().as_secs_f64(),
            "before": before,
            "after": after,
            "checks": checks,
            "uploads": uploads,
            "check_s": costs.map(|(check, _)| check),
            "upload_s": costs.map(|(_, upload)| upload),
        }));
    }
}

/// The S3 request limit for the next round of requests, while the service
/// refuses some.
pub(super) fn request_pressure(limit: usize, pressure: &impl std::fmt::Debug) {
    if let Some(trace) = trace() {
        record(json!({
            "phase": "request_pressure",
            "at_s": trace.start.elapsed().as_secs_f64(),
            "limit": limit,
            "state": format!("{pressure:?}"),
        }));
    }
}

#[cfg(test)]
mod upload_tests {
    use super::*;
    use aws_smithy_types::body::SdkBody;
    use http_body::Body;
    use std::pin::Pin;

    #[tokio::test]
    async fn upload_observation_preserves_body_and_marks_only_complete_handoff() {
        let progress = UploadProgress::new(4, Instant::now());
        let mut body = ObservedBody {
            body: SdkBody::from("data"),
            progress: progress.clone(),
        };
        assert_eq!(body.size_hint().exact(), Some(4));
        assert!(progress.state.lock().unwrap().finished.is_none());
        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.data_ref().unwrap().as_ref(), b"data");
        assert_eq!(progress.state.lock().unwrap().bytes, 4);
        assert!(progress.state.lock().unwrap().finished.is_some());

        // A truncated source must not be reported as fully handed off.
        let short = UploadProgress::new(5, Instant::now());
        let body = SdkBody::from_body_1_x(ObservedBody {
            body: SdkBody::from("data"),
            progress: short.clone(),
        });
        assert_eq!(
            aws_sdk_s3::primitives::ByteStream::new(body)
                .collect()
                .await
                .unwrap()
                .into_bytes()
                .as_ref(),
            b"data"
        );
        assert_eq!(short.state.lock().unwrap().bytes, 4);
        assert!(short.state.lock().unwrap().finished.is_none());
    }
}

#[cfg(test)]
mod event_tests {
    use super::*;
    use aws_smithy_runtime_api::client::{orchestrator::HttpRequest, result::ConnectorError};

    fn trace() -> &'static Trace {
        Box::leak(Box::new(Trace {
            start: Instant::now(),
            events: Mutex::default(),
            upload_bytes: AtomicU64::new(0),
        }))
    }
    fn request(method: &str) -> HttpRequest {
        let mut request = HttpRequest::empty();
        request.set_method(method).unwrap();
        request.set_uri("https://host.example/bucket/key").unwrap();
        request.headers_mut().insert("content-length", "4");
        request
    }
    fn unplugged() -> ConnectorError {
        ConnectorError::io(std::io::Error::from_raw_os_error(libc::ENETUNREACH).into())
    }

    /// A copy of many small files has more events of the usual kinds than are kept.
    #[test]
    fn a_failed_attempt_and_the_end_of_a_copy_are_kept_among_many_events() {
        let trace = trace();
        let buffers = |count: usize| {
            for place in 0..count {
                trace.record(json!({"phase":"upload_buffers","live_bytes":place}));
            }
        };
        buffers(3 * KEPT);
        let mut put = request("PUT");
        let attempt = Attempt::new(trace, &put);
        attempt.sends(&mut put);
        attempt.failed(&unplugged());
        // It leaves one event only.
        attempt.failed(&unplugged());
        drop(attempt);
        buffers(3 * KEPT);
        let events = trace.events.lock().unwrap();
        let (events, left_out) = events.report();
        assert_eq!(
            left_out,
            BTreeMap::from([("upload_buffers", 4 * KEPT as u64)])
        );
        assert_eq!(events.len(), 2 * KEPT + 1);
        assert_eq!(events[0]["live_bytes"], 0);
        assert_eq!(events[KEPT - 1]["live_bytes"], KEPT - 1);
        let failed = events[KEPT];
        assert_eq!(failed["operation"], "PutObject");
        assert_eq!(failed["error"], "unreachable");
        assert_eq!(failed["os_error"], libc::ENETUNREACH);
        assert_eq!(failed["sent"], true);
        assert!(failed["start_s"].is_f64() && failed["elapsed_s"].is_f64());
        assert!(!failed.to_string().contains("host.example"), "{failed}");
        assert_eq!(events.last().unwrap()["live_bytes"], 3 * KEPT - 1);
    }

    #[test]
    fn an_attempt_leaves_one_event_however_it_ends() {
        let trace = trace();
        let sent = |method| {
            let mut request = request(method);
            let attempt = Attempt::new(trace, &request);
            attempt.sends(&mut request);
            attempt
        };
        let answered = sent("HEAD");
        answered.answered(503);
        // The SDK then makes an error of the answer.
        answered.failed(&unplugged());
        drop(answered);
        drop(sent("GET"));
        Attempt::new(trace, &request("PUT")).failed(&unplugged());
        let events = trace.events.lock().unwrap();
        let (events, left_out) = events.report();
        assert!(left_out.is_empty());
        assert_eq!(events.len(), 3, "{events:?}");
        assert_eq!(events[0]["status"], 503);
        assert_eq!(events[1]["error"], "given_up");
        assert_eq!(events[2]["sent"], false);
    }
}
