//! What a rerun asks about files that have not changed, and what it notices.
use super::*;
use std::collections::BTreeMap;
use std::os::fd::AsRawFd as _;
use std::sync::{atomic::AtomicI64, Mutex};

#[path = "rechecks/at_once.rs"]
mod at_once;
#[path = "rechecks/early_start.rs"]
mod early_start;

#[derive(Clone)]
struct Stored {
    bytes: Vec<u8>,
    /// When it was written, in seconds, by the service's clock.
    modified: i64,
    /// Whether it was uploaded in parts.
    parts: bool,
    metadata: BTreeMap<String, String>,
}
impl Stored {
    fn etag(&self) -> String {
        use md5::Digest as _;
        let digest = md5::Md5::digest(&self.bytes);
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let parts = if self.parts { "-1" } else { "" };
        format!("\"{hex}{parts}\"")
    }
}

/// Told what was listed: a prefix, and `*` for all that is below it.
type Change = fn(&str, &mut BTreeMap<String, Stored>);

struct State {
    objects: Mutex<BTreeMap<String, Stored>>,
    /// The service's clock, which only the test moves.
    clock: AtomicI64,
    log: Mutex<Vec<String>>,
    /// Requests being answered now, and the most there were at once.
    active: AtomicUsize,
    most: AtomicUsize,
    /// List keys in the opposite of byte order.
    reversed: bool,
    /// List these keys first, in this order.
    order: Mutex<Vec<&'static str>>,
    /// Milliseconds before an answer to a question, and before the second half of
    /// an object.
    slow: AtomicUsize,
    /// How many objects have to be asked for before the second half of each page.
    halves: AtomicUsize,
    pauses: AtomicUsize,
    /// Refuse a listing that starts after a key.
    from_start_only: AtomicBool,
    /// What answers to listings name as the server.
    server: Mutex<&'static str>,
    /// Refuse a listing that asks for fewer keys than usual, and how many have been.
    whole_pages: AtomicBool,
    too_small: AtomicUsize,
    /// List backwards what comes after a key.
    backwards: AtomicBool,
    /// Listings of a prefix from the start, and those after a key.
    starts: AtomicUsize,
    after_key: AtomicUsize,
    /// Refuse every listing, or those of less than a directory, with this
    /// status.
    unlisted: AtomicBool,
    undivided: AtomicUsize,
    /// An object that may be listed, but not read.
    unreadable: Mutex<Option<&'static str>>,
    /// An object that cannot be written, as if the service had a problem.
    unwritable: Mutex<Option<&'static str>>,
    /// Refuse all requests with this status and code.
    refuses: Mutex<Option<(u16, &'static str)>>,
    /// Only the first time that something is asked for.
    refuses_once: AtomicBool,
    /// The marker of the directory that is listed has expired.
    expired: AtomicBool,
    /// Leave out that a page is the last.
    undecided: AtomicBool,
    /// Give the last page an empty token, which could stand for more.
    empty_token: AtomicBool,
    /// An object that listings leave out.
    unlisted_key: Mutex<Option<&'static str>>,
    /// But only until a prefix is listed from the start again.
    unlisted_once: AtomicBool,
    /// What another client does right after a page of a listing.
    then: Mutex<Option<Change>>,
    /// The keys on a page, unless it is 0. It names all directories.
    page: AtomicUsize,
    /// When the answer to a request may come, and after how many keys pages are
    /// refused then.
    held: Mutex<Option<Arc<Held>>>,
    refused: AtomicUsize,
    /// Refuse to list a narrower prefix than this, but not to name what is
    /// directly in it.
    only: Mutex<Option<&'static str>>,
    /// As Google Cloud Storage does, keep an object's time when only its metadata
    /// is replaced.
    google: AtomicBool,
    /// Which versions of objects are there, and how often they were given metadata, where
    /// that isn't the first version, or isn't once. As Google Cloud Storage does, show that
    /// for each object, unless this is none.
    revisions: Mutex<Option<BTreeMap<String, Revision>>>,
}

/// The generation and the metageneration.
type Revision = (u64, u64);
impl State {
    fn revision(&self, key: &str) -> Option<Revision> {
        let revisions = self.revisions.lock().unwrap();
        Some(revisions.as_ref()?.get(key).copied().unwrap_or((1, 1)))
    }
    fn revise(&self, key: &str, change: impl FnOnce(Revision) -> Revision) {
        if let Some(revision) = self.revision(key) {
            let mut revisions = self.revisions.lock().unwrap();
            let revisions = revisions.as_mut().unwrap();
            revisions.insert(key.to_owned(), change(revision));
        }
    }
}

/// Told what is requested, as in the log, and for a later page how many keys come
/// before it.
type Held = dyn Fn(&State, &str, Option<usize>) -> bool + Send + Sync;

/// A small service that stores what it is sent.
struct Store {
    address: String,
    state: Arc<State>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
    temp: tempfile::TempDir,
    /// Whether syq takes the service to list in byte order, in debug builds.
    divides: &'static str,
    /// Whether syq takes it to keep to the order of bytes. Otherwise it lists by
    /// directory.
    ordered: &'static str,
    /// Whether it takes files to be in memory.
    in_memory: &'static str,
    /// The service that some tests have syq take it for.
    known_as: &'static str,
    /// Whether syq takes any later change to a file to show in its times, as it
    /// can on some filesystems, in debug builds.
    changes_show: bool,
    /// What the last copy printed.
    said: Mutex<String>,
}

const START: i64 = 1_790_000_000;

fn http_date(seconds: i64) -> String {
    aws_smithy_types::DateTime::from_secs(seconds)
        .fmt(aws_smithy_types::date_time::Format::HttpDate)
        .unwrap()
}

fn decoded(text: &str) -> String {
    let text = percent_encoding::percent_decode_str(text);
    text.decode_utf8().unwrap().into_owned()
}

fn answer(mut socket: TcpStream, state: &State) {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Send split replies promptly. On macOS this can fail if the client left.
    let _ = socket.set_nodelay(true);
    // Thousands of connections per rerun can leave other tests without
    // local ports. Let a client use each connection for multiple requests.
    loop {
        let head = read_head(&mut socket);
        if !head.ends_with(b"\r\n\r\n") {
            return;
        }
        request(&mut socket, state, std::str::from_utf8(&head).unwrap());
    }
}

fn request(socket: &mut TcpStream, state: &State, head: &str) {
    let mut lines = head.lines();
    let mut first = lines.next().unwrap().split(' ');
    let (method, target) = (first.next().unwrap(), first.next().unwrap());
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let decode = decoded;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query: BTreeMap<String, String> = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect();
    let key = decode(path.strip_prefix("/bucket").unwrap());
    let key = key.trim_start_matches('/').to_owned();
    let mut body = vec![
        0;
        headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap())
    ];
    if headers.contains_key("expect") {
        socket.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
    }
    if method == "PUT" {
        socket.read_exact(&mut body).unwrap();
    }
    let active = state.active.fetch_add(1, Ordering::Relaxed) + 1;
    state.most.fetch_max(active, Ordering::Relaxed);
    // Long enough for others to arrive.
    if method != "PUT" {
        thread::sleep(Duration::from_millis(
            state.slow.load(Ordering::Relaxed) as u64
        ));
    }
    // The next request can arrive as soon as this one is answered.
    state.active.fetch_sub(1, Ordering::Relaxed);
    respond(socket, state, (method, target), &headers, &query, key, body);
}

fn respond(
    socket: &mut TcpStream,
    state: &State,
    (method, target): (&str, &str),
    headers: &BTreeMap<String, String>,
    query: &BTreeMap<String, String>,
    key: String,
    body: Vec<u8>,
) {
    let now = state.clock.load(Ordering::Relaxed);
    // Without a clock, objects are from its start and responses have no date.
    let (now, date) = match now {
        i64::MIN => (START, ("X-No-Date".to_owned(), String::new())),
        now => (now, ("Date".to_owned(), http_date(now))),
    };
    let list = query.contains_key("list-type");
    let copied = headers.get("x-amz-copy-source");
    let operation = match (method, list, copied) {
        ("GET", true, _) => "LIST",
        ("PUT", _, Some(_)) => "COPY",
        _ => method,
    };
    let about = match list {
        true => format!(
            "{}{}",
            query["prefix"],
            query.get("delimiter").map_or("*", |_| "")
        ),
        false => key.clone(),
    };
    let request = format!("{operation} {about}");
    let held = state.held.lock().unwrap().clone();
    if let Some(held) = held {
        // How many keys of the prefix come before the page, unless it is the first.
        let token = query.get("continuation-token").map(String::as_str);
        let (place, after) = token.map_or(("0", ""), |token| token.split_once(':').unwrap());
        let after = query.get("start-after").map_or(after, String::as_str);
        let place = place.parse::<usize>().unwrap() + {
            let objects = state.objects.lock().unwrap();
            let before =
                |key: &&String| list && key.starts_with(&query["prefix"]) && key.as_str() <= after;
            objects.keys().filter(before).count()
        };
        let from = (place > 0).then_some(place);
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let active = state.active.fetch_add(1, Ordering::Relaxed) + 1;
        state.most.fetch_max(active, Ordering::Relaxed);
        while !held(state, &request, from) && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(2));
        }
        state.active.fetch_sub(1, Ordering::Relaxed);
        let refused = from.is_some_and(|from| from >= state.refused.load(Ordering::Relaxed));
        if refused || !held(state, &request, from) {
            let text = b"<Error><Code>AccessDenied</Code></Error>";
            return reply_and_stay(socket, 403, &[date], text, method == "HEAD");
        }
    }
    let token = query.get("continuation-token");
    if state.backwards.load(Ordering::Relaxed) && token.is_some_and(|token| token.ends_with(':')) {
        // Others get there first.
        thread::sleep(Duration::from_millis(200));
    }
    let mut objects = state.objects.lock().unwrap();
    let again =
        state.refuses_once.load(Ordering::Relaxed) && state.log.lock().unwrap().contains(&request);
    state.log.lock().unwrap().push(request);
    if let Some((status, code)) = state.refuses.lock().unwrap().filter(|_| !again) {
        let text = format!("<Error><Code>{code}</Code></Error>");
        return reply_and_stay(socket, status, &[date], text.as_bytes(), method == "HEAD");
    }
    let metadata = || {
        let given = headers.iter();
        given
            .filter_map(|(name, value)| {
                let google = || name.strip_prefix("x-goog-meta-");
                let name = name.strip_prefix("x-amz-meta-").or_else(google)?;
                Some((name, value))
            })
            .map(|(name, value)| (name.to_owned(), value.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let read = match operation {
        "COPY" => copied.map(|source| decoded(source)),
        "HEAD" | "GET" => Some(format!("/bucket/{key}")),
        _ => None,
    };
    let refused = *state.unreadable.lock().unwrap();
    if read.is_some_and(|read| refused.is_some_and(|key| read.ends_with(&format!("bucket/{key}"))))
    {
        return reply_and_stay(socket, 403, &[date], b"", method == "HEAD");
    }
    match operation {
        "LIST" => {
            let text = |name: &str| query.get(name).cloned().unwrap_or_default();
            let (prefix, delimiter) = (text("prefix"), text("delimiter"));
            let most: usize = match (delimiter.is_empty(), state.page.load(Ordering::Relaxed)) {
                (true, 0) => text("max-keys").parse().unwrap_or(1000),
                (true, page) => page,
                // No test has a thousand directories.
                (false, _) => 100_000,
            };
            let only = *state.only.lock().unwrap();
            if only.is_some_and(|only| only != prefix) {
                let text = b"<Error><Code>AccessDenied</Code></Error>";
                return reply_and_stay(socket, 403, &[date], text, false);
            }
            let again = state.starts.load(Ordering::Relaxed) > 1
                || (state.starts.load(Ordering::Relaxed) == 1
                    && !query.contains_key("continuation-token")
                    && !query.contains_key("start-after"));
            let shown = again && state.unlisted_once.load(Ordering::Relaxed);
            let hidden = (*state.unlisted_key.lock().unwrap()).filter(|_| !shown);
            let listed = |key: &&String| key.starts_with(&prefix) && hidden != Some(key.as_str());
            let mut keys: Vec<_> = objects.keys().filter(listed).collect();
            // A token stands for its place without `start-after`, as services do it.
            let token = text("continuation-token");
            let (from, started) = token.split_once(':').unwrap_or(("0", ""));
            let (from, started): (usize, _) = (from.parse().unwrap(), started.to_owned());
            let after = text("start-after") + &started;
            let status = state.undivided.load(Ordering::Relaxed);
            if status != 0 && (!delimiter.is_empty() || prefix != "backup/tree/") {
                let text = b"<Error><Code>Refused</Code></Error>";
                return reply_and_stay(socket, status as u16, &[date], text, false);
            }
            if state.unlisted.load(Ordering::Relaxed) {
                let text = b"<Error><Code>AccessDenied</Code></Error>";
                return reply_and_stay(socket, 403, &[date], text, false);
            }
            let keys_asked: usize = query["max-keys"].parse().unwrap();
            if keys_asked < 1000 && state.whole_pages.load(Ordering::Relaxed) {
                state.too_small.fetch_add(1, Ordering::Relaxed);
                let text = b"<Error><Code>AccessDenied</Code></Error>";
                return reply_and_stay(socket, 403, &[date], text, false);
            }
            if !after.is_empty() && state.from_start_only.load(Ordering::Relaxed) {
                let text = b"<Error><Code>InvalidArgument</Code></Error>";
                return reply_and_stay(socket, 400, &[date], text, false);
            }
            if after.is_empty() && from == 0 && delimiter.is_empty() {
                state.starts.fetch_add(1, Ordering::Relaxed);
            }
            if query.contains_key("start-after") {
                state.after_key.fetch_add(1, Ordering::Relaxed);
            }
            if state.reversed {
                keys.reverse();
            } else {
                keys.retain(|key| **key > after);
                if !after.is_empty() && state.backwards.load(Ordering::Relaxed) {
                    keys.reverse();
                }
            }
            let order = state.order.lock().unwrap().clone();
            keys.sort_by_key(|key| {
                let at = order.iter().position(|first| first == key);
                at.unwrap_or(order.len())
            });
            // As MinIO does: the marker of the directory listed is all it finds.
            let expired = state.expired.load(Ordering::Relaxed);
            if most == 1 && (expired || objects.contains_key(&prefix)) {
                keys.retain(|key| **key == prefix);
            }
            let mut common = String::new();
            let page = keys.iter().skip(from).take(most);
            let mut out = String::new();
            for key in page {
                let rest = &key[prefix.len()..];
                if let Some(at) = rest.find('/').filter(|_| !delimiter.is_empty()) {
                    let directory = format!("{prefix}{}", &rest[..=at]);
                    if common != directory {
                        out += &format!(
                            "<CommonPrefixes><Prefix>{directory}</Prefix></CommonPrefixes>"
                        );
                        common = directory;
                    }
                    continue;
                }
                let object = &objects[*key];
                let time = aws_smithy_types::DateTime::from_secs(object.modified)
                    .fmt(aws_smithy_types::date_time::Format::DateTime)
                    .unwrap();
                let revision = state.revision(key).map(|(generation, count)| {
                    format!("<Generation>{generation}</Generation><MetaGeneration>{count}</MetaGeneration>")
                });
                let revision = revision.unwrap_or_default();
                out += &format!(
                    "<Contents><Key>{key}</Key>{revision}<Size>{}</Size><ETag>{}</ETag><LastModified>{time}</LastModified></Contents>",
                    object.bytes.len(),
                    object.etag().replace('"', "&quot;"),
                );
            }
            let more = from + most < keys.len();
            let next = if more {
                format!(
                    "<NextContinuationToken>{}:{after}</NextContinuationToken>",
                    from + most
                )
            } else if state.empty_token.load(Ordering::Relaxed) {
                "<NextContinuationToken></NextContinuationToken>".into()
            } else {
                String::new()
            };
            let truncated = match !more && state.undecided.load(Ordering::Relaxed) {
                true => String::new(),
                false => format!("<IsTruncated>{more}</IsTruncated>"),
            };
            let text = format!("<ListBucketResult>{truncated}{next}{out}</ListBucketResult>");
            let mut fields = vec![date];
            if state.google.load(Ordering::Relaxed) {
                fields.push(("x-goog-metageneration".into(), "1".into()));
            }
            match *state.server.lock().unwrap() {
                id if id.starts_with("tx") => fields.push(("x-amz-request-id".into(), id.into())),
                name => fields.push(("Server".into(), name.into())),
            }
            let reads = state.halves.load(Ordering::Relaxed);
            if reads > 0 && delimiter.is_empty() {
                drop(objects);
                // It is under way until all of it is sent.
                let active = state.active.fetch_add(1, Ordering::Relaxed) + 1;
                state.most.fetch_max(active, Ordering::Relaxed);
                fields.push(("Content-Length".into(), text.len().to_string()));
                let (first, rest) = text.split_at(text.len() / 2);
                reply_and_stay(socket, 200, &fields, first.as_bytes(), false);
                let until = std::time::Instant::now() + Duration::from_secs(10);
                let asked = || {
                    let log = state.log.lock().unwrap();
                    log.iter().filter(|entry| entry.starts_with("GET")).count() >= reads
                };
                while !asked() && std::time::Instant::now() < until {
                    thread::sleep(Duration::from_millis(2));
                }
                state.active.fetch_sub(1, Ordering::Relaxed);
                if asked() {
                    let _ = socket.write_all(rest.as_bytes());
                }
                return;
            }
            reply_and_stay(socket, 200, &fields, text.as_bytes(), false);
            if let Some(then) = *state.then.lock().unwrap() {
                then(&about, &mut objects);
            }
        }
        "COPY" => {
            let source = decoded(copied.unwrap());
            let source = source.trim_start_matches('/').strip_prefix("bucket/");
            let mut object = objects[source.unwrap()].clone();
            let google = state.google.load(Ordering::Relaxed);
            if !google || source != Some(&key) {
                object.modified = now;
                state.revise(&key, |(generation, _)| (generation + 1, 1));
            } else {
                state.revise(&key, |(generation, count)| (generation, count + 1));
            }
            object.parts = false;
            if headers
                .get("x-amz-metadata-directive")
                .is_some_and(|v| v == "REPLACE")
            {
                object.metadata = metadata();
            }
            let text = format!(
                "<CopyObjectResult><ETag>{}</ETag></CopyObjectResult>",
                object.etag()
            );
            objects.insert(key, object);
            reply_and_stay(socket, 200, &[date], text.as_bytes(), false);
        }
        "PUT" => {
            if *state.unwritable.lock().unwrap() == Some(&key[..]) {
                let text = b"<Error><Code>RequestTimeout</Code></Error>";
                return reply_and_stay(socket, 400, &[date], text, false);
            }
            let new = ["if-none-match", "x-goog-if-generation-match"];
            let new = new.iter().any(|condition| headers.contains_key(*condition));
            if new && objects.contains_key(&key) {
                let text = b"<Error><Code>PreconditionFailed</Code></Error>";
                return reply_and_stay(socket, 412, &[date], text, false);
            }
            let object = Stored {
                bytes: body,
                modified: now,
                parts: false,
                metadata: metadata(),
            };
            let etag = object.etag();
            state.revise(&key, |(generation, _)| (generation + 1, 1));
            objects.insert(key, object);
            reply_and_stay(socket, 200, &[date, ("ETag".into(), etag)], b"", false);
        }
        "HEAD" | "GET" => {
            let Some(object) = objects.get(&key).cloned() else {
                return reply_and_stay(socket, 404, &[date], b"", method == "HEAD");
            };
            let size = object.bytes.len();
            let range = headers.get("range").map(|range| {
                let (from, to) = range["bytes=".len()..].split_once('-').unwrap();
                from.parse().unwrap()..to.parse::<usize>().unwrap() + 1
            });
            let mut fields = vec![
                date,
                ("ETag".into(), object.etag()),
                ("Last-Modified".into(), http_date(object.modified)),
            ];
            if let Some(range) = &range {
                let shown = format!("bytes {}-{}/{size}", range.start, range.end - 1);
                fields.push(("Content-Range".into(), shown));
            }
            if state.google.load(Ordering::Relaxed) {
                let (generation, count) = state.revision(&key).unwrap_or((1, 1));
                fields.push(("x-goog-generation".into(), generation.to_string()));
                fields.push(("x-goog-metageneration".into(), count.to_string()));
            }
            for (name, value) in &object.metadata {
                fields.push((format!("x-amz-meta-{name}"), value.clone()));
            }
            let status = if range.is_some() { 206 } else { 200 };
            let body = &object.bytes[range.unwrap_or(0..size)];
            let pause = state.pauses.load(Ordering::Relaxed);
            if pause > 0 && method == "GET" {
                drop(objects);
                fields.push(("Content-Length".into(), body.len().to_string()));
                let (first, second) = body.split_at(body.len() / 2);
                reply_and_stay(socket, status, &fields, first, false);
                thread::sleep(Duration::from_millis(pause as u64));
                let _ = socket.write_all(second);
                return;
            }
            reply_and_stay(socket, status, &fields, body, method == "HEAD");
        }
        _ => panic!("unexpected {method} {target}"),
    }
}

impl Store {
    fn new() -> Self {
        Self::listing(false)
    }
    fn listing(reversed: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(State {
            objects: Mutex::default(),
            clock: START.into(),
            log: Mutex::default(),
            active: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            reversed,
            order: Mutex::default(),
            slow: AtomicUsize::new(0),
            halves: AtomicUsize::new(0),
            pauses: AtomicUsize::new(0),
            from_start_only: AtomicBool::new(false),
            server: Mutex::new("stand-in"),
            whole_pages: AtomicBool::new(false),
            too_small: AtomicUsize::new(0),
            backwards: AtomicBool::new(false),
            starts: AtomicUsize::new(0),
            after_key: AtomicUsize::new(0),
            unlisted_once: AtomicBool::new(false),
            unlisted: AtomicBool::new(false),
            undivided: AtomicUsize::new(0),
            unreadable: Mutex::default(),
            unwritable: Mutex::default(),
            refuses: Mutex::default(),
            refuses_once: AtomicBool::default(),
            expired: AtomicBool::new(false),
            undecided: AtomicBool::new(false),
            empty_token: AtomicBool::new(false),
            unlisted_key: Mutex::default(),
            then: Mutex::default(),
            page: AtomicUsize::new(0),
            held: Mutex::default(),
            refused: AtomicUsize::new(usize::MAX),
            only: Mutex::default(),
            google: AtomicBool::new(false),
            revisions: Mutex::default(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let address = format!("http://{}", listener.local_addr().unwrap());
        let (stopping, serving) = (stop.clone(), state.clone());
        let worker = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let state = serving.clone();
                        workers.push(thread::spawn(move || answer(socket, &state)));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        // One store can serve many successive copies. Collect threads
                        // from earlier connections without waiting for live ones.
                        for worker in workers.extract_if(.., |worker| worker.is_finished()) {
                            worker.join().unwrap();
                        }
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            address,
            state,
            stop,
            worker: Some(worker),
            temp: test_support::tempdir().unwrap(),
            ordered: "1",
            divides: "0",
            in_memory: "1",
            known_as: "",
            changes_show: true,
            said: Mutex::default(),
        }
    }
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.temp.path().join(name)
    }
    /// Files under `tree`, each with its own contents and time.
    fn files(&self, count: usize) {
        std::fs::create_dir(self.path("tree")).unwrap();
        for i in 0..count {
            let path = self.path(&format!("tree/{i:05}"));
            std::fs::write(&path, format!("contents {i}")).unwrap();
            set_time(&path, 1_700_000_000 + i as i64);
        }
    }
    /// As on a machine that has not copied anything yet.
    fn forget(&self) {
        let _ = std::fs::remove_dir_all(self.path("cache"));
    }
    fn wait(&self, seconds: i64) {
        self.state.clock.fetch_add(seconds, Ordering::Relaxed);
    }
    fn run(&self, args: &[&str]) -> Output {
        self.command(args).capture_output().unwrap()
    }
    fn command(&self, args: &[&str]) -> Command {
        self.command_of("cp", args)
    }
    fn command_of(&self, name: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .arg(name)
            .args((name != "find").then_some("--no-progress"))
            .args(["--s3-region", "us-east-1", "--s3-endpoint", &self.address])
            .args(args)
            .env("AWS_ACCESS_KEY_ID", "test-access")
            .env("AWS_SECRET_ACCESS_KEY", "test-secret")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_CONFIG_FILE", self.path("no-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", self.path("no-credentials"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .env(TREAT_HTTP_AS_HTTPS, "1")
            .env("SYQ_TEST_S3_DIVIDE_LISTINGS", self.divides)
            .env("SYQ_TEST_S3_ORDERED_LISTINGS", self.ordered)
            .env("SYQ_TEST_S3_FILES_IN_MEMORY", self.in_memory)
            .envs(
                self.changes_show
                    .then_some(("SYQ_TEST_CHANGES_WILL_SHOW", "1")),
            )
            .env("SYQ_TEST_LOCAL_HASHES", self.path("hashes"))
            .current_dir(self.temp.path());
        // No other service tells that.
        if self.state.revisions.lock().unwrap().is_some() {
            let known = format!("{}=storage.googleapis.com", self.address);
            command.env("SYQ_TEST_S3_KNOWN_AS", known);
        }
        command
    }
    /// Run a copy that must succeed, and count its requests by kind.
    fn cp(&self, args: &[&str]) -> BTreeMap<String, usize> {
        self.state.log.lock().unwrap().clear();
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{}\n{:?}",
            output_text(&output),
            self.state.log.lock().unwrap()
        );
        *self.said.lock().unwrap() = output_text(&output);
        let mut counts = BTreeMap::new();
        for request in self.state.log.lock().unwrap().iter() {
            let kind = request.split(' ').next().unwrap().to_owned();
            *counts.entry(kind).or_default() += 1;
        }
        counts
    }
    fn upload(&self, options: &[&str]) -> BTreeMap<String, usize> {
        let args = ["tree", "--to", "s3://bucket", "--into", "backup"];
        let markers = ["--s3-directory-markers", "none"];
        self.cp(&[&args[..], &markers, options].concat())
    }
    fn download(&self) -> BTreeMap<String, usize> {
        self.cp(&DOWNLOAD)
    }
    fn setup_copy(&self, args: &[&str]) {
        self.cp(&[args, &[BULK_LIMIT]].concat());
    }
    /// Copy objects of the bucket to `copy` in it.
    fn between(&self, sources: &[&str]) -> BTreeMap<String, usize> {
        let from = ["--from", "s3://bucket"];
        let into = ["--to", "s3://bucket", "--into", "copy"];
        self.cp(&[&from[..], sources, &into].concat())
    }
    /// How often copies have read a file to compare it, since last asked.
    fn compared(&self) -> usize {
        let path = self.path("hashes");
        let hashes = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_file(path);
        hashes.lines().count()
    }
    fn edit(&self, key: &str, change: impl FnOnce(&mut Stored)) {
        change(self.state.objects.lock().unwrap().get_mut(key).unwrap());
    }
    fn stored(&self, key: &str, name: &str) -> String {
        self.state.objects.lock().unwrap()[key].metadata[name].clone()
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let ended = self.worker.take().unwrap().join();
        if !thread::panicking() {
            ended.unwrap();
        }
    }
}

fn set_time(path: &Path, seconds: i64) {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(seconds as u64);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}
fn time(path: &Path) -> i64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).unwrap().mtime()
}
fn asked(counts: &BTreeMap<String, usize>, kind: &str) -> usize {
    counts.get(kind).copied().unwrap_or(0)
}

const DOWNLOAD: [&str; 6] = [
    "--from",
    "s3://bucket",
    "--src-dir",
    "backup/tree",
    "--as",
    "out",
];
const TIMES: [&str; 1] = ["--copy-metadata=mtime"];

// Each connection has its own server thread. If the first listing is slow,
// even a local upload of tiny files can open thousands of connections at once.
// Leave local ports for other tests on macOS. Limit setup copies and the two
// reruns that need a HEAD for nearly every file.
const BULK_LIMIT: &str = "--resource-limits=s3-requests=16";

/// Upload `count` files.
fn uploaded(count: usize) -> Store {
    let store = Store::new();
    store.files(count);
    assert_eq!(asked(&store.upload(&[BULK_LIMIT]), "PUT"), count);
    store
}
fn only_lists(counts: &BTreeMap<String, usize>) {
    assert_eq!(counts.keys().collect::<Vec<_>>(), ["LIST"], "{counts:?}");
}
/// Another client replaces an object's metadata, which leaves its contents,
/// size and ETag alone, and another object's contents.
fn replace_two(store: &Store) {
    let now = store.state.clock.load(Ordering::Relaxed);
    store.edit("backup/tree/00007", |object| {
        object.modified = now;
        object.metadata.insert("syq-mtime".into(), "5".into());
    });
    store.edit("backup/tree/00008", |object| {
        object.modified = now;
        object.bytes[0] = b'X';
        object.metadata.insert("syq-mtime".into(), "6".into());
        object.metadata.remove("syq-blake3");
    });
}

/// On Google Cloud Storage, an object whose metadata is replaced keeps its time,
/// so a listing cannot show that to another machine. The contents still need no
/// requests.
#[test]
fn new_metadata_that_no_listing_shows_is_asked_about() {
    for google in [false, true] {
        let store = uploaded(40);
        store.state.google.store(google, Ordering::Relaxed);
        // How many files a download asks about.
        let asks = |options: &[&str]| {
            store.cp(&[&DOWNLOAD[..], options].concat());
            let log = store.state.log.lock().unwrap();
            let files = log.iter().filter(|r| r.starts_with("HEAD backup/tree/"));
            files.count()
        };
        store.wait(60);
        asks(&TIMES);
        for _ in 0..2 {
            assert_eq!(asks(&TIMES), if google { 40 } else { 0 });
            assert_eq!(asks(&[]), 0);
        }
        for i in 0..40 {
            set_time(&store.path(&format!("tree/{i:05}")), START + 7);
        }
        assert_eq!(asked(&store.upload(&TIMES), "COPY"), 40);
        store.wait(60);
        asks(&TIMES);
        for i in 0..40 {
            let found = time(&store.path(&format!("out/{i:05}")));
            assert_eq!(found, START + 7, "{google}");
        }
        // Uploads with the option ask as well.
        store.upload(&TIMES);
        let again = store.upload(&TIMES);
        assert_eq!(asked(&again, "HEAD"), if google { 40 } else { 0 });
        // Others ask once about files written again.
        for i in 0..40 {
            set_time(&store.path(&format!("tree/{i:05}")), START + 9);
        }
        store.upload(&[]);
        only_lists(&store.upload(&[]));
    }
}

/// The listings of Google Cloud Storage show which version of an object is there, and how
/// often that was given metadata. So a copy that needs the metadata to match asks only about
/// objects where one of them has changed.
#[test]
fn new_metadata_that_a_listing_shows_is_asked_about_once() {
    let store = Store::new();
    store.state.google.store(true, Ordering::Relaxed);
    *store.state.revisions.lock().unwrap() = Some(BTreeMap::new());
    store.files(40);
    assert_eq!(asked(&store.upload(&[BULK_LIMIT]), "PUT"), 40);
    store.wait(60);
    let download = || store.cp(&[&DOWNLOAD[..], &TIMES].concat());
    // What was asked about single files, or done to them.
    let about_files = || {
        let log = store.state.log.lock().unwrap();
        let files = log.iter().filter(|it| it.contains(" backup/tree/0"));
        files.cloned().collect::<Vec<_>>()
    };
    const KEY: &str = "backup/tree/00007";
    let (head, copy) = ("HEAD backup/tree/00007", "COPY backup/tree/00007");
    // Another client gives an object other metadata, which leaves its time and ETag. Or it
    // gives a folder another name, and the one that is there now has such an object.
    type Revise = fn(Revision) -> Revision;
    let other_metadata: Revise = |(generation, count)| (generation, count + 1);
    let other_folder: Revise = |(generation, count)| (generation + 1, count);
    let retouch = |mtime: i64, change: Revise| {
        store.edit(KEY, |object| {
            let mtime = mtime.to_string();
            object.metadata.insert("syq-mtime".into(), mtime);
        });
        store.state.revise(KEY, change);
    };

    assert_eq!(asked(&download(), "GET"), 40);
    download();
    assert!(about_files().is_empty(), "{:?}", about_files());
    for (mtime, change) in [(5, other_metadata), (6, other_folder)] {
        retouch(mtime, change);
        // Nothing else of it is needed here.
        store.download();
        assert!(about_files().is_empty(), "{:?}", about_files());
        download();
        assert_eq!(about_files(), [head]);
        assert_eq!(time(&store.path("out/00007")), mtime);
        download();
        assert!(about_files().is_empty(), "{:?}", about_files());
    }

    // An upload's response doesn't tell all that a listing has to show. What gets other
    // metadata is looked at again right before.
    store.upload(&TIMES);
    let about = about_files();
    assert_eq!(about.len(), 42, "{about:?}");
    assert!(about.contains(&copy.to_owned()), "{about:?}");
    let sent = 1_700_000_007.to_string();
    assert_eq!(store.stored(KEY, "syq-mtime"), sent);
    store.wait(60);
    store.upload(&TIMES);
    only_lists(&store.upload(&TIMES));
    for (mtime, change) in [(7, other_metadata), (8, other_folder)] {
        retouch(mtime, change);
        store.upload(&TIMES);
        assert_eq!(about_files(), [head, head, copy]);
        assert_eq!(store.stored(KEY, "syq-mtime"), sent);
        // That copy was given metadata, too.
        store.upload(&TIMES);
        assert_eq!(about_files(), [head]);
        only_lists(&store.upload(&TIMES));
    }
    // That is new to a download, too.
    download();
    assert_eq!(about_files(), [head]);
    assert_eq!(time(&store.path("out/00007")), 1_700_000_007);
}

/// A download from a distant service starts with many requests. Each needs a
/// connection and a file, so where few can be open, it starts with fewer.
#[test]
fn a_download_from_far_away_starts_with_no_more_than_can_be_open() {
    use std::os::unix::process::CommandExt as _;
    let store = Store::new();
    let object = Stored {
        bytes: vec![1; 1 << 20],
        modified: START,
        parts: false,
        metadata: BTreeMap::new(),
    };
    for i in 0..72 {
        let mut objects = store.state.objects.lock().unwrap();
        objects.insert(format!("d/{i:02}"), object.clone());
    }
    store.state.slow.store(30, Ordering::Relaxed);
    store.state.pauses.store(300, Ordering::Relaxed);
    let mut command = store.command(&["--from", "s3://bucket", "d", "--as", "out"]);
    unsafe {
        command.pre_exec(|| {
            let (rlim_cur, rlim_max) = (112, 112);
            let limit = libc::rlimit { rlim_cur, rlim_max };
            match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let output = command.capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let copied = std::fs::read_dir(store.path("out")).unwrap();
    assert_eq!(copied.count(), 72);
}

#[test]
fn a_rerun_of_an_upload_needs_only_the_listing() {
    for (count, divides) in [(12, "0"), (100, "0"), (2100, "0"), (12, "1"), (2100, "1")] {
        let mut store = uploaded(count);
        store.divides = divides;
        for _ in 0..2 {
            let again = store.upload(&[]);
            only_lists(&again);
            assert!(asked(&again, "LIST") <= 1 + count / 200, "{again:?}");
        }
        // Many new files are checked as in any other copy: where the order of
        // a listing is known, it shows them absent.
        for i in 0..100 {
            std::fs::write(store.path(&format!("tree/new{i}")), "new").unwrap();
        }
        let again = store.upload(&[]);
        assert_eq!(asked(&again, "PUT"), 100, "{again:?}");
        assert!(divides == "0" || asked(&again, "HEAD") == 0, "{again:?}");
    }
}

/// What syq remembers of a target from before it was gone says nothing about who has
/// made it anew, right after syq has found none.
#[test]
fn a_new_target_is_not_what_an_earlier_copy_has_left() {
    const AWAY: &str = "away/";
    for prune in [&[][..], &["--prune"]] {
        for late in [false, true] {
            let store = uploaded(20);
            let mut objects = store.state.objects.lock().unwrap();
            let moved = std::mem::take(&mut *objects).into_iter();
            *objects = moved.map(|(key, o)| (format!("{AWAY}{key}"), o)).collect();
            drop(objects);
            if late {
                *store.state.then.lock().unwrap() = Some(|_, objects| {
                    for (key, object) in std::mem::take(objects) {
                        let key = key.strip_prefix(AWAY).unwrap_or(&key);
                        objects.insert(key.to_owned(), object);
                    }
                });
            }
            store.state.log.lock().unwrap().clear();
            let new = ["tree", "--to", "s3://bucket", "--into-new", "backup"];
            let markers = ["--s3-directory-markers", "none"];
            let output = store.run(&[&new[..], &markers, prune].concat());
            let log = store.state.log.lock().unwrap().clone();
            let case = format!("{prune:?} {late}\n{}\n{log:?}", output_text(&output));
            assert_eq!(output.status.success(), !late, "{case}");
            assert!(!case.contains("matched"), "{case}");
            let count = |kind| log.iter().filter(|r| r.starts_with(kind)).count();
            assert_eq!(count("PUT backup/tree/"), 20, "{case}");
            assert_eq!(count("HEAD backup/tree/"), 0, "{case}");
        }
    }
}

/// Nothing is asked about a new target but whether it is there: once about its name and
/// once about what is below it, at the same time unless the user allows one request.
#[test]
fn a_copy_to_a_new_target_asks_two_questions_at_once() {
    let mut store = Store::new();
    store.files(20);
    assert_eq!(asked(&store.upload(&[]), "PUT"), 20);
    store.state.slow.store(50, Ordering::Relaxed);
    // A copy between buckets plans as it lists where keys come in order.
    for (from, tree, divides) in [
        (&[][..], "tree", "0"),
        (&["--from", "s3://bucket"], "backup/tree", "0"),
        (&["--from", "s3://bucket"], "backup/tree", "1"),
    ] {
        store.divides = divides;
        for (source, limited) in [("", false), ("/00000", false), ("/00000", true)] {
            let mut objects = store.state.objects.lock().unwrap();
            objects.retain(|key, _| !key.starts_with("new/"));
            drop(objects);
            store.state.most.store(0, Ordering::Relaxed);
            let source = format!("{tree}{source}");
            let to = ["--to", "s3://bucket", "--into-new", "new"];
            let limit: &[&str] = match limited {
                true => &["--resource-limits", "s3-requests=1"],
                false => &[],
            };
            store.cp(&[from, &[&source], &to, limit].concat());
            let log = store.state.log.lock().unwrap().clone();
            let most = store.state.most.load(Ordering::Relaxed);
            let case = format!("{from:?} {source} {divides} {limited} {most} {log:?}");
            let (head, list) = ("HEAD new", "LIST new/");
            let others = |r: &&String| !["PUT", "COPY"].contains(&&r[..r.find(' ').unwrap()]);
            let mut asked: Vec<_> = log.iter().filter(others).collect();
            asked.retain(|request| request.contains(" new"));
            asked.sort();
            assert!(asked.len() == 2 && asked[0] == head, "{case}");
            assert!(asked[1].starts_with(list), "{case}");
            // The only one file needs no other requests at once.
            if source.ends_with("/00000") {
                assert_eq!(most, if limited { 1 } else { 2 }, "{case}");
            }
        }
    }
}

/// An object of that name is enough to refuse the copy.
#[test]
fn a_target_that_is_there_is_refused_without_a_listing() {
    let store = uploaded(3);
    let to = ["--to", "s3://bucket", "--as-new", "backup/tree/00001"];
    for (limit, most) in [("s3-requests=1", 1), ("s3-requests=8", 2)] {
        store.state.log.lock().unwrap().clear();
        let output = store.run(&[&["tree/00000"], &to[..], &["--resource-limits", limit]].concat());
        let log = store.state.log.lock().unwrap().clone();
        let case = format!("{limit} {log:?}\n{}", output_text(&output));
        assert!(!output.status.success(), "{case}");
        assert!(case.contains("existence condition failed"), "{case}");
        assert!(log.contains(&"HEAD backup/tree/00001".to_owned()), "{case}");
        assert!(log.len() <= most, "{case}");
    }
}

/// The next copy between buckets finds the copies of one into a new directory as soon as
/// those of any other.
#[test]
fn a_copy_to_a_new_directory_notes_where_its_copies_are() {
    for divides in ["0", "1"] {
        let mut store = copied(1100, 0..0);
        store.divides = divides;
        let counts = ["--into", "--into-new"].map(|placement| {
            store.forget();
            let mut objects = store.state.objects.lock().unwrap();
            objects.retain(|key, _| !key.starts_with("copy/"));
            drop(objects);
            let from = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
            let to = ["--to", "s3://bucket", placement, "copy"];
            let first = store.cp(&[from, to].concat());
            assert_eq!(asked(&first, "COPY"), 1100, "{first:?}");
            store.wait(10);
            let again = store.between(&["--srcs-in", "backup/tree"]);
            assert_eq!(asked(&again, "COPY"), 0, "{again:?}");
            (asked(&again, "LIST"), asked(&again, "HEAD"))
        });
        // Which answer comes first decides whether another one is asked for.
        let [(lists, heads), (new_lists, new_heads)] = counts;
        assert_eq!(heads, new_heads, "{divides}");
        assert!(lists.abs_diff(new_lists) <= 4, "{divides}: {counts:?}");
    }
}

/// Directories have marker objects, and a symlink is stored as its target.
#[test]
fn a_rerun_of_a_whole_tree_needs_only_the_listing() {
    let store = Store::new();
    store.files(20);
    for name in ["tree/a", "tree/a/empty", "tree/b"] {
        std::fs::create_dir(store.path(name)).unwrap();
    }
    std::os::unix::fs::symlink("00001", store.path("tree/a/link")).unwrap();
    let args = ["tree", "--to", "s3://bucket", "--into", "backup"];
    assert_eq!(asked(&store.cp(&args), "PUT"), 25);
    only_lists(&store.cp(&args));
    store.wait(10);
    assert_eq!(asked(&store.download(), "GET"), 21);
    let again = store.download();
    // The symlink is read, and one asks about the directory's own name.
    let (heads, gets) = (asked(&again, "HEAD"), asked(&again, "GET"));
    assert!(heads <= 2 && gets <= 1, "{again:?}");
    // The object with a symlink's target for its contents becomes a file.
    std::fs::remove_file(store.path("tree/a/link")).unwrap();
    std::fs::write(store.path("tree/a/link"), "00001").unwrap();
    assert_eq!(asked(&store.cp(&args), "PUT"), 1);
}

/// Where a complete listing of a small prefix shows most files to be new, as
/// in a first copy, what is remembered about the others must not change that.
/// A few files are asked about before the listing answers.
#[test]
fn new_files_beside_remembered_ones_need_no_request_each() {
    for (known, new) in [(12, 939), (12, 2100), (600, 700)] {
        let store = uploaded(known);
        for i in 0..new {
            std::fs::write(store.path(&format!("tree/new{i:05}")), "new").unwrap();
        }
        // With few requests at once, the listing answers before most of them.
        let again = store.upload(&["--dry-run", "--resource-limits", "s3-requests=16"]);
        assert!(asked(&again, "HEAD") < new / 2, "{known} {new} {again:?}");
    }
}

/// Let the owner read the files under `tree`, or nobody.
fn set_readable(store: &Store, readable: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = if readable { 0o600 } else { 0o000 };
    for entry in std::fs::read_dir(store.path("tree")).unwrap() {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(entry.unwrap().path(), permissions).unwrap();
    }
}

/// A preview opens a file only to compare its contents. As without S3, it does
/// not tell whether the others can be read. So with files that nobody can read,
/// it fails for exactly those that it compares.
#[test]
fn an_upload_preview_opens_only_the_files_it_compares() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: needs an account other than root");
        return;
    }
    let store = Store::new();
    store.files(8);
    std::os::unix::fs::symlink("00001", store.path("tree/link")).unwrap();
    let large = store.path("tree/large");
    std::fs::File::create(&large)
        .unwrap()
        .set_len(11 << 20)
        .unwrap();
    let preview = |options: &[&str]| {
        let args = ["tree", "--to", "s3://bucket", "--into", "backup"];
        let more = ["--s3-directory-markers", "none", "--dry-run"];
        let output = store.run(&[&args[..], &more, options].concat());
        (output.status.code(), output_text(&output))
    };
    const HASH: [&str; 2] = ["--compare", "hash"];
    const CHECKED: [&str; 2] = ["--integrity-checking", "transfer=blake3"];
    const PROTECTED: [&str; 2] = ["--if-exists", "error-if-different"];
    const PARTS: [&str; 2] = ["--performance-tuning", "s3-part-size=5M"];

    // Nothing is there to compare new files with.
    set_readable(&store, false);
    for options in [&[][..], &HASH, &CHECKED, &PROTECTED, &PARTS] {
        let (code, said) = preview(options);
        assert_eq!(code, Some(0), "{options:?} {said}");
        assert!(said.contains("Would upload 10 objects"), "{said}");
    }

    // Size and time tell that these are unchanged.
    std::fs::remove_file(&large).unwrap();
    set_readable(&store, true);
    store.upload(&CHECKED);
    set_readable(&store, false);
    for options in [&[][..], &CHECKED, &PROTECTED, &TIMES] {
        let (code, said) = preview(options);
        assert_eq!(code, Some(0), "{options:?} {said}");
        assert!(!said.contains("Would upload"), "{options:?} {said}");
    }

    // Another size means other contents. Of the same size and time, but with
    // other contents, only a comparison finds the second file.
    set_readable(&store, true);
    std::fs::write(store.path("tree/00003"), "longer contents").unwrap();
    let changed = store.path("tree/00005");
    std::fs::write(&changed, "CONTENTS 5").unwrap();
    set_time(&changed, 1_700_000_005);
    let (code, said) = preview(&HASH);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("Would upload 2 objects"), "{said}");
    set_readable(&store, false);
    for options in [&[][..], &CHECKED] {
        let (code, said) = preview(options);
        assert_eq!(code, Some(0), "{options:?} {said}");
        assert!(said.contains("Would upload 1 object"), "{said}");
    }
    let (code, said) = preview(&HASH);
    assert_eq!(code, Some(23), "{said}");
    assert!(said.contains("7 errors"), "{said}");

    // The same without being asked to, where only the times differ.
    set_readable(&store, true);
    for i in 0..8 {
        set_time(&store.path(&format!("tree/{i:05}")), 1_500_000_000);
    }
    let (code, said) = preview(&[]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("Would upload 2 objects"), "{said}");
    set_readable(&store, false);
    let (code, said) = preview(&[]);
    assert_eq!(code, Some(23), "{said}");
    assert!(said.contains("7 errors"), "{said}");
}

/// Records of the last upload and a listing show that nothing has changed.
/// Without records, a preview asks about each object.
#[test]
fn an_upload_preview_opens_no_unchanged_file() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: needs an account other than root");
        return;
    }
    let store = uploaded(20);
    set_readable(&store, false);
    // This fails if the preview reports a file that it could not open.
    only_lists(&store.upload(&["--dry-run"]));
    store.forget();
    let asks = store.upload(&["--dry-run"]);
    assert_eq!(asked(&asks, "HEAD"), 20, "{asks:?}");
}

/// Only what a listing shows is relied on, so its order does not matter.
#[test]
fn an_unordered_listing_costs_requests_and_nothing_else() {
    let store = Store::listing(true);
    store.files(2100);
    store.upload(&[BULK_LIMIT]);
    std::fs::write(store.path("tree/00500"), "changed").unwrap();
    std::fs::write(store.path("tree/99999"), "new").unwrap();
    let again = store.upload(&[BULK_LIMIT]);
    assert_eq!(asked(&again, "PUT"), 2, "{again:?}");
    // Every page shows the same last keys.
    assert!(asked(&again, "HEAD") < 2000, "{again:?}");
}

/// Listing where expected files are is only a shortcut.
#[test]
fn a_service_that_refuses_the_shortcut_gets_a_request_for_each_file() {
    let store = uploaded(1000);
    store.state.from_start_only.store(true, Ordering::Relaxed);
    let again = store.upload(&[BULK_LIMIT]);
    assert_eq!(asked(&again, "HEAD"), 1000, "{again:?}");
    assert_eq!(asked(&again, "PUT"), 0, "{again:?}");
}

/// A few files among many others.
#[test]
fn a_small_upload_into_a_large_prefix_reads_one_page() {
    let store = uploaded(20);
    let other = store.state.objects.lock().unwrap()["backup/tree/00001"].clone();
    let others = (0..3000).map(|i| (format!("backup/a{i:05}"), other.clone()));
    store.state.objects.lock().unwrap().extend(others);
    let again = store.upload(&[]);
    only_lists(&again);
    assert_eq!(asked(&again, "LIST"), 1, "{again:?}");
}

/// Another client stores the same bytes without syq's metadata. Equal contents
/// are left alone, unless the time is asked for.
#[test]
fn an_upload_restores_metadata_that_another_client_dropped_if_asked_to() {
    let store = uploaded(100);
    store.wait(10);
    let now = store.state.clock.load(Ordering::Relaxed);
    store.edit("backup/tree/00007", |object| {
        object.modified = now;
        object.metadata.clear();
    });
    assert_eq!(asked(&store.upload(&[]), "PUT"), 0);
    let again = store.upload(&TIMES);
    assert_eq!(
        (asked(&again, "PUT"), asked(&again, "COPY")),
        (0, 1),
        "{again:?}"
    );
    assert_eq!(store.stored("backup/tree/00007", "syq-mtime"), "1700000007");
}

#[test]
fn an_upload_notices_what_changed_on_either_side() {
    let store = uploaded(100);
    store.wait(10);
    replace_two(&store);
    std::fs::write(store.path("tree/00003"), "changed").unwrap();
    // The same contents at another time are compared, and need nothing.
    set_time(&store.path("tree/00004"), 1_600_000_000);
    let again = store.upload(&[]);
    // About the two that were replaced, and the one that matches.
    assert_eq!(asked(&again, "HEAD"), 3, "{again:?}");
    assert_eq!(asked(&again, "PUT"), 2, "{again:?}");
    assert_eq!(asked(&again, "COPY"), 0, "{again:?}");
    assert_eq!(store.stored("backup/tree/00008", "syq-mtime"), "1700000008");
}

/// The page that shows most files unchanged also shows that the objects of
/// changed ones are those last seen, so nothing else is asked about them.
#[test]
fn changed_files_are_uploaded_without_asking_first() {
    let store = uploaded(100);
    // Five of another size, five of the same.
    for i in 0..10 {
        let contents = if i < 5 { "changed" } else { "CONTENTS 9" };
        std::fs::write(store.path(&format!("tree/{i:05}")), contents).unwrap();
    }
    // The same contents at another time are compared. If they match what syq
    // uploaded, it asks once whether that is still what is there.
    set_time(&store.path("tree/00020"), 1_600_000_000);
    store.wait(10);
    let again = store.upload(&[]);
    assert_eq!(asked(&again, "LIST"), 1, "{again:?}");
    assert_eq!(asked(&again, "HEAD"), 1, "{again:?}");
    assert_eq!(asked(&again, "PUT"), 10, "{again:?}");
    only_lists(&store.upload(&[]));
    // With its time asked for, the object is.
    store.wait(60);
    store.upload(&TIMES);
    set_time(&store.path("tree/00020"), 1_600_000_001);
    let again = store.upload(&TIMES);
    assert_eq!(asked(&again, "COPY"), 1, "{again:?}");
    assert_eq!(store.stored("backup/tree/00020", "syq-mtime"), "1600000001");
}

/// On another machine nothing is remembered, and a checkout has times of its
/// own. The listing still shows the MD5 of what is stored.
#[test]
fn another_machine_recognizes_small_files_by_their_contents() {
    let store = Store::new();
    std::fs::create_dir(store.path("tree")).unwrap();
    for i in 0..1000 {
        std::fs::write(store.path(&format!("tree/{i:05}")), format!("line {i}\n")).unwrap();
    }
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    store.setup_copy(&DOWNLOAD);
    let elsewhere = || {
        store.forget();
        for tree in ["tree", "out"] {
            for i in 0..1000 {
                set_time(&store.path(&format!("{tree}/{i:05}")), 1_500_000_000);
            }
        }
    };
    elsewhere();
    let again = store.download();
    assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (1, 0));
    elsewhere();
    only_lists(&store.upload(&[]));
    // Another time, too, and files whose contents differ are copied.
    only_lists(&store.upload(&[]));
    std::fs::write(store.path("out/00007"), "LINE 7\n").unwrap();
    let again = store.download();
    assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (2, 1));
}

/// The marker of an empty directory has the MD5 of an empty file.
#[test]
fn an_empty_file_is_no_directory() {
    let store = Store::new();
    store.files(20);
    std::fs::create_dir(store.path("tree/empty")).unwrap();
    store.cp(&["tree", "--to", "s3://bucket", "--into", "backup"]);
    store.forget();
    std::fs::create_dir(store.path("out")).unwrap();
    std::fs::write(store.path("out/empty"), "").unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--src-dir",
        "backup/tree",
        "--as",
        "out",
    ];
    let output = store.run(&args);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
}

/// Changes to a file show in its times after this long.
const SETTLES: Duration = Duration::from_secs(4);

/// Another tool stored these, without a time. What syq does with files of the
/// same contents and other times depends on nothing but their contents.
#[test]
fn equal_contents_are_left_alone_however_syq_finds_out() {
    let large = "a line of text\n".repeat(20_000);
    let contents = ["short", "short\n", "", large.as_str()];
    for (in_memory, remembers) in [("1", true), ("1", false), ("0", true), ("0", false)] {
        let mut store = Store::new();
        store.in_memory = in_memory;
        std::fs::create_dir(store.path("tree")).unwrap();
        for i in 0..40 {
            let path = store.path(&format!("tree/{i:05}"));
            std::fs::write(&path, contents[i % contents.len()]).unwrap();
        }
        store.upload(&[]);
        for object in store.state.objects.lock().unwrap().values_mut() {
            object.metadata.clear();
        }
        store.wait(60);
        store.download();
        let retime = || {
            for tree in ["tree", "out"] {
                for i in 0..40 {
                    set_time(&store.path(&format!("{tree}/{i:05}")), 1_500_000_000);
                }
            }
        };
        retime();
        let case = format!("in memory: {in_memory}, remembers: {remembers}");
        if remembers {
            thread::sleep(SETTLES);
        }
        for _ in 0..3 {
            if !remembers {
                store.forget();
            }
            let up = store.upload(&[]);
            assert_eq!(
                (asked(&up, "PUT"), asked(&up, "COPY")),
                (0, 0),
                "{case} {up:?}"
            );
            let down = store.download();
            assert_eq!(asked(&down, "GET"), 0, "{case} {down:?}");
            assert_eq!(time(&store.path("out/00003")), 1_500_000_000, "{case}");
        }
        // One that differs is copied, whatever its size.
        for (i, text) in contents
            .iter()
            .enumerate()
            .filter(|(_, text)| !text.is_empty())
        {
            for tree in ["tree", "out"] {
                let path = store.path(&format!("{tree}/{i:05}"));
                std::fs::write(&path, text.to_uppercase()).unwrap();
                set_time(&path, 1_500_000_000);
            }
        }
        assert_eq!(asked(&store.download(), "GET"), 3, "{case}");
        assert_eq!(asked(&store.upload(&[]), "PUT"), 3, "{case}");
    }
}

/// The same with an object that another tool uploaded in one piece, though syq
/// would send its file in several.
#[test]
fn equal_contents_larger_than_a_part_are_left_alone() {
    let store = Store::new();
    let bytes = vec![b'x'; 11 << 20];
    for tree in ["tree", "out"] {
        std::fs::create_dir(store.path(tree)).unwrap();
        std::fs::write(store.path(&format!("{tree}/large")), &bytes).unwrap();
    }
    std::fs::write(store.path("out/small"), "small").unwrap();
    set_time(&store.path("out/small"), 1_600_000_000);
    let object = Stored {
        bytes,
        modified: 1_600_000_000,
        parts: false,
        metadata: BTreeMap::new(),
    };
    let small = Stored {
        bytes: b"small".to_vec(),
        ..object.clone()
    };
    for (name, object) in [("large", object), ("small", small)] {
        let key = format!("backup/tree/{name}");
        store.state.objects.lock().unwrap().insert(key, object);
    }
    thread::sleep(SETTLES);
    // Even by a copy of one file, it is read once.
    for reads in [1, 0] {
        let up = store.upload(&["--performance-tuning", "s3-part-size=5M"]);
        assert_eq!(up.keys().collect::<Vec<_>>(), ["HEAD"], "{up:?}");
        assert_eq!(store.compared(), reads);
        assert_eq!(asked(&store.download(), "GET"), 0);
        assert_eq!(store.compared(), reads);
        for others in [&["backup/tree/small"][..], &[]] {
            let named = [&["--from", "s3://bucket", "backup/tree/large"], others].concat();
            let down = store.cp(&[&named[..], &["--into", "out"]].concat());
            assert_eq!(asked(&down, "GET"), 0, "{others:?} {down:?}");
            assert_eq!(store.compared(), reads, "{others:?}");
        }
    }
}

/// A file with another time than its object is read again only if it changed.
#[test]
fn a_comparison_is_remembered_for_the_file_it_was_about() {
    let mut store = Store::new();
    store.in_memory = "0";
    store.files(20);
    store.upload(&[]);
    // Others have the hash that syq stored.
    for object in store.state.objects.lock().unwrap().values_mut().step_by(2) {
        object.metadata.clear();
    }
    store.wait(60);
    store.download();
    for tree in ["tree", "out"] {
        for i in 0..20 {
            set_time(&store.path(&format!("{tree}/{i:05}")), 1_500_000_000);
        }
    }
    store.forget();
    store.compared();
    thread::sleep(SETTLES);
    let first = [store.upload(&[]), store.download()];
    assert_eq!(first.map(|counts| asked(&counts, "HEAD")), [20, 21]);
    assert_eq!(store.compared(), 40);
    only_lists(&store.upload(&[]));
    assert_eq!(asked(&store.download(), "HEAD"), 1);
    assert_eq!(store.compared(), 0);
    // The same size and time, and other contents.
    for tree in ["tree", "out"] {
        let path = store.path(&format!("{tree}/00003"));
        let set = time(&path);
        std::fs::write(&path, "CONTENTS 3").unwrap();
        set_time(&path, set);
    }
    let down = store.download();
    assert_eq!(
        (asked(&down, "HEAD"), asked(&down, "GET")),
        (2, 1),
        "{down:?}"
    );
    assert_eq!(asked(&store.upload(&[]), "PUT"), 1);
}

/// What such a page shows still counts, but not what it leaves out.
#[test]
fn an_upload_goes_on_without_knowing_which_page_is_the_last() {
    for (count, remembers) in [(20, false), (20, true), (60, false), (60, true)] {
        let store = uploaded(count);
        store.wait(60);
        store.state.undecided.store(true, Ordering::Relaxed);
        for i in count..count + 10 {
            std::fs::write(store.path(&format!("tree/{i:05}")), format!("new {i}")).unwrap();
        }
        for (changed, copies) in [(0, 10), (1, 1), (0, 0)] {
            if !remembers {
                store.forget();
            }
            for i in 0..changed {
                let path = store.path(&format!("tree/{i:05}"));
                std::fs::write(path, "CONTENTS 0").unwrap();
            }
            let again = store.upload(&[]);
            assert_eq!(
                asked(&again, "PUT"),
                copies,
                "{count} {remembers} {again:?}"
            );
        }
        assert_eq!(store.state.objects.lock().unwrap().len(), count + 10);
    }
}

/// A write through a mapping sets a file's times only if the page is not already
/// waiting to be written back, so for a while after one, another can leave the
/// times as they are.
#[test]
fn a_file_that_a_program_has_mapped_is_compared_again() {
    let mut store = Store::new();
    store.in_memory = "0";
    store.changes_show = false;
    store.files(20);
    store.upload(&[]);
    for object in store.state.objects.lock().unwrap().values_mut() {
        object.metadata.clear();
    }
    store.wait(60);
    store.forget();
    let path = store.path("tree/00003");
    let file = std::fs::File::options().read(true).write(true).open(path);
    let file = file.unwrap();
    let length = file.metadata().unwrap().len() as usize;
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: the file keeps its length while it is mapped.
    let mapped = unsafe {
        let start = libc::mmap(
            std::ptr::null_mut(),
            length,
            access,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(start, libc::MAP_FAILED);
        std::slice::from_raw_parts_mut(start.cast::<u8>(), length)
    };
    drop(file);
    mapped.copy_from_slice(b"contents 3");
    thread::sleep(SETTLES);
    store.compared();
    // The others are remembered where that filesystem allows it.
    for reads in [&[20][..], &[1, 20]] {
        assert_eq!(asked(&store.upload(&[]), "PUT"), 0);
        let read = store.compared();
        assert!(reads.contains(&read), "{read}");
    }
    mapped.copy_from_slice(b"CONTENTS 3");
    assert_eq!(asked(&store.upload(&[]), "PUT"), 1);
    // SAFETY: nothing uses the mapping any more.
    unsafe { libc::munmap(mapped.as_mut_ptr().cast(), length) };
}

/// Builds and checkouts often write the same files again. What a request says
/// about their objects then holds for all later copies.
#[test]
fn files_written_again_are_asked_about_once() {
    let mut store = uploaded(20);
    store.in_memory = "0";
    store.wait(60);
    for asks in [20, 0, 0] {
        for i in 0..20 {
            let path = store.path(&format!("tree/{i:05}"));
            std::fs::write(&path, format!("contents {i}")).unwrap();
        }
        thread::sleep(SETTLES);
        let again = store.upload(&[]);
        let counts = (asked(&again, "HEAD"), asked(&again, "PUT"));
        assert_eq!(counts, (asks, 0), "{again:?}");
    }
}

/// What matched says nothing about other files of the same times and sizes.
#[test]
fn a_match_by_contents_is_not_remembered_for_other_files() {
    let mut store = Store::new();
    for tree in ["tree", "other"] {
        std::fs::create_dir(store.path(tree)).unwrap();
        for i in 0..100 {
            let path = store.path(&format!("{tree}/{i:05}"));
            std::fs::write(&path, format!("line {i:03}\n")).unwrap();
        }
    }
    std::fs::write(store.path("other/00042"), "LINE 042\n").unwrap();
    let copy = |store: &Store, tree| {
        let into = ["--to", "s3://bucket", "--into", "backup"];
        store.cp(&[&["--srcs-in", tree][..], &into].concat())
    };
    copy(&store, "tree");
    store.wait(60);
    store.forget();
    for tree in ["tree", "other"] {
        for i in 0..100 {
            set_time(&store.path(&format!("{tree}/{i:05}")), 1_500_000_000);
        }
    }
    thread::sleep(SETTLES);
    only_lists(&copy(&store, "tree"));
    // Without a look at what is listed, only what is remembered can tell.
    store.in_memory = "0";
    only_lists(&copy(&store, "tree"));
    assert_eq!(asked(&copy(&store, "other"), "PUT"), 1);
}

/// A later page shows an object that has grown too large to compare.
#[test]
fn a_later_page_counts_also_if_there_is_nothing_to_compare() {
    let store = Store::new();
    std::fs::create_dir(store.path("tree")).unwrap();
    for i in 0..100 {
        std::fs::write(
            store.path(&format!("tree/{i:05}")),
            format!("line {i:03}\n"),
        )
        .unwrap();
    }
    store.upload(&[]);
    std::fs::remove_dir_all(store.path("cache")).unwrap();
    for i in 0..100 {
        set_time(&store.path(&format!("tree/{i:05}")), 1_500_000_000);
    }
    *store.state.then.lock().unwrap() = Some(|_, objects| {
        let object = objects.get_mut("backup/tree/00001").unwrap();
        object.bytes = vec![b'x'; 200_000];
    });
    store.state.slow.store(5, Ordering::Relaxed);
    store.state.most.store(0, Ordering::Relaxed);
    let again = store.upload(&["--resource-limits", "s3-requests=1"]);
    assert_eq!(asked(&again, "PUT"), 1, "{again:?}");
    assert_eq!(store.state.most.load(Ordering::Relaxed), 1);
}

/// The same with directories and their markers.
#[test]
fn another_machine_asks_about_no_directory() {
    let store = Store::new();
    for i in 0..1200 {
        let directory = store.path(&format!("tree/{}", i % 3));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{i:05}")), format!("line {i}\n")).unwrap();
    }
    let upload = ["tree", "--to", "s3://bucket", "--into", "backup"];
    store.setup_copy(&upload);
    store.wait(10);
    store.setup_copy(&DOWNLOAD);
    store.forget();
    only_lists(&store.cp(&upload));
    store.forget();
    std::fs::create_dir(store.path("out/private")).unwrap();
    std::fs::write(store.path("out/private/file"), "mine").unwrap();
    let again = store.download();
    assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (1, 0));
    // What is in the directory, its first page, and one page for each below.
    assert!(asked(&again, "LIST") <= 5, "{again:?}");
    let log = store.state.log.lock().unwrap().join("\n");
    assert!(!log.contains("private"), "{log}");
}

/// A symlink is stored as its target, with the kind in its metadata: a file
/// with the same contents is not it.
#[test]
fn a_file_that_could_be_a_symlinks_target_is_asked_about() {
    let store = Store::new();
    store.files(20);
    std::fs::create_dir(store.path("out")).unwrap();
    let targets = ["00001", "two\nlines"];
    for (i, target) in targets.iter().enumerate() {
        std::os::unix::fs::symlink(target, store.path(&format!("tree/link{i}"))).unwrap();
        std::fs::write(store.path(&format!("out/link{i}")), target).unwrap();
    }
    store.upload(&[]);
    std::fs::remove_dir_all(store.path("cache")).unwrap();
    store.download();
    for (i, target) in targets.iter().enumerate() {
        let link = std::fs::read_link(store.path(&format!("out/link{i}"))).unwrap();
        assert_eq!(link.to_str(), Some(*target));
    }
}

/// Bytes that match can still be another kind of object than the one uploaded.
#[test]
fn an_object_of_another_kind_with_the_same_bytes_is_asked_about() {
    let store = uploaded(20);
    store.edit("backup/tree/00003", |object| {
        object.modified += 1;
        object.metadata.insert("syq-kind".into(), "symlink".into());
    });
    set_time(&store.path("tree/00003"), 1_600_000_000);
    assert_eq!(asked(&store.upload(&[]), "PUT"), 1);
    assert_eq!(store.stored("backup/tree/00003", "syq-kind"), "file");
    // The other way around.
    let path = store.path("tree/00004");
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("contents 4", &path).unwrap();
    store.upload(&[]);
    store.edit("backup/tree/00004", |object| {
        object.modified += 1;
        object.metadata.insert("syq-kind".into(), "file".into());
    });
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "contents 4").unwrap();
    assert_eq!(asked(&store.upload(&[]), "PUT"), 0);
}

/// The listing that looks for new files comes after the one that finds the
/// unchanged ones, and knows better.
#[test]
fn a_changed_file_is_uploaded_when_its_object_has_gone_or_changed() {
    let gone: Change = |_, objects| objects.clear();
    let changed: Change = |_, objects| {
        for object in objects.values_mut() {
            object.bytes[0] = b'X';
            object.metadata.remove("syq-blake3");
        }
    };
    for then in [gone, changed] {
        let store = uploaded(100);
        store.wait(60);
        store.upload(&TIMES);
        // The first in the order of keys, which the second listing starts with.
        set_time(&store.path("tree/00000"), 1_600_000_000);
        for i in 0..70 {
            std::fs::write(store.path(&format!("tree/new{i:02}")), "new").unwrap();
        }
        *store.state.then.lock().unwrap() = Some(then);
        let again = store.upload(&[]);
        assert_eq!(asked(&again, "PUT"), 71, "{again:?}");
    }
}

/// A tool can change a file and set its old time again.
#[test]
fn a_changed_size_is_noticed_at_an_unchanged_time() {
    for option in [&[][..], &["--compare", "size"], &TIMES] {
        let store = uploaded(20);
        store.wait(60);
        store.upload(option);
        store.download();
        let (source, copy) = (store.path("tree/00003"), store.path("out/00004"));
        std::fs::write(&source, "longer contents than before").unwrap();
        set_time(&source, 1_700_000_003);
        assert_eq!(asked(&store.upload(option), "PUT"), 1, "{option:?}");
        std::fs::write(&copy, "longer contents than before").unwrap();
        set_time(&copy, 1_700_000_004);
        let args = [
            "--from",
            "s3://bucket",
            "--src-dir",
            "backup/tree",
            "--as",
            "out",
        ];
        store.cp(&[&args[..], option].concat());
        assert_eq!(std::fs::read(&copy).unwrap(), b"contents 4", "{option:?}");
    }
}

/// A directory marker uses the same one byte of buffer allowance as an empty file.
#[test]
fn an_upload_budgets_the_marker_instead_of_the_local_directory() {
    let store = Store::new();
    store.files(0);
    let file = |i| std::fs::File::create(store.path(&format!("tree/{i}"))).unwrap();
    // The marker and 256 sparse files fit the 256 MiB budget exactly.
    for i in 0..255 {
        file(i).set_len(1 << 20).unwrap();
    }
    let last = file(255);
    last.set_len((1 << 20) - 1).unwrap();
    let args = [
        "tree",
        "--to",
        "s3://bucket",
        "--into",
        "backup",
        "--dry-run",
        "--performance-tuning=s3-objects=257",
    ];
    let counts = store.cp(&args);
    assert_eq!(asked(&counts, "PUT"), 0);

    // With one more byte, the largest file limits the count to 256.
    last.set_len(1 << 20).unwrap();
    let output = store.run(&args);
    assert!(!output.status.success());
    let text = output_text(&output);
    assert!(
        text.contains("exceeds the available small-upload capacity"),
        "{text}"
    );
    // Omit the marker and all 256 MiB are available to the files again.
    let counts = store.cp(&[&args[..], &["--s3-directory-markers", "none"]].concat());
    assert_eq!(asked(&counts, "PUT"), 0);
}

/// A request count or worker count that a copy of these files refuses is
/// refused before pruning, also when none of them has changed.
#[test]
fn an_impossible_worker_count_is_refused_before_pruning() {
    let store = uploaded(20);
    let extra = store.state.objects.lock().unwrap()["backup/tree/00001"].clone();
    let key = "backup/tree/extra".to_owned();
    store.state.objects.lock().unwrap().insert(key, extra);
    let args = ["--srcs-in", "tree", "--to", "s3://bucket", "--into"];
    let prune = ["backup/tree", "--prune-before", "--prune"];
    let workers = ["--performance-tuning", "s3-objects=4097"];
    let output = store.run(&[&args[..], &prune, &workers].concat());
    let text = output_text(&output);
    assert!(
        text.contains("exceeds the available small-upload capacity"),
        "{text}"
    );
    assert!(!store
        .state
        .log
        .lock()
        .unwrap()
        .iter()
        .any(|asked| asked.starts_with("POST")));
}

#[test]
fn a_request_limit_holds_for_the_first_listing_too() {
    let store = uploaded(1000);
    store.state.slow.store(5, Ordering::Relaxed);
    for option in ["--resource-limits", "--performance-tuning"] {
        store.state.most.store(0, Ordering::Relaxed);
        only_lists(&store.upload(&[option, "s3-requests=1"]));
        assert_eq!(store.state.most.load(Ordering::Relaxed), 1, "{option}");
    }
    // Also for one that prunes and knows where to look.
    for i in 0..600 {
        let directory = store.path(&format!("tree/{}", i % 3));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(i.to_string()), "contents").unwrap();
    }
    store.upload(&["--prune", BULK_LIMIT]);
    store.upload(&["--prune"]);
    store.state.most.store(0, Ordering::Relaxed);
    only_lists(&store.upload(&["--prune", "--resource-limits", "s3-requests=1"]));
    assert_eq!(store.state.most.load(Ordering::Relaxed), 1);
}

/// Without a `Date`, nothing tells how old an object is.
#[test]
fn a_service_without_a_clock_is_asked_about_each_file() {
    let store = Store::new();
    store.state.clock.store(i64::MIN, Ordering::Relaxed);
    store.files(20);
    store.upload(&[]);
    for _ in 0..2 {
        assert_eq!(asked(&store.upload(&[]), "HEAD"), 20);
    }
}

/// Matching metadata opens each file, as it does without the records.
#[test]
fn a_download_that_matches_times_reports_a_file_it_cannot_open() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let store = uploaded(20);
    store.wait(10);
    store.download();
    let closed = std::fs::Permissions::from_mode(0o000);
    std::fs::set_permissions(store.path("out/00004"), closed).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--src-dir",
        "backup/tree",
        "--as",
        "out",
    ];
    let output = store.run(&[&args[..], &TIMES].concat());
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
}

/// An upload that also matches times needs the stored one, which can change
/// without the contents.
#[test]
fn an_upload_that_matches_times_notices_a_replaced_time() {
    let store = uploaded(100);
    // The response to an upload does not say when the object was written.
    store.wait(60);
    assert_eq!(asked(&store.upload(&TIMES), "HEAD"), 100);
    only_lists(&store.upload(&TIMES));
    replace_two(&store);
    set_time(&store.path("tree/00003"), 1_600_000_000);
    let again = store.upload(&TIMES);
    assert_eq!(asked(&again, "COPY"), 2, "{again:?}");
    assert_eq!(asked(&again, "PUT"), 1, "{again:?}");
    assert_eq!(store.stored("backup/tree/00003", "syq-mtime"), "1600000000");
    assert_eq!(store.stored("backup/tree/00007", "syq-mtime"), "1700000007");
}

/// An object written again within the second it was read in looks the same in
/// a listing, though its stored time may differ.
#[test]
fn a_stored_time_just_written_is_asked_for_again() {
    let store = uploaded(100);
    store.wait(2);
    for _ in 0..2 {
        assert_eq!(asked(&store.upload(&TIMES), "HEAD"), 100);
    }
    store.edit("backup/tree/00001", |object| {
        object.metadata.insert("syq-mtime".into(), "5".into());
    });
    assert_eq!(asked(&store.upload(&TIMES), "COPY"), 1);
}

#[test]
fn stricter_uploads_still_ask_about_each_object() {
    let store = uploaded(100);
    for option in [
        &["--compare", "hash"][..],
        &["--if-exists", "error-if-different"],
        &["--if-exists", "update-if-older"],
    ] {
        let again = store.upload(option);
        assert_eq!(asked(&again, "HEAD"), 100, "{option:?} {again:?}");
    }
}

#[test]
fn a_damaged_or_missing_cache_costs_only_requests() {
    let store = uploaded(100);
    store.wait(10);
    let directory = store.path("cache/syq/s3-seen");
    let record = || {
        let entry = std::fs::read_dir(&directory).unwrap().next().unwrap();
        entry.unwrap().path()
    };
    let good = std::fs::read(record()).unwrap();
    let mut flipped = good.clone();
    flipped[40] ^= 1;
    for damaged in [&b""[..], &good[..good.len() - 1], &flipped] {
        std::fs::write(record(), damaged).unwrap();
        assert_eq!(asked(&store.upload(&[]), "HEAD"), 100);
        only_lists(&store.upload(&[]));
    }
    std::fs::remove_dir_all(store.path("cache")).unwrap();
    std::fs::write(store.path("cache"), "not a directory").unwrap();
    assert_eq!(asked(&store.upload(&[]), "HEAD"), 100);
}

#[test]
fn an_upload_that_prunes_uses_its_complete_listing() {
    let store = uploaded(100);
    store.wait(10);
    let args = ["--srcs-in", "tree", "--to", "s3://bucket", "--into"];
    let prune = [&args[..], &["backup/tree", "--prune"]].concat();
    // The first run knows nothing of this destination.
    store.cp(&prune);
    only_lists(&store.cp(&prune));
}

#[test]
fn a_rerun_of_a_download_needs_only_the_listing() {
    let store = uploaded(100);
    store.wait(10);
    assert_eq!(asked(&store.download(), "GET"), 100);
    let again = store.download();
    assert_eq!(asked(&again, "GET"), 0, "{again:?}");
    // One asks whether an object has the directory's own name.
    assert_eq!(asked(&again, "HEAD"), 1, "{again:?}");
    assert_eq!(asked(&again, "LIST"), 1, "{again:?}");

    store.wait(5);
    replace_two(&store);
    std::fs::write(store.path("out/00009"), "changed").unwrap();
    let again = store.download();
    assert!(asked(&again, "HEAD") <= 4, "{again:?}");
    assert_eq!(time(&store.path("out/00007")), 1_700_000_007);
    assert_eq!(time(&store.path("out/00008")), 6);
    assert_eq!(std::fs::read(store.path("out/00008")).unwrap()[0], b'X');
    let restored = std::fs::read_to_string(store.path("out/00009")).unwrap();
    assert_eq!(restored, "contents 9");
}

/// A repeated download of a name lists it before knowing that it is still a
/// directory's.
#[test]
fn a_directory_that_became_an_object_is_downloaded_as_one() {
    let store = uploaded(20);
    store.wait(10);
    let args = ["--from", "s3://bucket", "backup/tree", "--into", "copies"];
    assert_eq!(asked(&store.cp(&args), "GET"), 20);
    store.state.slow.store(100, Ordering::Relaxed);
    store.state.most.store(0, Ordering::Relaxed);
    let again = store.cp(&args);
    assert_eq!((asked(&again, "HEAD"), asked(&again, "LIST")), (1, 1));
    assert_eq!(store.state.most.load(Ordering::Relaxed), 2, "at once");
    let mut objects = store.state.objects.lock().unwrap();
    let mut object = objects["backup/tree/00001"].clone();
    objects.clear();
    object.metadata.clear();
    objects.insert("backup/tree".into(), object);
    drop(objects);
    std::fs::remove_dir_all(store.path("copies")).unwrap();
    store.cp(&args);
    let copied = std::fs::read(store.path("copies/tree")).unwrap();
    assert_eq!(copied, b"contents 1");
}

/// Nothing lists objects named one by one, so nothing would use a record.
#[test]
fn objects_named_one_by_one_leave_no_records() {
    let store = uploaded(20);
    store.wait(10);
    std::fs::remove_dir_all(store.path("cache")).unwrap();
    let names: Vec<_> = (0..20).map(|i| format!("backup/tree/{i:05}")).collect();
    let names = names.iter().map(String::as_str);
    let mut args = vec!["--from", "s3://bucket"];
    args.extend(names.chain(["--into", "copies"]));
    assert_eq!(asked(&store.cp(&args), "LIST"), 0);
    assert!(!store.path("cache/syq/s3-seen").exists());
}

/// A batch larger than the queue of source lookups. The first page of a
/// directory still belongs to that name as finished files make room.
#[test]
fn named_downloads_keep_directories_among_the_files() {
    let store = Store::new();
    let names: Vec<_> = (0..100).map(|i| format!("backup/{i}")).collect();
    // At four requests only eight lookups fit at once. The tenth name
    // can start only when a completed file has made room for it.
    *store.state.held.lock().unwrap() = Some(Arc::new(|state, request, _| {
        request != "HEAD backup/0"
            || state
                .log
                .lock()
                .unwrap()
                .iter()
                .any(|entry| entry == "HEAD backup/9")
    }));
    let key = |i: usize| {
        let name = &names[i];
        if i.is_multiple_of(30) {
            format!("{name}/note")
        } else {
            name.clone()
        }
    };
    {
        let mut objects = store.state.objects.lock().unwrap();
        for i in 0..names.len() {
            let object = Stored {
                bytes: i.to_string().into_bytes(),
                modified: START,
                parts: false,
                metadata: BTreeMap::new(),
            };
            objects.insert(key(i), object);
        }
    }
    let mut args = vec!["--from", "s3://bucket"];
    args.extend(names.iter().map(String::as_str));
    args.extend(["--into", "copies", "--performance-tuning", "s3-requests=4"]);
    let counts = store.cp(&args);
    assert_eq!(asked(&counts, "GET"), names.len());
    for i in 0..names.len() {
        let path = key(i);
        let path = store
            .path("copies")
            .join(path.strip_prefix("backup/").unwrap());
        assert_eq!(std::fs::read_to_string(path).unwrap(), i.to_string());
    }
}

/// The directories an earlier download created show where to list, all at
/// once. What has changed since is found all the same.
#[test]
fn a_rerun_of_a_download_lists_its_directories_at_once() {
    let mut store = Store::new();
    store.ordered = "0";
    for (directory, count) in [("a", 700), ("b", 700), ("c/deep", 10)] {
        let directory = store.path("tree").join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        for i in 0..count {
            std::fs::write(directory.join(format!("{i:05}")), "contents").unwrap();
        }
    }
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    store.setup_copy(&DOWNLOAD);
    store.state.slow.store(400, Ordering::Relaxed);
    store.state.most.store(0, Ordering::Relaxed);
    let again = store.download();
    assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (1, 0));
    // The directory's own page and one for each below it, beside the HEAD.
    assert_eq!(asked(&again, "LIST"), 4, "{again:?}");
    assert_eq!(store.state.most.load(Ordering::Relaxed), 5);
    // Fewer at once if the user asks for that, and nothing about what is only
    // here.
    std::fs::create_dir(store.path("out/private")).unwrap();
    std::fs::write(store.path("out/private/file"), "mine").unwrap();
    store.state.most.store(0, Ordering::Relaxed);
    store.state.slow.store(50, Ordering::Relaxed);
    let kept = || {
        use std::os::unix::fs::MetadataExt as _;
        let entry = std::fs::read_dir(store.path("cache/syq/s3-seen")).unwrap();
        let files = entry.map(|entry| {
            let file = entry.unwrap().metadata().unwrap();
            (file.ino(), file.mtime(), file.mtime_nsec())
        });
        files.collect::<Vec<_>>()
    };
    let before = kept();
    for limit in [2, 4] {
        let limits = format!("s3-requests={limit}");
        let limited = [&DOWNLOAD[..], &["--resource-limits", &limits]].concat();
        assert_eq!(asked(&store.cp(&limited), "GET"), 0);
        let most = store.state.most.swap(0, Ordering::Relaxed);
        assert!(most <= limit, "{most} of {limit}");
        assert_eq!(kept(), before, "nothing new was worth writing");
    }
    store.download();
    let log = store.state.log.lock().unwrap().join("\n");
    assert!(!log.contains("private"), "{log}");
    store.state.slow.store(0, Ordering::Relaxed);
    // A refusal is reported once.
    store.state.unlisted.store(true, Ordering::Relaxed);
    store.state.log.lock().unwrap().clear();
    assert!(!store.run(&DOWNLOAD).status.success());
    let log = std::mem::take(&mut *store.state.log.lock().unwrap());
    let whole = log.iter().filter(|line| *line == "LIST backup/tree/*");
    assert_eq!(whole.count(), 1, "{log:?}");
    store.state.unlisted.store(false, Ordering::Relaxed);
    let mut objects = store.state.objects.lock().unwrap();
    let object = objects["backup/tree/a/00001"].clone();
    objects.insert("backup/tree/new/one".into(), object.clone());
    objects.insert("backup/tree/beside".into(), object);
    objects.retain(|key, _| !key.starts_with("backup/tree/b/"));
    drop(objects);
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "backup/tree",
        "--into",
        "out",
    ];
    let again = store.cp(&[&args[..], &["--prune"]].concat());
    assert_eq!(asked(&again, "GET"), 2, "{again:?}");
    assert!(store.path("out/new/one").exists() && store.path("out/beside").exists());
    assert!(store.path("out/a/00001").exists() && !store.path("out/b/00001").exists());
    // Once there is only one directory, nothing is looked for elsewhere.
    let mut objects = store.state.objects.lock().unwrap();
    objects.retain(|key, _| key.starts_with("backup/tree/a/"));
    drop(objects);
    store.download();
    assert_eq!(asked(&store.download(), "LIST"), 1);
}

/// What is deleted must not depend on an order that is only known from tests. So if the
/// directories are known, they are listed for that, and nothing needs to be listed twice.
#[test]
fn a_rerun_that_prunes_lists_known_directories_once() {
    let store = three_directories();
    store.wait(10);
    let args = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
    let args = [&args[..], &["--into", "out", "--prune"]].concat();
    store.setup_copy(&args);
    for extra in [false, true] {
        let path = store.path("out/extra");
        if extra {
            std::fs::write(&path, "x").unwrap();
        }
        let again = store.cp(&args);
        assert_eq!(asked(&again, "LIST"), 4, "{again:?}");
        assert!(!path.exists());
    }
}

/// Where the order of the names is known, an earlier download also shows where to list a
/// large directory in many parts at once. What has changed since is found all the same.
#[test]
fn a_rerun_of_a_download_asks_for_all_of_a_large_directory_at_once() {
    let store = uploaded(3000);
    store.wait(10);
    store.setup_copy(&DOWNLOAD);
    store.state.slow.store(400, Ordering::Relaxed);
    store.state.most.store(0, Ordering::Relaxed);
    let again = store.download();
    assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (1, 0));
    // Parts of a few hundred each, beside the HEAD.
    assert_eq!(asked(&again, "LIST"), 12, "{again:?}");
    assert_eq!(store.state.most.load(Ordering::Relaxed), 13);
    store.state.slow.store(20, Ordering::Relaxed);
    for limit in [2, 5] {
        store.state.most.store(0, Ordering::Relaxed);
        let limits = format!("s3-requests={limit}");
        let limited = [&DOWNLOAD[..], &["--resource-limits", &limits]].concat();
        assert_eq!(asked(&store.cp(&limited), "GET"), 0);
        let most = store.state.most.load(Ordering::Relaxed);
        assert!(most <= limit, "{most} of {limit}");
    }
    store.state.slow.store(0, Ordering::Relaxed);
    // Many have gone, and many are new, most of them in one place.
    let mut objects = store.state.objects.lock().unwrap();
    let object = objects["backup/tree/00001"].clone();
    objects.retain(|key, _| !("backup/tree/01000".."backup/tree/01500").contains(&&**key));
    for i in 0..1700 {
        objects.insert(format!("backup/tree/02000-{i:04}"), object.clone());
    }
    objects.insert("backup/tree/!first".into(), object.clone());
    objects.insert("backup/tree/~last".into(), object);
    drop(objects);
    let args = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
    let again = store.cp(&[&args[..], &["--into", "out", "--prune"]].concat());
    assert_eq!(asked(&again, "GET"), 1702, "{again:?}");
    let there = |name: &str| store.path("out").join(name).exists();
    assert!(there("!first") && there("~last") && there("02000-1699"));
    assert!(there("00999") && !there("01000") && !there("01499") && there("01500"));
    // That was noted, too.
    assert_eq!(asked(&store.download(), "GET"), 0);
    // A policy can refuse such requests, also where pages are taken whole.
    for service in ["storage.googleapis.com", "a.r2.cloudflarestorage.com"] {
        let known = format!("{}={service}", store.address);
        for refuses in [false, true] {
            store.state.whole_pages.store(refuses, Ordering::Relaxed);
            let mut command = store.command_of("cp", &DOWNLOAD);
            command.env("SYQ_TEST_S3_KNOWN_AS", &known);
            store.state.log.lock().unwrap().clear();
            let output = command.capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            let log = store.state.log.lock().unwrap().join("\n");
            assert!(!log.contains("GET "), "{log}");
            let refused = store.state.too_small.swap(0, Ordering::Relaxed);
            assert_eq!(refused > 0, refuses, "{service}");
        }
    }
}

/// So does a rerun for several names. The first copy reads the first page of
/// each before its turn. That page shows all of `a` and part of `b`, and an
/// ordinary listing goes on from there. The rerun has no use for it.
#[test]
fn a_rerun_for_several_names_lists_their_directories_at_once() {
    let mut store = Store::new();
    store.ordered = "0";
    for tree in ["one", "two"] {
        for directory in ["a", "b"] {
            let directory = store.path("tree").join(tree).join(directory);
            std::fs::create_dir_all(&directory).unwrap();
            for i in 0..700 {
                std::fs::write(directory.join(format!("{i:05}")), "contents").unwrap();
            }
        }
    }
    std::fs::create_dir(store.path("tree/small")).unwrap();
    std::fs::write(store.path("tree/small/file"), "contents").unwrap();
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    for names in [
        &["one", "two", "small"][..],
        &["--src-dirs", "one", "two", "small"],
    ] {
        let from = ["--from", "s3://bucket", "-C", "backup/tree"];
        let args = [&from[..], names, &["--into", "copies"]].concat();
        // The second name's note is written beside the first's.
        store.setup_copy(&args);
        let again = store.cp(&args);
        assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (3, 0));
        // For each large name its own page and one for each directory below it,
        // and for the small one its only page.
        assert_eq!(asked(&again, "LIST"), 7, "{names:?} {again:?}");
        let log = store.state.log.lock().unwrap();
        for part in ["one/a", "one/b", "two/a", "two/b"] {
            let listed = format!("LIST backup/tree/{part}/*");
            assert!(log.contains(&listed), "{listed} {names:?} {log:?}");
        }
        drop(log);
        // The names still to come are looked up while the first is listed, all
        // within the limit that the user sets.
        store.state.slow.store(50, Ordering::Relaxed);
        for limit in [1, 2, 3] {
            store.state.most.store(0, Ordering::Relaxed);
            let limits = format!("s3-requests={limit}");
            store.cp(&[&args[..], &["--resource-limits", &limits]].concat());
            let most = store.state.most.load(Ordering::Relaxed);
            assert!(most <= limit, "{most} of {limit} {names:?}");
        }
        store.state.slow.store(0, Ordering::Relaxed);
    }
}

/// 600 files in three directories.
fn three_directories() -> Store {
    let store = Store::new();
    for i in 0..600 {
        let directory = store.path(&format!("tree/{}", i % 3));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{i:03}")), "contents").unwrap();
    }
    store.upload(&[BULK_LIMIT]);
    store
}

/// A service can refuse to list less than the directory, which a listing
/// without notes would not ask it for.
#[test]
fn a_service_that_lists_only_whole_directories_is_asked_for_that() {
    let mut store = three_directories();
    store.ordered = "0";
    store.wait(10);
    for status in [400, 403] {
        store.state.undivided.store(0, Ordering::Relaxed);
        store.setup_copy(&DOWNLOAD);
        store.state.undivided.store(status, Ordering::Relaxed);
        for _ in 0..2 {
            let again = store.download();
            assert_eq!((asked(&again, "HEAD"), asked(&again, "GET")), (1, 0));
        }
    }
}

/// What a listing showed before it turned out not to hold counts for nothing.
#[test]
fn an_upload_that_prunes_forgets_a_listing_that_did_not_hold() {
    let mut store = three_directories();
    store.ordered = "0";
    store.wait(10);
    store.upload(&["--prune"]);
    only_lists(&store.upload(&["--prune"]));
    // A directory goes after a page has named it, and an object after a page
    // has shown it.
    store.edit("backup/tree/0/000", |object| object.bytes.clear());
    let mut objects = store.state.objects.lock().unwrap();
    let odd = objects["backup/tree/0/003"].clone();
    objects.insert("backup/tree/odd/".into(), odd);
    drop(objects);
    *store.state.then.lock().unwrap() = Some(|listed, objects| match listed {
        "backup/tree/" => drop(objects.remove("backup/tree/odd/")),
        "backup/tree/1/*" => drop(objects.remove("backup/tree/1/001")),
        _ => {}
    });
    let again = store.upload(&["--prune"]);
    assert_eq!(asked(&again, "PUT"), 2, "{again:?}");
}

/// Objects from other tools have no stored time: a download gives them their
/// Last-Modified time.
#[test]
fn a_rerun_recognizes_what_other_tools_uploaded() {
    let store = uploaded(100);
    for object in store.state.objects.lock().unwrap().values_mut() {
        object.metadata.clear();
    }
    store.wait(10);
    store.download();
    assert_eq!(time(&store.path("out/00001")), START);
    let again = store.download();
    assert_eq!(asked(&again, "GET"), 0, "{again:?}");
    assert_eq!(asked(&again, "HEAD"), 1, "{again:?}");
}

/// A condition on the service's time means that time, also where nothing is
/// asked.
#[test]
fn a_rerun_filters_by_the_time_of_the_object() {
    let store = uploaded(100);
    store.wait(10);
    let args = [
        "--from",
        "s3://bucket",
        "--src-dir",
        "backup/tree",
        "--as",
        "out",
    ];
    // The files are from 2023, the objects from 2026.
    let filter = [
        "--where",
        "src.s3_last_modified > timestamp('2025-01-01T00:00:00Z')",
    ];
    let stored = [&args[..], &["--where", "src.mode >= 0"]].concat();
    let args = [&args[..], &filter].concat();
    assert_eq!(asked(&store.cp(&args), "GET"), 100);
    // A condition on what is stored with an object asks for it.
    assert_eq!(asked(&store.cp(&stored), "HEAD"), 101);
    let again = store.cp(&args);
    assert!(asked(&again, "HEAD") <= 1, "{again:?}");
    let said = store.said.lock().unwrap();
    assert!(said.contains("100 matched"), "{said}");
}

/// MinIO answers a request for one key of a directory with its marker, and says
/// that nothing follows.
#[test]
fn a_directory_marker_does_not_hide_the_files_beside_it() {
    let store = Store::new();
    store.files(100);
    let upload = |options: &[&str]| {
        let args = ["tree", "--to", "s3://bucket", "--as", "backup"];
        store.cp(&[&args[..], options].concat())
    };
    assert_eq!(asked(&upload(&[]), "PUT"), 101);
    for i in 0..100 {
        std::fs::write(store.path(&format!("tree/{i:05}")), format!("other {i}")).unwrap();
    }
    let again = upload(&["--only-existing"]);
    assert_eq!(asked(&again, "PUT"), 100, "{again:?}");
}

/// If the marker has expired, but the files have not, MinIO answers it with
/// nothing.
#[test]
fn a_directory_whose_marker_expired_is_not_empty() {
    let store = Store::new();
    store.files(100);
    let args = ["tree", "--to", "s3://bucket"];
    store.cp(&[&args[..], &["--as", "backup"]].concat());
    let marker = store.state.objects.lock().unwrap().remove("backup/");
    assert!(marker.is_some());
    store.state.expired.store(true, Ordering::Relaxed);
    for i in 0..100 {
        std::fs::write(store.path(&format!("tree/{i:05}")), format!("other {i}")).unwrap();
    }
    // Before a copy makes the marker again.
    let refused = store.run(&[&args[..], &["--as-new", "backup"]].concat());
    let text = output_text(&refused);
    assert!(!refused.status.success(), "{text}");
    assert!(text.contains("existence condition failed"), "{text}");
    // Only the marker is new.
    let kept = store.cp(&[&args[..], &["--as", "backup", "--if-exists=keep"]].concat());
    assert_eq!(asked(&kept, "PUT"), 1, "{kept:?}");
    let objects = store.state.objects.lock().unwrap();
    assert_eq!(objects["backup/00003"].bytes, b"contents 3");
}

/// The listings of both sides show which objects are copies of their sources.
#[test]
fn a_rerun_between_buckets_needs_only_the_listings() {
    for (count, divides) in [(20, "0"), (300, "0"), (300, "1"), (2100, "1"), (2100, "0")] {
        let mut store = uploaded(count);
        store.divides = divides;
        let copy = |options: &[&str]| {
            let args = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
            let into = ["--to", "s3://bucket", "--into", "copy"];
            store.cp(&[&args[..], &into, options].concat())
        };
        store.wait(10);
        let first = copy(&[BULK_LIMIT]);
        assert_eq!(
            (asked(&first, "HEAD"), asked(&first, "COPY")),
            (1 + count, count)
        );
        let case = format!("{count} {divides}");
        let again = copy(&[]);
        // One is about the name of the source.
        assert_eq!(asked(&again, "HEAD"), 1, "{case} {again:?}");
        assert_eq!(asked(&again, "COPY"), 0, "{case} {again:?}");
        assert!(
            asked(&again, "LIST") <= 2 + 2 * count.div_ceil(200),
            "{case} {again:?}"
        );
        only_said(&store, count);
        for option in [&["--compare", "size"][..], &["--prune"]] {
            let again = copy(option);
            assert_eq!(asked(&again, "HEAD"), 1, "{case} {option:?} {again:?}");
        }
        // One that changed on either side, and one whose source was written
        // again with the same contents.
        store.wait(10);
        let now = store.state.clock.load(Ordering::Relaxed);
        let change = |object: &mut Stored| {
            object.bytes[0] = b'X';
            object.modified = now;
            object.metadata.remove("syq-blake3");
            object.metadata.insert("syq-mtime".into(), "7".into());
        };
        store.edit("backup/tree/00003", change);
        store.edit("copy/00004", change);
        store.edit("backup/tree/00005", |object| object.modified = now);
        let again = copy(&[]);
        assert_eq!(asked(&again, "COPY"), 2, "{case} {again:?}");
        assert!(asked(&again, "HEAD") <= 1 + 3 * 2, "{case} {again:?}");
        // What needs more than equal contents asks about each object.
        for option in [
            &["--copy-metadata", "content-type"][..],
            &["--compare", "hash"],
        ] {
            let again = copy(option);
            assert!(asked(&again, "HEAD") >= 2 * count, "{case} {again:?}");
        }
    }
}

/// As if `count` objects had been uploaded, and those in `copied` copied since.
fn copied(count: usize, copied: std::ops::Range<usize>) -> Store {
    let store = Store::new();
    let mut objects = store.state.objects.lock().unwrap();
    for i in 0..count {
        let object = |modified| Stored {
            bytes: format!("contents {i}").into(),
            modified,
            parts: false,
            metadata: BTreeMap::new(),
        };
        objects.insert(format!("backup/tree/{i:05}"), object(START));
        if copied.contains(&i) {
            objects.insert(format!("copy/{i:05}"), object(START + 10));
        }
    }
    drop(objects);
    store.wait(20);
    store
}

/// A copy between buckets that goes by what exists asks about no object that this
/// settles.
#[test]
fn what_exists_between_buckets_needs_only_the_listings() {
    for (count, divides) in [(20, "0"), (300, "0"), (300, "1"), (1100, "1"), (1100, "0")] {
        // Nothing is there, or all, or three in four. The last ones are missing,
        // since this service counts keys to find the next page.
        for there in [0, count, count - count / 4] {
            let mut store = copied(count, 0..there);
            store.divides = divides;
            let copy = |options: &[&str]| {
                let args = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
                let into = ["--to", "s3://bucket", "--into", "copy"];
                let counts = store.cp(&[&args[..], &into, options].concat());
                let sent = (asked(&counts, "HEAD"), asked(&counts, "COPY"));
                let most = 4 + 2 * count.div_ceil(200);
                assert!(asked(&counts, "LIST") <= most, "{counts:?}");
                sent
            };
            let case = format!("{there} of {count} {divides}");
            // One is about the name of the source.
            for _ in 0..2 {
                assert_eq!(copy(&["--only-existing"]), (1, 0), "{case}");
            }
            if there == 0 {
                continue;
            }
            // All that is there is kept, whatever became of its source.
            store.edit("backup/tree/00003", |object| object.bytes[0] = b'X');
            // New objects are asked about, since not every service refuses to
            // replace one that another client has written meanwhile.
            let new = count - there;
            assert_eq!(copy(&["--if-exists=keep"]), (1 + 2 * new, new), "{case}");
            assert_eq!(copy(&["--if-exists=keep"]), (1, 0), "{case}");
        }
    }
}

/// What is there can come behind far more that is not.
#[test]
fn what_exists_is_found_behind_many_missing_objects() {
    let store = copied(2300, 2200..2300);
    let counts = store.between(&["--srcs-in", "backup/tree", "--only-existing"]);
    assert_eq!(asked(&counts, "HEAD"), 1, "{counts:?}");
}

/// A source can sort before the one that was named before it, of which few
/// objects were planned when the copy began to list the destination.
#[test]
fn the_order_in_which_sources_are_named_does_not_matter() {
    let mut store = Store::new();
    store.divides = "1";
    for (directory, count) in [("large", 300), ("small", 10)] {
        let directory = store.path(&format!("tree/{directory}"));
        std::fs::create_dir_all(&directory).unwrap();
        for i in 0..count {
            std::fs::write(directory.join(format!("{i:05}")), format!("line {i}")).unwrap();
        }
    }
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    let names = ["backup/tree/small", "backup/tree/large"];
    store.between(&[&names[..], &[BULK_LIMIT]].concat());
    for policy in ["--if-exists=keep", "--only-existing"] {
        let counts = store.between(&[&names[..], &[policy]].concat());
        // One about each name.
        assert_eq!(asked(&counts, "HEAD"), 2, "{policy} {counts:?}");
        assert_eq!(asked(&counts, "COPY"), 0, "{policy} {counts:?}");
    }
}

/// Where listings would take longer than the requests that they spare, or are
/// refused, a copy that goes by what exists soon does without.
#[test]
fn what_exists_among_many_others_is_asked_about() {
    for (count, divides) in [(20, "0"), (20, "1"), (100, "0"), (100, "1"), (1000, "0")] {
        for refused in [false, true] {
            // Many requests are not needed to see that it takes few listings.
            if refused && count == 1000 {
                continue;
            }
            let mut store = copied(count, 0..0);
            store.divides = divides;
            let mut objects = store.state.objects.lock().unwrap();
            let other = objects["backup/tree/00001"].clone();
            for i in 0..30_000 {
                objects.insert(format!("copy/{i:05}/other"), other.clone());
            }
            drop(objects);
            if refused {
                *store.state.only.lock().unwrap() = Some("backup/tree/");
            }
            for policy in ["--if-exists=keep", "--only-existing"] {
                if count == 1000 && policy == "--only-existing" {
                    continue;
                }
                store.forget();
                let counts = store.between(&["--srcs-in", "backup/tree", policy, "--dry-run"]);
                let case = format!("{count} {divides} {refused} {policy} {counts:?}");
                // A look at the destination, and what lists the source. In a
                // documented order, three pages at the destination.
                let most = if divides == "1" { 6 } else { 4 };
                assert!(asked(&counts, "LIST") <= most, "{case}");
                assert!(asked(&counts, "HEAD") <= 1 + 2 * count, "{case}");
                let new = if policy == "--only-existing" {
                    0
                } else {
                    count
                };
                let said = store.said.lock().unwrap();
                let would = said.split_once("Would copy ").map_or("0", |(_, rest)| rest);
                let would = would.split(' ').next().unwrap().replace(',', "");
                assert_eq!(would.parse(), Ok(new), "{case} {said}");
            }
        }
    }
}

/// The same without anything remembered, and for few objects.
#[test]
fn a_first_rerun_between_buckets_needs_only_the_listings() {
    for (count, divides) in [
        (8, "0"),
        (20, "0"),
        (40, "0"),
        (41, "0"),
        (63, "0"),
        (63, "1"),
        (100, "0"),
    ] {
        let mut store = uploaded(count);
        store.divides = divides;
        store.wait(10);
        store.between(&["--srcs-in", "backup/tree"]);
        for remembers in [true, false] {
            if !remembers {
                store.forget();
            }
            let again = store.between(&["--srcs-in", "backup/tree"]);
            let case = format!("{count} {divides} {remembers} {again:?}");
            assert_eq!(
                (asked(&again, "HEAD"), asked(&again, "COPY")),
                (1, 0),
                "{case}"
            );
        }
    }
}

/// The directories of the source tell where the copies are.
#[test]
fn a_first_rerun_between_buckets_lists_both_by_directory() {
    let mut store = Store::new();
    store.ordered = "0";
    for i in 0..1200 {
        let directory = store.path(&format!("tree/{}", i % 3));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{i:05}")), format!("line {i}\n")).unwrap();
    }
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    store.between(&["--srcs-in", "backup/tree", BULK_LIMIT]);
    store.forget();
    let again = store.between(&["--srcs-in", "backup/tree"]);
    assert_eq!((asked(&again, "HEAD"), asked(&again, "COPY")), (1, 0));
    // The first page of all and what is in there, for both, and one page for
    // each directory.
    assert!(asked(&again, "LIST") <= 10, "{again:?}");
    let log = store.state.log.lock().unwrap().join("\n");
    for side in ["backup/tree", "copy"] {
        for i in 0..3 {
            assert!(log.contains(&format!("{side}/{i}/")), "{log}");
        }
    }
}

/// The names of a source's directories are nobody's business but its own and
/// that of the places they are copied to.
#[test]
fn another_destination_is_not_asked_about_names_it_does_not_get() {
    let mut store = Store::new();
    store.ordered = "0";
    for i in 0..600 {
        let directory = ["public/a", "public/b", "secret"][i % 3];
        let directory = store.path("tree").join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{i:05}")), format!("line {i}\n")).unwrap();
    }
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    let from = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
    let copy = |into, options: &[&str]| {
        let into = ["--to", "s3://bucket", "--into", into];
        let counts = store.cp(&[&from[..], &into, options].concat());
        (counts, store.state.log.lock().unwrap().join("\n"))
    };
    copy("copy", &[BULK_LIMIT]);
    // The second copy to one place finds its directories at once.
    let (again, log) = copy("copy", &[]);
    assert_eq!((asked(&again, "HEAD"), asked(&again, "COPY")), (1, 0));
    assert!(log.contains("copy/secret/"), "{log}");
    for _ in 0..2 {
        let (_, log) = copy("other", &["--ignore", "secret/"]);
        assert!(!log.contains("other/secret"), "{log}");
    }
    // Nor is one where nothing came to be.
    let into = ["--to", "s3://bucket", "--into-existing", "fourth"];
    let refused = store.run(&[&from[..], &into].concat());
    assert!(!refused.status.success());
    let (_, log) = copy("fourth", &["--ignore", "secret/"]);
    assert!(!log.contains("fourth/secret"), "{log}");
    // Or a directory with nothing in it that would be copied.
    let mut objects = store.state.objects.lock().unwrap();
    for i in (2..600).step_by(3) {
        objects.remove(&format!("backup/tree/secret/{i:05}"));
    }
    let marker = Stored {
        bytes: Vec::new(),
        ..objects["backup/tree/public/a/00000"].clone()
    };
    objects.insert("backup/tree/secret/".into(), marker);
    drop(objects);
    for _ in 0..2 {
        let (_, log) = copy("fifth", &["--s3-directory-markers", "none"]);
        assert!(!log.contains("fifth/secret"), "{log}");
    }
    let removed = store
        .state
        .objects
        .lock()
        .unwrap()
        .remove("backup/tree/secret/");
    assert!(removed.is_some());
    for _ in 0..2 {
        let (_, log) = copy("third", &[]);
        assert!(!log.contains("third/secret"), "{log}");
    }
}

/// A page of each side shows a few objects, however many directories they are
/// in, and a look at a large destination that has none of them.
#[test]
fn a_few_objects_in_directories_take_a_page_of_each_side() {
    let store = Store::new();
    for i in 0..60 {
        let directory = store.path(&format!("tree/{}", i % 12));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{i:05}")), format!("line {i}\n")).unwrap();
    }
    store.upload(&[]);
    store.wait(10);
    let copy = || store.between(&["--srcs-in", "backup/tree"]);
    copy();
    let again = [copy(), copy()];
    for counts in &again {
        let sent = (
            asked(counts, "HEAD"),
            asked(counts, "LIST"),
            asked(counts, "COPY"),
        );
        assert_eq!(sent, (1, 2, 0), "{again:?}");
    }
    // Much else that comes after them is listed once, up to a limit.
    let mut objects = store.state.objects.lock().unwrap();
    let other = objects["backup/tree/0/00000"].clone();
    for i in 0..30_000 {
        objects.insert(format!("copy/~{:02}/{i:05}", i % 40), other.clone());
    }
    drop(objects);
    copy();
    let again = copy();
    assert_eq!((asked(&again, "HEAD"), asked(&again, "COPY")), (1, 0));
    // It has 31 pages. Some requests are on their way when the limit is reached.
    assert!(asked(&again, "LIST") <= 24, "{again:?}");
    // And what comes before them hides them.
    let mut objects = store.state.objects.lock().unwrap();
    objects.retain(|key, _| !key.starts_with("copy/"));
    let other = objects["backup/tree/0/00000"].clone();
    for i in 0..30_000 {
        objects.insert(format!("copy/!{:02}/{i:05}", i % 40), other.clone());
    }
    drop(objects);
    for forget in [true, false] {
        if forget {
            store.forget();
        }
        let counts = copy();
        assert!(asked(&counts, "LIST") <= 20, "{counts:?}");
    }
}

/// Objects named one by one can be many more than those that a directory
/// beside them lists.
#[test]
fn a_rerun_between_buckets_of_a_few_listed_objects_ends() {
    let store = uploaded(75);
    store.wait(10);
    let mut objects = store.state.objects.lock().unwrap();
    for i in 0..5 {
        let object = objects[&format!("backup/tree/{i:05}")].clone();
        objects.insert(format!("backup/few/{i}"), object);
    }
    drop(objects);
    let names: Vec<_> = (5..75).map(|i| format!("backup/tree/{i:05}")).collect();
    let sources = ["backup/few"]
        .into_iter()
        .chain(names.iter().map(String::as_str));
    let sources: Vec<_> = sources.collect();
    let first = store.between(&sources);
    assert_eq!(asked(&first, "COPY"), 75);
    for _ in 0..2 {
        assert_eq!(asked(&store.between(&sources), "COPY"), 0);
    }
}

/// What is in the way of new objects is not listed for them.
#[test]
fn new_objects_do_not_wait_for_a_listing_of_many_others() {
    let store = uploaded(100);
    store.wait(10);
    let mut objects = store.state.objects.lock().unwrap();
    let other = objects["backup/tree/00001"].clone();
    for i in 0..30_000 {
        objects.insert(format!("copy/other{i:05}"), other.clone());
    }
    drop(objects);
    let first = store.between(&["--srcs-in", "backup/tree"]);
    assert_eq!(asked(&first, "COPY"), 100);
    // All of them would take 30. How many it takes to notice depends on how
    // busy the machine is.
    assert!(asked(&first, "LIST") <= 15, "{first:?}");
}

/// Nor does the listing of the source share its requests with that for long.
#[test]
fn a_far_larger_destination_is_not_listed_while_the_source_is() {
    let store = Store::new();
    for i in 0..300 {
        let directory = store.path(&format!("tree/{i:03}"));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{i:05}")), format!("line {i}\n")).unwrap();
    }
    store.upload(&[BULK_LIMIT]);
    store.wait(10);
    let mut objects = store.state.objects.lock().unwrap();
    let other = objects["backup/tree/000/00000"].clone();
    for i in 0..80_000 {
        objects.insert(format!("copy/other{i:05}"), other.clone());
    }
    drop(objects);
    store.state.slow.store(10, Ordering::Relaxed);
    let names: Vec<_> = (0..300).map(|i| format!("backup/tree/{i:03}")).collect();
    let mut sources = vec!["--resource-limits", "s3-requests=4"];
    sources.extend(names.iter().map(String::as_str));
    let first = store.between(&sources);
    assert_eq!(asked(&first, "COPY"), 300);
    let log = store.state.log.lock().unwrap();
    let pages = log.iter().filter(|line| line.starts_with("LIST copy/"));
    let pages = pages.count();
    // All of it would take more than 80. How many it takes to notice depends on
    // how busy the machine is.
    assert!(pages <= 45, "{pages}");
}

/// Small objects that a tool uploaded in parts are asked about, and do not end
/// the comparison of the others.
#[test]
fn objects_uploaded_in_parts_are_the_only_ones_asked_about() {
    let store = Store::new();
    std::fs::create_dir(store.path("tree")).unwrap();
    for i in 0..300 {
        std::fs::write(store.path(&format!("tree/{i:05}")), format!("line {i}\n")).unwrap();
    }
    store.upload(&[BULK_LIMIT]);
    store.forget();
    for i in 0..300 {
        set_time(&store.path(&format!("tree/{i:05}")), 1_500_000_000);
        store.edit(&format!("backup/tree/{i:05}"), |object| {
            object.parts = i < 20
        });
    }
    let again = store.upload(&[]);
    assert_eq!(
        (asked(&again, "HEAD"), asked(&again, "PUT")),
        (20, 0),
        "{again:?}"
    );
    // The copies that a service makes of them have other ETags. A question
    // about each side then finds the same hash, stored by syq.
    store.wait(10);
    store.between(&["--srcs-in", "backup/tree", BULK_LIMIT]);
    for _ in 0..2 {
        let again = store.between(&["--srcs-in", "backup/tree"]);
        let counts = (asked(&again, "HEAD"), asked(&again, "COPY"));
        assert_eq!(counts, (1 + 2 * 20, 0), "{again:?}");
    }
}

fn only_said(store: &Store, matched: usize) {
    let said = store.said.lock().unwrap().replace(',', "");
    assert!(said.contains(&format!("{matched} matched")), "{said}");
}

/// Whoever may no longer read an object learns that once there is something
/// new to read, however long ago the last copy was. Until then the copy is as
/// it should be.
#[test]
fn a_changed_source_that_cannot_be_read_is_an_error() {
    const KEY: &str = "backup/tree/00003";
    for remembers in [true, false] {
        let store = uploaded(20);
        let copy = |options: &[&str]| {
            let from = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
            let into = ["--to", "s3://bucket", "--into", "copy"];
            if !remembers {
                store.forget();
            }
            store.run(&[&from[..], &into, options].concat())
        };
        store.wait(10);
        assert!(copy(&[]).status.success());
        assert!(copy(&[]).status.success());
        store.wait(300 * 86_400);
        *store.state.unreadable.lock().unwrap() = Some(KEY);
        assert!(copy(&[]).status.success());
        // Then someone else changes it, or only writes the same again.
        let now = store.state.clock.load(Ordering::Relaxed);
        for contents in ["contents 3", "CONTENTS 3"] {
            store.edit(KEY, |object| {
                object.bytes = contents.into();
                object.modified = now;
            });
            store.wait(300 * 86_400);
            for options in [&[][..], &["--prune"]] {
                let output = copy(options);
                let said = output_text(&output);
                assert_eq!(output.status.code(), Some(23), "{contents} {said}");
                assert!(said.contains("00003"), "{said}");
                assert_eq!(
                    store.state.objects.lock().unwrap()["copy/00003"].bytes,
                    b"contents 3"
                );
            }
        }
    }
}

/// An object is not written over because a page left it out that may not have
/// been the last.
#[test]
fn only_a_whole_listing_shows_that_a_copy_between_buckets_is_missing() {
    for (count, remembers, empty) in [
        (20, true, true),
        (20, true, false),
        (20, false, true),
        (60, true, true),
        (60, true, false),
        (60, false, true),
    ] {
        let store = uploaded(count);
        store.wait(10);
        let args = ["--srcs-in", "backup/tree"];
        store.between(&args);
        store.between(&args);
        store.edit("copy/00003", |object| {
            object.metadata.insert("note".into(), "mine".into());
        });
        *store.state.unlisted_key.lock().unwrap() = Some("copy/00003");
        let doubt = match empty {
            true => &store.state.empty_token,
            false => &store.state.undecided,
        };
        // Without IsTruncated, the listing of the source is refused too, and
        // nothing is copied.
        doubt.store(true, Ordering::Relaxed);
        if !remembers {
            store.forget();
        }
        let from = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
        let into = ["--to", "s3://bucket", "--into", "copy"];
        let output = store.run(&[&from[..], &into].concat());
        let case = format!("{count} {remembers} {empty} {}", output_text(&output));
        assert_eq!(output.status.success(), empty, "{case}");
        assert_eq!(store.stored("copy/00003", "note"), "mine", "{case}");
    }
}

/// A source that became another kind of object since is told by its time.
#[test]
fn a_copy_between_buckets_older_than_its_source_is_asked_about() {
    let store = uploaded(20);
    let args = ["--from", "s3://bucket", "--srcs-in", "backup/tree"];
    let into = ["--to", "s3://bucket", "--into", "copy"];
    let args = [&args[..], &into].concat();
    store.wait(10);
    store.cp(&args);
    store.wait(10);
    let now = store.state.clock.load(Ordering::Relaxed);
    store.edit("backup/tree/00003", |object| {
        object.modified = now;
        object.metadata.insert("syq-kind".into(), "symlink".into());
    });
    assert_eq!(asked(&store.cp(&args), "COPY"), 1);
    assert_eq!(store.stored("copy/00003", "syq-kind"), "symlink");
}

/// Tigris answers like this now and then, above all while it has much to do. Other services do
/// with other codes.
#[test]
fn a_request_that_the_service_gave_up_on_is_sent_again() {
    for code in ["RequestCanceled", "RequestTimeout"] {
        let store = Store::new();
        for name in ["a", "sub/b", "sub/c"] {
            store.put(&format!("tree/{name}"), name.as_bytes(), &[]);
        }
        *store.state.refuses.lock().unwrap() = Some((408, code));
        store.state.refuses_once.store(true, Ordering::Relaxed);
        let from = ["--from", "s3://bucket", "tree"];
        let to = ["--to", "s3://bucket", "--as", "copy"];
        for args in [
            [&from[..], &["--as", "down"]].concat(),
            [&["down"][..], &to].concat(),
            [&["down"][..], &to].concat(),
        ] {
            store.state.log.lock().unwrap().clear();
            let output = store.run(&args);
            let text = output_text(&output);
            assert!(output.status.success(), "{code} {args:?}: {text}");
        }
        for name in ["a", "sub/b", "sub/c"] {
            let copied = std::fs::read(store.path(&format!("down/{name}"))).unwrap();
            assert_eq!(copied, name.as_bytes());
        }
        // Not if the user wants no retries.
        store.state.log.lock().unwrap().clear();
        let once = [&from[..], &["--as", "other", "--s3-retries", "0"]].concat();
        assert!(!store.run(&once).status.success());
        let mut log = store.log();
        log.sort();
        assert!(
            log.windows(2).all(|two| two[0] != two[1]),
            "{code}: {log:?}"
        );
        store.state.log.lock().unwrap().clear();
        let find = ["--on", "s3://bucket", "tree"];
        let output = store.command_of("find", &find).capture_output().unwrap();
        let text = output_text(&output);
        assert!(
            output.status.success() && text.contains("sub/c"),
            "{code}: {text}"
        );
    }
}
