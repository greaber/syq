//! Buckets named by prefix, and copies between two storage services. Each
//! service is its own fixture, on its own port, which refuses requests signed
//! with any access key but its own.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

#[derive(Clone, Debug)]
struct Stored {
    body: Vec<u8>,
    /// User metadata and content headers, by lowercase name.
    headers: BTreeMap<String, String>,
    etag: String,
    last_modified: &'static str,
}

struct Upload {
    bucket: String,
    key: String,
    headers: BTreeMap<String, String>,
    parts: BTreeMap<u32, Vec<u8>>,
    /// The SHA-256 checksum each part was sent with, if it was.
    checksums: BTreeMap<u32, String>,
    /// The ETag of the object that was there, if any was.
    began_with: Option<String>,
}

#[derive(Default)]
struct State {
    objects: BTreeMap<(String, String), Stored>,
    uploads: BTreeMap<String, Upload>,
    next_upload: u64,
    /// Each request: method, key and query names, and notable headers.
    log: Vec<Request>,
    /// Prefixes in the bucket `backup` that were listed to the end.
    listed: Vec<String>,
    /// Pages that [`Faults::fail_listing_from`] refused.
    refused_pages: usize,
    /// The number of each UploadPart whose body has begun to arrive.
    arriving: Vec<u32>,
    aborted: Vec<String>,
    /// The bodies of CompleteMultipartUpload requests.
    completions: Vec<String>,
    /// The answers to those that were carried out, by upload ID. Google repeats them.
    completed: BTreeMap<String, (Vec<(String, String)>, String)>,
    /// Those that AWS completes no more, after a conflict.
    spoiled: BTreeSet<String>,
    /// When the first of them arrived, the keys for which one was refused, and when
    /// each was accepted.
    first_completion: Option<std::time::Instant>,
    refused_completions: BTreeSet<String>,
    accepted_completions: BTreeMap<String, std::time::Instant>,
    /// Requests signed with another access key.
    foreign: Vec<String>,
}

#[derive(Clone, Debug)]
struct Request {
    method: String,
    bucket: String,
    key: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
}

impl Request {
    fn reads_object(&self) -> bool {
        // The SDK names the operation in the query.
        let mut query = self.query.keys();
        let object = query.all(|name| matches!(name.as_str(), "x-id" | "versionId"));
        self.method == "GET" && !self.key.is_empty() && object
    }
    fn writes(&self) -> bool {
        matches!(self.method.as_str(), "PUT" | "POST" | "DELETE")
    }
    fn copy_source(&self) -> Option<&String> {
        let google = || self.headers.get("x-goog-copy-source");
        self.headers.get("x-amz-copy-source").or_else(google)
    }
    /// Whether it names the version of the object that it reads.
    fn names_version(&self) -> bool {
        self.query.contains_key("versionId")
            || self.headers.contains_key("x-goog-copy-source-generation")
            || self
                .copy_source()
                .is_some_and(|source| source.contains("?versionId="))
    }
}

/// What Google Cloud Storage takes for the class of an object.
fn class<'a>(headers: &'a BTreeMap<String, String>, faults: &Mutex<Faults>) -> &'a str {
    let default = faults.lock().unwrap().default_class.unwrap_or("STANDARD");
    let class = headers.get("x-amz-storage-class").map(String::as_str);
    class.unwrap_or(default)
}

/// How a request to a link of Google is told from others: no client signs this first.
const LINK: &str = "SignedHeaders=x-goog-content-sha256;";

/// A link of Google never covers the contents, and has no header that says so.
fn unsigned_contents(headers: &mut BTreeMap<String, String>) {
    const CONTENTS: &str = "x-goog-content-sha256";
    assert!(!headers.contains_key(CONTENTS), "{headers:?}");
    headers.insert(CONTENTS.into(), "UNSIGNED-PAYLOAD".into());
    let signature = headers.get_mut("authorization").unwrap();
    *signature = signature.replace("SignedHeaders=", LINK);
}

/// Turn a request to a signed link into one that has the signature in a header.
fn from_link(query: &mut BTreeMap<String, String>, headers: &mut BTreeMap<String, String>) {
    for (prefix, algorithm) in [("X-Amz-", "AWS4"), ("X-Goog-", "GOOG4")] {
        let signed = query.extract_if(.., |name, _| name.starts_with(prefix));
        let signed: BTreeMap<_, _> = signed.collect();
        let Some(signature) = signed.get(&format!("{prefix}Signature")) else {
            continue;
        };
        assert!(!headers.contains_key("authorization"), "{headers:?}");
        let said = |name: &str| signed[&format!("{prefix}{name}")].as_str();
        assert_eq!(said("Algorithm"), format!("{algorithm}-HMAC-SHA256"));
        let text = format!(
            "{} Credential={}, SignedHeaders={}, Signature={signature}",
            said("Algorithm"),
            said("Credential"),
            said("SignedHeaders")
        );
        headers.insert("authorization".into(), text);
        if algorithm == "GOOG4" {
            unsigned_contents(headers);
        }
    }
}

/// The headers of a request in Google's own form as those that the store knows. It
/// can have none of the others beside them.
fn from_google(headers: BTreeMap<String, String>, body: &[u8]) -> BTreeMap<String, String> {
    if !headers.keys().any(|name| name.starts_with("x-goog-")) {
        return headers;
    }
    let signature = &headers["authorization"];
    assert!(signature.starts_with("GOOG4-HMAC-SHA256 "), "{headers:?}");
    let signed = signature.split("SignedHeaders=").nth(1).unwrap();
    let signed: Vec<_> = signed.split(',').next().unwrap().split(';').collect();
    for name in headers.keys() {
        assert!(!name.starts_with("x-amz-"), "{headers:?}");
        let own = name == "host" || name.starts_with("x-goog-");
        assert!(!own || signed.contains(&name.as_str()), "{headers:?}");
    }
    if headers["x-goog-content-sha256"] != "UNSIGNED-PAYLOAD" {
        assert_eq!(
            headers["x-goog-content-sha256"],
            sha256_hex(body),
            "{headers:?}"
        );
    }
    let generation = headers.get("x-goog-copy-source-generation").cloned();
    let mut headers: BTreeMap<_, _> = headers
        .into_iter()
        .map(|(name, value)| match name.strip_prefix("x-goog-") {
            Some(name) if name != "if-generation-match" => (format!("x-amz-{name}"), value),
            _ => (name, value),
        })
        .collect();
    if let Some(generation) = generation {
        let source = headers.get_mut("x-amz-copy-source").unwrap();
        source.push_str(&format!("?versionId={generation}"));
    }
    headers
}

/// A number for each version of an object, as Google Cloud Storage has.
fn generation(object: &Stored) -> String {
    let made_of = format!("{:?} {}", object.headers, object.etag);
    let digest = md5_hex(&[made_of.as_bytes(), &object.body].concat());
    u64::from_str_radix(&digest[..15], 16).unwrap().to_string()
}

/// How a write is refused that may replace only one object, which it names with the header
/// `condition`, if that is no longer there. AWS says so if nothing is.
fn refusal(
    state: &State,
    id: &(String, String),
    headers: &BTreeMap<String, String>,
    condition: &str,
) -> Option<(u16, &'static [u8])> {
    let wanted = headers.get(condition).filter(|wanted| *wanted != "0")?;
    let there = state.objects.get(id).map(|object| match condition {
        "x-goog-if-generation-match" => generation(object),
        _ => object.etag.clone(),
    });
    match there {
        Some(there) if there == *wanted => None,
        None if condition == "if-match" => Some((404, b"<Error><Code>NoSuchKey</Code></Error>")),
        _ => Some((412, FAILED)),
    }
}
const FAILED: &[u8] = b"<Error><Code>PreconditionFailed</Code></Error>";

/// The name of the object that Cloudflare takes for `key`. Two names are one if they only
/// differ in how letters with accents are encoded. If a request `renames` the object, it
/// has this one from then on.
fn at_cloudflare(state: &mut State, bucket: &str, key: &str, renames: bool) -> String {
    let name = |key: &str| {
        let form = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
        form.normalize(key).into_owned()
    };
    let mut ids = state.objects.keys();
    let there = ids.find(|(within, there)| within == bucket && name(there) == name(key));
    let Some(there) = there.cloned() else {
        return key.to_owned();
    };
    if !renames {
        return there.1;
    }
    let object = state.objects.remove(&there).unwrap();
    let id = (bucket.to_owned(), key.to_owned());
    state.objects.insert(id, object);
    key.to_owned()
}

/// What other clients do to the objects.
type Change = fn(&mut State);
/// Which requests something is about.
type Requests = fn(&Request) -> bool;

#[derive(Clone, Default)]
struct Faults {
    /// UploadPart of this part number fails with an error retries cannot fix.
    fail_part: Option<u32>,
    /// The next UploadPart of this part number fails as if by chance.
    fail_part_once: Option<u32>,
    /// Uploads without Content-MD5 are refused, as with Object Lock.
    require_content_md5: bool,
    /// After the first GET of this key, the object changes.
    change_after_get: Option<String>,
    /// Ranged GETs from this offset on are throttled, asking for a long wait.
    throttle_range_from: Option<usize>,
    /// The body of a GET from this offset, 0 for one of a whole object, stops
    /// halfway until this is set.
    halt_range: Option<(usize, Arc<AtomicBool>)>,
    /// The next ranged GET from this offset is refused.
    refuse_range_once: Option<usize>,
    /// The next GET from this offset after that, 0 for one of a whole object,
    /// brings wrong bytes. It breaks off halfway, or else brings all of them
    /// with the checksum of the right ones.
    wrong_get_once: Option<(usize, WrongGet)>,
    /// Ranged GETs from after the start bring the bytes before those asked for.
    shift_ranges: bool,
    /// UploadPart of this part number is accepted as its body begins to arrive.
    accept_part_early: Option<u32>,
    /// The connection of the next UploadPart of this part number closes then.
    drop_part_once: Option<u32>,
    /// The first UploadPart of this part number gets no answer. It is stored after the second
    /// one, which was answered with another ETag. Counts them.
    late_part: Option<(u32, usize)>,
    /// The next UploadPart is refused then. The rest is not read, and the
    /// connection stays open until this is set.
    refuse_part_once: Option<Arc<AtomicBool>>,
    /// CreateMultipartUpload is carried out, but answered only once this is set.
    hold_create: Option<Arc<AtomicBool>>,
    /// CompleteMultipartUpload is throttled, asking for a long wait.
    throttle_completion: bool,
    /// CompleteMultipartUpload is refused for so long from the first one on.
    refuse_completions_for: Option<Duration>,
    /// PutObject or CopyObject of this key fails with an error retries
    /// cannot fix.
    fail_put: Option<String>,
    /// Listings are refused, as by a policy without `s3:ListBucket`.
    deny_listing: bool,
    /// Listings of this exact prefix are refused.
    deny_listing_prefix: Option<String>,
    /// Listings of this bucket are refused.
    deny_listing_bucket: Option<&'static str>,
    /// Listings of the bucket `backup` are refused unless they are of this
    /// prefix, or of one beneath it.
    list_only: Option<&'static str>,
    /// Listings of the bucket `backup` end after so many objects, and leave open
    /// whether that is all.
    cut_listing: Option<usize>,
    /// What other clients do once listings of the bucket `backup` have shown all
    /// that is beneath prefixes of these keys.
    after_listing: Option<(&'static [&'static str], Change)>,
    /// `If-None-Match` is ignored.
    ignore_conditions: bool,
    /// Writes and copies inside the store take the conditions that this service does.
    copies_of: Option<&'static str>,
    /// An upload in parts counts from when it began, and a copy inside the store as well. What
    /// others have done to the object since then stays, though the answer is that of a success.
    /// So do AWS and Backblaze B2.
    counts_from_beginning: bool,
    /// The same for an upload in a single request. So does Backblaze B2.
    counts_puts_from_beginning: bool,
    /// Once an upload was complete, no HEAD is allowed, and with the second one, no listing.
    fails_look: bool,
    fails_list: bool,
    /// The service leaves the ETags of completed uploads empty.
    empty_etags: bool,
    /// What other clients do right before the next CompleteMultipartUpload.
    before_completion: Option<Change>,
    /// The same right before each, and not only the next.
    changes_always: bool,
    /// What other clients do right before the next copy inside the store.
    before_copy: Option<Change>,
    /// The same right before the next PutObject, and before the next request about a
    /// temporary object once that is there.
    before_put: Option<Change>,
    before_rename: Option<Change>,
    /// The next one comes at the same moment as another write, which AWS answers with a 409.
    conflict: bool,
    /// The same right after the next part is copied inside the store.
    after_part_copy: Option<Change>,
    /// Copies can name a version that was replaced right before.
    keeps_versions: bool,
    /// So many requests of these kinds are carried out, but answered with an error:
    /// CompleteMultipartUpload, and copies inside the store.
    lose_completions: usize,
    lose_copies: usize,
    /// The same for PutObject.
    lose_puts: usize,
    /// Copies inside the store wait until this is set, and are then refused.
    hold_copy: Option<Arc<AtomicBool>>,
    /// Objects may not be deleted.
    refuse_delete: bool,
    /// These requests are refused with such a status, as their condition does not hold.
    fails_condition: Option<(Requests, u16)>,
    /// The key of an object with an annotation, which only AWS has.
    annotated: Option<&'static str>,
    /// A question for annotations gets the object, as in some regions of AWS.
    ignores_annotations: bool,
    /// The user may not make these requests, which get such a status and error.
    denies: Option<(Requests, u16, &'static str)>,
    /// The class of what is written without one, on Google Cloud Storage.
    default_class: Option<&'static str>,
    /// Listings of the bucket `backup` that ask for objects name the directories
    /// instead that these are in.
    name_directories: bool,
    /// Pages of listings of the bucket `backup` from this entry on are refused.
    fail_listing_from: Option<usize>,
    /// HEAD tells an object's SHA-256 checksum if asked to.
    report_checksums: bool,
    /// Listing pages hold at most this many entries.
    page_size: Option<usize>,
    /// Listings return their first entry last, on their last page: out of
    /// byte order, behind a continuation token when there are two pages.
    first_listed_last: bool,
    /// A listing page asked for with a continuation token fails with an
    /// error retries cannot fix.
    fail_continued_listing: bool,
    /// The next listing page asked for with a continuation token takes this
    /// long to answer.
    slow_continued_listing: Option<Duration>,
    /// Listing pages asked for with a continuation token wait, to answer or
    /// to fail, until this is set.
    hold_continued_listing: Option<Arc<AtomicBool>>,
    /// The third page of a listing and those after it wait until a listing
    /// with a delimiter has been answered, which sets this.
    directories_before_third_page: Option<Arc<AtomicBool>>,
    /// AbortMultipartUpload is refused, as by a policy that does not allow
    /// it.
    refuse_abort: bool,
    /// It does not know an upload that has ended. Google Cloud Storage does.
    forgets_uploads: bool,
    /// CompleteMultipartUpload does not name the generation, which Google does.
    omits_generation: bool,
    /// UploadPart of this part number is throttled, asking for a long wait.
    throttle_part: Option<u32>,
    /// ListParts fails with this status: 503 as a service in trouble
    /// answers, 403 as a policy that does not allow it.
    fail_list_parts: Option<u16>,
    /// ListParts pages hold at most this many parts.
    parts_page_size: Option<usize>,
    /// ListParts reports this part with another ETag than it was given.
    relist_part_differently: Option<u32>,
    /// Requests signed with any access key are served.
    any_access_key: bool,
    /// Reads of objects whose keys start with this wait, to answer or to
    /// fail, until this is set. So do HEADs, unless it is empty.
    hold_reads: Option<(&'static str, Arc<AtomicBool>)>,
    /// GET and HEAD of keys that start with this are refused, as a policy
    /// refuses some objects of a bucket.
    deny_objects: Option<String>,
    /// Answers about objects name this version, as in a bucket that keeps
    /// versions. Requests that name one are refused, as by a policy without
    /// `s3:GetObjectVersion`.
    unreadable_version: Option<u32>,
    /// HEADs that name it are answered all the same.
    head_may_name_version: bool,
    /// GETs may read versions from before an identical rewrite.
    read_previous_versions: bool,
    /// After the first answer to this method for this key, the same contents
    /// are written again, which only gives them another version.
    rewrite_after: Option<(&'static str, &'static str)>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum WrongGet {
    BreaksOff,
    FailsItsChecksum,
}

/// Object requests in flight across the stores that share it, and the most
/// seen at once. Each such request takes a little while, so that requests
/// sent together overlap.
#[derive(Default)]
struct Concurrency {
    current: AtomicUsize,
    most: AtomicUsize,
}

struct Store {
    address: String,
    state: Arc<Mutex<State>>,
    faults: Arc<Mutex<Faults>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

/// A bucket, key, body, and the headers the object was written with.
type Seed<'a> = (&'a str, &'a str, &'a [u8], &'a [(&'a str, &'a str)]);
/// A listed key, and for an object rather than a common prefix, its size,
/// time and ETag.
type Listed = (String, Option<(usize, &'static str, String)>);

const SOURCE_TIME: &str = "Wed, 01 Jan 2025 00:00:00 GMT";
const SOURCE_LIST_TIME: &str = "2025-01-01T00:00:00.000Z";
const WRITE_TIME: &str = "Thu, 01 Jan 2026 00:00:00 GMT";

fn md5_hex(bytes: &[u8]) -> String {
    use md5::Digest as _;
    md5::Md5::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Headers an object keeps from the request that writes it.
fn object_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter(|(name, _)| {
            name.starts_with("x-amz-meta-")
                || matches!(
                    name.as_str(),
                    "content-type"
                        | "content-encoding"
                        | "content-language"
                        | "content-disposition"
                        | "cache-control"
                        | "expires"
                        | "x-amz-website-redirect-location"
                        | "x-amz-storage-class"
                        | "x-amz-tagging"
                        | "x-amz-server-side-encryption"
                )
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

impl Store {
    fn start(access_key: &'static str, objects: &[Seed<'_>]) -> Self {
        Self::start_counting(access_key, objects, None)
    }

    fn start_counting(
        access_key: &'static str,
        objects: &[Seed<'_>],
        concurrency: Option<Arc<Concurrency>>,
    ) -> Self {
        let mut state = State::default();
        for &(bucket, key, body, headers) in objects {
            state.objects.insert(
                (bucket.to_owned(), key.to_owned()),
                Stored {
                    body: body.to_vec(),
                    headers: headers
                        .iter()
                        .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_owned()))
                        .collect(),
                    etag: format!("\"{}\"", md5_hex(body)),
                    last_modified: SOURCE_TIME,
                },
            );
        }
        let state = Arc::new(Mutex::new(state));
        let faults = Arc::new(Mutex::new(Faults::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let (worker_state, worker_faults, stopping) = (state.clone(), faults.clone(), stop.clone());
        let worker_concurrency = concurrency.clone();
        let worker = thread::spawn(move || {
            let mut connections = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let (state, faults) = (worker_state.clone(), worker_faults.clone());
                        let concurrency = worker_concurrency.clone();
                        connections.push(thread::spawn(move || {
                            serve_store(socket, access_key, &state, &faults, concurrency.as_deref())
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            for connection in connections {
                connection.join().unwrap();
            }
        });
        Self {
            address,
            state,
            faults,
            stop,
            worker: Some(worker),
        }
    }

    fn object(&self, bucket: &str, key: &str) -> Option<Stored> {
        self.state
            .lock()
            .unwrap()
            .objects
            .get(&(bucket.to_owned(), key.to_owned()))
            .cloned()
    }

    fn keys(&self, bucket: &str) -> BTreeSet<String> {
        self.state
            .lock()
            .unwrap()
            .objects
            .keys()
            .filter(|(b, _)| b == bucket)
            .map(|(_, key)| key.clone())
            .collect()
    }

    fn log(&self) -> Vec<Request> {
        self.state.lock().unwrap().log.clone()
    }

    fn clear_log(&self) {
        self.state.lock().unwrap().log.clear();
    }

    fn put(&self, bucket: &str, key: &str, body: &[u8]) {
        self.state.lock().unwrap().objects.insert(
            (bucket.to_owned(), key.to_owned()),
            Stored {
                body: body.to_vec(),
                headers: BTreeMap::new(),
                etag: format!("\"{}\"", md5_hex(body)),
                last_modified: WRITE_TIME,
            },
        );
    }

    fn set_header(&self, bucket: &str, key: &str, name: &str, value: &str) {
        let mut state = self.state.lock().unwrap();
        let stored = state.objects.get_mut(&(bucket.into(), key.into()));
        let headers = &mut stored.unwrap().headers;
        headers.insert(name.into(), value.into());
    }

    fn remove(&self, bucket: &str, key: &str) {
        self.state
            .lock()
            .unwrap()
            .objects
            .remove(&(bucket.to_owned(), key.to_owned()));
    }

    /// Every request arrived signed with this store's own access key.
    fn assert_only_own_credentials(&self) {
        let state = self.state.lock().unwrap();
        assert!(state.foreign.is_empty(), "{:?}", state.foreign);
        assert!(!state.log.is_empty(), "the store received no requests");
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

/// Whether to lose one more answer.
fn lose(left: &mut usize) -> bool {
    let loses = *left > 0;
    *left = left.saturating_sub(1);
    loses
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let hash = sha2::Sha256::digest(bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Wait until the test lets continued listings go on.
fn hold_continued_listing(faults: &Mutex<Faults>) {
    let released = faults.lock().unwrap().hold_continued_listing.clone();
    wait_for_release(released);
}

/// Whether to refuse to complete the upload of `key` now.
fn refuses_to_complete(key: &str, state: &Mutex<State>, faults: &Mutex<Faults>) -> bool {
    let now = std::time::Instant::now();
    let refused_for = faults.lock().unwrap().refuse_completions_for;
    let mut state = state.lock().unwrap();
    let first = *state.first_completion.get_or_insert(now);
    let refuses = refused_for.is_some_and(|time| now < first + time);
    if refuses {
        state.refused_completions.insert(key.to_owned());
    } else {
        state.accepted_completions.insert(key.to_owned(), now);
    }
    refuses
}

fn wait_for_release(released: Option<Arc<AtomicBool>>) {
    let Some(released) = released else {
        return;
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !released.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
}

impl Faults {
    /// The store has this part with another ETag than it has answered.
    fn other_part(&self) -> Option<u32> {
        let (part, came) = self.late_part?;
        (came == 2).then_some(part)
    }
}

fn serve_store(
    mut socket: TcpStream,
    access_key: &str,
    state: &Mutex<State>,
    faults: &Mutex<Faults>,
    concurrency: Option<&Concurrency>,
) {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let raw = read_head(&mut socket);
    if !raw.ends_with(b"\r\n\r\n") {
        return;
    }
    let text = String::from_utf8(raw).unwrap();
    let mut first = text.lines().next().unwrap().split_whitespace();
    let method = first.next().unwrap().to_owned();
    let target = first.next().unwrap();
    let headers: BTreeMap<String, String> = text
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .map_or(0, |value| value.parse().unwrap());
    let mut body = vec![0; length];
    let number = target.split_once("partNumber=").map(|(_, rest)| {
        let number = rest.split('&').next().unwrap();
        number.parse::<u32>().unwrap()
    });
    let mut read = 0;
    if number.is_some() && length > 0 {
        socket.read_exact(&mut body[..1]).unwrap();
        read = 1;
        state.lock().unwrap().arriving.extend(number);
        let mut faults = faults.lock().unwrap();
        if faults.drop_part_once == number {
            faults.drop_part_once = None;
            return;
        }
        if let Some(released) = faults.refuse_part_once.take() {
            drop(faults);
            reply(&mut socket, 403, &[], b"", false);
            return wait_for_release(Some(released));
        }
        if faults.accept_part_early == number {
            drop(faults);
            let etag = [("ETag".into(), "\"early\"".into())];
            reply(&mut socket, 200, &etag, b"", false);
            // Closing it now would reset the connection.
            let _ = std::io::copy(&mut socket, &mut std::io::sink());
            return;
        }
    }
    if let Err(error) = socket.read_exact(&mut body[read..]) {
        // The write of a part whose read failed is given up.
        assert!(number.is_some(), "{error}");
        return;
    }
    // The path as sent: a URL parser would resolve a key's `.` segment.
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = percent_encoding::percent_decode_str(path)
        .decode_utf8()
        .unwrap()
        .into_owned();
    let (bucket, key) = path[1..].split_once('/').unwrap_or((&path[1..], ""));
    let (bucket, key) = (bucket.to_owned(), key.to_owned());
    let mut query: BTreeMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let mut headers = headers;
    from_link(&mut query, &mut headers);
    let request = Request {
        method: method.clone(),
        bucket: bucket.clone(),
        key: key.clone(),
        query: query.clone(),
        headers: headers.clone(),
    };
    let credential = format!("Credential={access_key}/");
    if !headers
        .get("authorization")
        .is_some_and(|value| value.contains(&credential))
        && !faults.lock().unwrap().any_access_key
    {
        let mut state = state.lock().unwrap();
        state.foreign.push(format!(
            "{method} {target} {:?}",
            headers.get("authorization")
        ));
        drop(state);
        reply(
            &mut socket,
            403,
            &[],
            b"<Error><Code>InvalidAccessKeyId</Code></Error>",
            method == "HEAD",
        );
        return;
    }
    state.lock().unwrap().log.push(request.clone());
    let service = faults.lock().unwrap().copies_of.unwrap_or_default();
    let google = service.ends_with(".googleapis.com");
    // Google answers a request of its own form with its own names for metadata.
    let own_form = google && headers.keys().any(|name| name.starts_with("x-goog-"));
    let headers = match google {
        true => from_google(headers, &body),
        false => headers,
    };
    let cloudflare = service.ends_with(".cloudflarestorage.com");
    let key = match cloudflare {
        true => {
            let renames = match method.as_str() {
                "PUT" => !query.contains_key("uploadId") && !headers.contains_key("if-none-match"),
                method => method == "POST" && query.contains_key("uploadId"),
            };
            at_cloudflare(&mut state.lock().unwrap(), &bucket, &key, renames)
        }
        false => key,
    };
    if method == "PUT"
        && faults.lock().unwrap().require_content_md5
        && !headers.contains_key("content-md5")
        && !headers.contains_key("x-amz-copy-source")
    {
        return reply_checksum_required(&mut socket);
    }
    // Count the object requests in flight while each is held for a moment.
    // The count drops before the response is written: once the client has
    // the response it may send its next request, which could otherwise
    // arrive before this thread got to count this one out.
    if let Some(concurrency) = concurrency.filter(|_| !query.contains_key("list-type")) {
        let now = concurrency.current.fetch_add(1, Ordering::SeqCst) + 1;
        concurrency.most.fetch_max(now, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(40));
        concurrency.current.fetch_sub(1, Ordering::SeqCst);
    }
    let denied = faults.lock().unwrap().deny_objects.clone();
    if matches!(method.as_str(), "GET" | "HEAD")
        && query.keys().all(|name| name == "x-id")
        && denied.is_some_and(|prefix| key.starts_with(&prefix))
    {
        reply(
            &mut socket,
            403,
            &[],
            b"<Error><Code>AccessDenied</Code></Error>",
            method == "HEAD",
        );
        return;
    }
    let denies = faults.lock().unwrap().denies;
    if let Some((_, status, code)) = denies.filter(|(denies, ..)| denies(&request)) {
        let error = format!("<Error><Code>{code}</Code></Error>");
        return reply(&mut socket, status, &[], error.as_bytes(), method == "HEAD");
    }
    let fails = faults.lock().unwrap().fails_condition;
    if let Some((_, status)) = fails.filter(|(refuses, _)| refuses(&request)) {
        let error = b"<Error><Code>PreconditionFailed</Code></Error>";
        return reply(&mut socket, status, &[], error, method == "HEAD");
    }
    let (version, head_may, previous) = {
        let faults = faults.lock().unwrap();
        (
            faults.unreadable_version,
            faults.head_may_name_version,
            faults.read_previous_versions,
        )
    };
    let version = if previous && request.reads_object() && request.names_version() {
        Some(query["versionId"].parse().unwrap())
    } else if version.is_some() && request.names_version() && !(head_may && method == "HEAD") {
        let error = b"<Error><Code>AccessDenied</Code></Error>";
        return reply(&mut socket, 403, &[], error, method == "HEAD");
    } else {
        version
    };
    {
        // This answer is about the version before.
        let mut faults = faults.lock().unwrap();
        let answered = |after: &mut (&str, &str)| *after == (method.as_str(), key.as_str());
        if faults.rewrite_after.take_if(answered).is_some() {
            faults.unreadable_version = version.map(|version| version + 1);
        }
    }
    let not_found = |socket: &mut TcpStream| {
        reply(
            socket,
            404,
            &[],
            b"<Error><Code>NoSuchKey</Code></Error>",
            method == "HEAD",
        )
    };
    let object_fields = |stored: &Stored| {
        let mut fields = vec![
            ("ETag".to_owned(), stored.etag.clone()),
            ("Last-Modified".to_owned(), stored.last_modified.to_owned()),
        ];
        if let Some(version) = version {
            fields.push(("x-amz-version-id".into(), version.to_string()));
        }
        for (name, value) in &stored.headers {
            if name == "x-amz-tagging" {
                let count = url::form_urlencoded::parse(value.as_bytes()).count();
                fields.push(("x-amz-tagging-count".into(), count.to_string()));
            } else if google && name == "x-amz-storage-class" {
                // It has its own name for this, which the answer to a HEAD gets below.
            } else if let Some(name) = name.strip_prefix("x-amz-meta-").filter(|_| own_form) {
                fields.push((format!("x-goog-meta-{name}"), value.clone()));
            } else {
                fields.push((name.clone(), value.clone()));
            }
        }
        fields
    };
    if matches!(method.as_str(), "GET" | "HEAD") {
        let held = faults.lock().unwrap().hold_reads.clone();
        let held = held.filter(|(held, _)| {
            !key.is_empty() && key.starts_with(held) && (method == "GET" || !held.is_empty())
        });
        if let Some((_, released)) = held {
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            while !released.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    // Google keeps only its own condition, and not even that for an upload in parts.
    let must_be_new = match google {
        true => {
            let condition = headers.get("x-goog-if-generation-match");
            condition.is_some_and(|v| v == "0") && method == "PUT"
        }
        false => {
            let conditional = !faults.lock().unwrap().ignore_conditions;
            conditional && headers.get("if-none-match").is_some_and(|v| v == "*")
        }
    };
    match method.as_str() {
        "GET"
            if query.contains_key("list-type") && {
                let complete = !state.lock().unwrap().completions.is_empty();
                let faults = faults.lock().unwrap();
                faults.deny_listing
                    || faults.fails_list && complete
                    || faults.deny_listing_bucket == Some(bucket.as_str())
                    || bucket == "backup"
                        && faults.list_only.is_some_and(|only| {
                            !query
                                .get("prefix")
                                .is_some_and(|prefix| prefix.starts_with(only))
                        })
                    || faults.deny_listing_prefix.as_deref().is_some_and(|prefix| {
                        query.get("prefix").map(String::as_str) == Some(prefix)
                    })
            } =>
        {
            reply(
                &mut socket,
                403,
                &[],
                b"<Error><Code>AccessDenied</Code></Error>",
                false,
            );
        }
        "GET"
            if query.contains_key("continuation-token")
                && faults.lock().unwrap().fail_continued_listing =>
        {
            hold_continued_listing(faults);
            reply(
                &mut socket,
                400,
                &[],
                b"<Error><Code>InvalidArgument</Code><Message>injected listing failure</Message></Error>",
                false,
            );
        }
        "GET" if query.contains_key("list-type") => {
            if query.contains_key("continuation-token") {
                let slow = faults.lock().unwrap().slow_continued_listing.take();
                if let Some(slow) = slow {
                    thread::sleep(slow);
                }
                hold_continued_listing(faults);
            }
            let prefix = query.get("prefix").cloned().unwrap_or_default();
            let mut delimiter = query.get("delimiter").cloned();
            if bucket == "backup" && faults.lock().unwrap().name_directories {
                delimiter = Some("/".into());
            }
            // A token continues its own listing: it names where the page
            // starts and the key the listing started after.
            let token = query.get("continuation-token").map(|token| {
                let (start, after) = token.split_once(' ').unwrap();
                (start.parse::<usize>().unwrap(), after.to_owned())
            });
            assert!(
                token.is_none() || !query.contains_key("start-after"),
                "a page continues or starts, never both"
            );
            let fails = faults.lock().unwrap().fail_listing_from;
            let fails = fails.filter(|_| bucket == "backup");
            if token
                .as_ref()
                .zip(fails)
                .is_some_and(|((start, _), fails)| *start >= fails)
            {
                state.lock().unwrap().refused_pages += 1;
                let text = b"<Error><Code>InvalidArgument</Code></Error>";
                return reply(&mut socket, 400, &[], text, false);
            }
            let start_after = match &token {
                Some((_, after)) => after.clone(),
                None => query.get("start-after").cloned().unwrap_or_default(),
            };
            let max: usize = query.get("max-keys").map_or(1000, |n| n.parse().unwrap());
            let (max, first_listed_last, directories) = {
                let faults = faults.lock().unwrap();
                (
                    faults.page_size.unwrap_or(max).min(max),
                    faults.first_listed_last,
                    faults.directories_before_third_page.clone(),
                )
            };
            if token.as_ref().is_some_and(|(start, _)| *start >= 2 * max) {
                wait_for_release(directories.clone());
            }
            let mut items: Vec<Listed> = Vec::new();
            let locked = state.lock().unwrap();
            for ((b, k), stored) in &locked.objects {
                if *b != bucket || !k.starts_with(&prefix) || k.as_str() <= start_after.as_str() {
                    continue;
                }
                match delimiter
                    .as_deref()
                    .and_then(|d| k[prefix.len()..].find(d).map(|i| (d, i)))
                {
                    Some((d, i)) => {
                        let common = k[..prefix.len() + i + d.len()].to_owned();
                        if items.last().map(|(item, _)| item) != Some(&common) {
                            items.push((common, None));
                        }
                    }
                    None => items.push((
                        k.clone(),
                        Some((
                            stored.body.len(),
                            if stored.last_modified == SOURCE_TIME {
                                SOURCE_LIST_TIME
                            } else {
                                "2026-01-01T00:00:00.000Z"
                            },
                            stored.etag.clone(),
                        )),
                    )),
                }
            }
            drop(locked);
            if first_listed_last && !items.is_empty() {
                let first = items.remove(0);
                items.push(first);
            }
            // As MinIO does: the marker of the directory listed is all it finds.
            if max == 1 && items.first().is_some_and(|(key, _)| *key == prefix) {
                items.truncate(1);
            }
            let start = token.map_or(0, |(start, _)| start);
            let cut = faults.lock().unwrap().cut_listing;
            let cut = cut.filter(|_| bucket == "backup");
            items.truncate(cut.map_or(items.len(), |cut| start + cut));
            let end = items.len().min(start + max);
            let truncated = end < items.len();
            let encode = |text: &str| -> String {
                url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
            };
            let mut xml = format!(
                "<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>{truncated}</IsTruncated><KeyCount>{}</KeyCount>",
                end - start
            );
            if truncated {
                xml.push_str(&format!(
                    "<NextContinuationToken>{end} {}</NextContinuationToken>",
                    xml_escape(&start_after)
                ));
            } else if cut.is_some() {
                xml.push_str("<NextContinuationToken></NextContinuationToken>");
            }
            for (item, object) in &items[start..end] {
                match object {
                    None => xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        encode(item)
                    )),
                    Some((size, time, etag)) => xml.push_str(&format!(
                        "<Contents><Key>{}</Key><Size>{size}</Size><LastModified>{time}</LastModified><ETag>{}</ETag></Contents>",
                        encode(item),
                        xml_escape(etag)
                    )),
                }
            }
            xml.push_str("</ListBucketResult>");
            if bucket == "backup" && !truncated && delimiter.is_none() {
                let mut state = state.lock().unwrap();
                state.listed.push(prefix.clone());
                let mut faults = faults.lock().unwrap();
                let change = faults.after_listing.take_if(|(keys, _)| {
                    let listed = |key: &&str| state.listed.iter().any(|at| key.starts_with(at));
                    keys.iter().all(listed)
                });
                if let Some((_, change)) = change {
                    change(&mut state);
                }
            }
            reply(&mut socket, 200, &[], xml.as_bytes(), false);
            if let (Some(_), Some(directories)) = (delimiter, directories) {
                directories.store(true, Ordering::SeqCst);
            }
        }
        "HEAD" if key.is_empty() => reply(&mut socket, 200, &[], b"", true),
        "HEAD"
            if faults.lock().unwrap().fails_look
                && !state.lock().unwrap().completions.is_empty() =>
        {
            reply(&mut socket, 403, &[], b"", true);
        }
        "HEAD" => {
            if key.contains(".syq-tmp.") {
                let change = faults.lock().unwrap().before_rename.take();
                if let Some(change) = change {
                    change(&mut state.lock().unwrap());
                }
            }
            let stored = state
                .lock()
                .unwrap()
                .objects
                .get(&(bucket.clone(), key.clone()))
                .cloned();
            let version = query.get("versionId").filter(|_| google);
            let right = |object: &Stored| version.is_none_or(|v| *v == generation(object));
            match stored.filter(right) {
                Some(stored) => {
                    let mut fields = object_fields(&stored);
                    fields.push(("Content-Length".into(), stored.body.len().to_string()));
                    if google {
                        fields.push(("x-goog-generation".into(), generation(&stored)));
                        let class = class(&stored.headers, faults).to_owned();
                        fields.push(("x-goog-storage-class".into(), class));
                    }
                    let reports = faults.lock().unwrap().report_checksums;
                    if reports && headers.contains_key("x-amz-checksum-mode") {
                        let sum = base64_sha256(&stored.body);
                        fields.push(("x-amz-checksum-sha256".into(), sum));
                        fields.push(("x-amz-checksum-type".into(), "FULL_OBJECT".into()));
                    }
                    reply(&mut socket, 200, &fields, b"", true);
                }
                None => not_found(&mut socket),
            }
        }
        "GET" if query.contains_key("uploadId") => {
            if let Some(status) = faults.lock().unwrap().fail_list_parts {
                let body: &[u8] = match status {
                    403 => b"<Error><Code>AccessDenied</Code></Error>",
                    _ => b"<Error><Code>SlowDown</Code></Error>",
                };
                return reply(&mut socket, status, &[], body, false);
            }
            let state = state.lock().unwrap();
            let Some(upload) = state.uploads.get(&query["uploadId"]) else {
                drop(state);
                return reply(
                    &mut socket,
                    404,
                    &[],
                    b"<Error><Code>NoSuchUpload</Code></Error>",
                    false,
                );
            };
            let (page, different) = {
                let faults = faults.lock().unwrap();
                (
                    faults.parts_page_size.unwrap_or(1000),
                    faults.relist_part_differently.or(faults.other_part()),
                )
            };
            let after: u32 = query
                .get("part-number-marker")
                .map_or(0, |marker| marker.parse().unwrap());
            let mut parts = upload.parts.range(after + 1..);
            let mut xml = String::from("<ListPartsResult>");
            let mut last = after;
            for (number, body) in parts.by_ref().take(page) {
                let etag = if different == Some(*number) {
                    "\"another\"".to_owned()
                } else {
                    format!("\"{}\"", md5_hex(body))
                };
                xml.push_str(&format!(
                    "<Part><PartNumber>{number}</PartNumber><ETag>{}</ETag><Size>{}</Size>",
                    xml_escape(&etag),
                    body.len()
                ));
                if let Some(checksum) = upload.checksums.get(number) {
                    xml.push_str(&format!("<ChecksumSHA256>{checksum}</ChecksumSHA256>"));
                }
                xml.push_str("</Part>");
                last = *number;
            }
            let truncated = parts.next().is_some();
            xml.push_str(&format!(
                "<IsTruncated>{truncated}</IsTruncated><NextPartNumberMarker>{last}</NextPartNumberMarker></ListPartsResult>"
            ));
            drop(state);
            reply(&mut socket, 200, &[], xml.as_bytes(), false);
        }
        "GET"
            if query.contains_key("annotation") && !faults.lock().unwrap().ignores_annotations =>
        {
            assert!(service.ends_with(".amazonaws.com"), "{service}");
            let annotated = faults.lock().unwrap().annotated == Some(&*key);
            let one = "<Annotations><AnnotationEntry><AnnotationName>note</AnnotationName></AnnotationEntry></Annotations>";
            let xml = format!(
                "<ListObjectAnnotationsOutput>{}</ListObjectAnnotationsOutput>",
                if annotated { one } else { "" }
            );
            reply(&mut socket, 200, &[], xml.as_bytes(), false);
        }
        "GET" if query.contains_key("tagging") && cloudflare => {
            let error = b"<Error><Code>NotImplemented</Code></Error>";
            reply(&mut socket, 501, &[], error, false);
        }
        "GET" if query.contains_key("tagging") => {
            reply(
                &mut socket,
                200,
                &[],
                b"<Tagging><TagSet></TagSet></Tagging>",
                false,
            );
        }
        "GET" => {
            let stored = state
                .lock()
                .unwrap()
                .objects
                .get(&(bucket.clone(), key.clone()))
                .cloned();
            let Some(stored) = stored else {
                return not_found(&mut socket);
            };
            let class = stored.headers.get("x-amz-storage-class");
            if class.is_some_and(|class| class == "GLACIER") {
                let error = b"<Error><Code>InvalidObjectState</Code></Error>";
                return reply(&mut socket, 403, &[], error, false);
            }
            if headers
                .get("if-match")
                .is_some_and(|etag| *etag != stored.etag)
            {
                reply(
                    &mut socket,
                    412,
                    &[],
                    b"<Error><Code>PreconditionFailed</Code></Error>",
                    false,
                );
                return;
            }
            let throttled = faults.lock().unwrap().throttle_range_from;
            if let (Some(from), Some(range)) = (throttled, headers.get("range")) {
                let start = range.strip_prefix("bytes=").unwrap().split('-').next();
                if start.unwrap().parse::<usize>().unwrap() >= from {
                    reply(
                        &mut socket,
                        503,
                        &[("Retry-After".into(), "15".into())],
                        b"<Error><Code>SlowDown</Code></Error>",
                        false,
                    );
                    return;
                }
            }
            let from = |offset: usize| {
                let range = headers.get("range");
                range.is_some_and(|range| range.starts_with(&format!("bytes={offset}-")))
            };
            let (halt, wrong, shifted) = {
                let mut faults = faults.lock().unwrap();
                if faults.refuse_range_once.is_some_and(from) {
                    faults.refuse_range_once = None;
                    drop(faults);
                    let error = b"<Error><Code>SlowDown</Code></Error>";
                    return reply(&mut socket, 503, &[], error, false);
                }
                let whole = !headers.contains_key("range");
                let from = |offset| from(offset) || whole && offset == 0;
                let wrong = faults.wrong_get_once.filter(|(offset, _)| from(*offset));
                if wrong.is_some() {
                    faults.wrong_get_once = None;
                }
                let halt = faults.halt_range.clone();
                let halt = halt.filter(|(offset, _)| from(*offset));
                (halt, wrong, faults.shift_ranges)
            };
            let mut fields = object_fields(&stored);
            let size = stored.body.len();
            let (status, bytes) = match headers.get("range") {
                Some(range) => {
                    let (start, end) = range
                        .strip_prefix("bytes=")
                        .unwrap()
                        .split_once('-')
                        .unwrap();
                    let start: usize = start.parse().unwrap();
                    if start >= size {
                        reply(
                            &mut socket,
                            416,
                            &[],
                            b"<Error><Code>InvalidRange</Code></Error>",
                            false,
                        );
                        return;
                    }
                    let end = end.parse::<usize>().unwrap().min(size - 1);
                    let off = usize::from(shifted && start > 0);
                    let (start, end) = (start - off, end - off);
                    fields.push((
                        "Content-Range".into(),
                        format!("bytes {start}-{end}/{size}"),
                    ));
                    (206, stored.body[start..=end].to_vec())
                }
                None => (200, stored.body.clone()),
            };
            if let Some((_, wrong)) = wrong {
                fields.push(("Content-Length".into(), bytes.len().to_string()));
                let mut bytes: Vec<u8> = if bytes.is_empty() {
                    fields.push(("x-amz-checksum-sha256".into(), base64_sha256(b"other")));
                    bytes
                } else {
                    fields.push(("x-amz-checksum-sha256".into(), base64_sha256(&bytes)));
                    bytes.iter().map(|byte| !byte).collect()
                };
                if wrong == WrongGet::BreaksOff {
                    bytes.truncate(bytes.len() / 2);
                }
                reply(&mut socket, status, &fields, &bytes, false);
                return wait_for_release(halt.map(|(_, released)| released));
            }
            if let Some((_, released)) = halt {
                fields.push(("Content-Length".into(), bytes.len().to_string()));
                let (first, second) = bytes.split_at(bytes.len() / 2);
                reply(&mut socket, status, &fields, first, false);
                wait_for_release(Some(released));
                let _ = socket.write_all(second);
                return;
            }
            // The answer is settled, and no later request may miss the change.
            let mut faults = faults.lock().unwrap();
            let change = faults.change_after_get.take_if(|changed| *changed == key);
            if change.is_some() {
                faults.unreadable_version = version.map(|version| version + 1);
            }
            drop(faults);
            if change.is_some() {
                let mut state = state.lock().unwrap();
                let object = state.objects.get_mut(&(bucket, key)).unwrap();
                object.body[0] ^= 1;
                object.etag = format!("\"{}\"", md5_hex(&object.body));
            }
            reply(&mut socket, status, &fields, &bytes, false);
        }
        "PUT" if headers.contains_key("x-amz-copy-source-range") => {
            let named = percent_encoding::percent_decode_str(&headers["x-amz-copy-source"]);
            let named = named.decode_utf8().unwrap().into_owned();
            let (bucket, key) = named.split_once('/').unwrap();
            let range = headers["x-amz-copy-source-range"].strip_prefix("bytes=");
            let (from, to) = range.unwrap().split_once('-').unwrap();
            let range = from.parse().unwrap()..to.parse::<usize>().unwrap() + 1;
            let mut state = state.lock().unwrap();
            let source = &state.objects[&(bucket.to_owned(), key.to_owned())];
            assert_eq!(headers["x-amz-copy-source-if-match"], source.etag);
            let part = source.body[range].to_vec();
            let etag = format!("\"{}\"", md5_hex(&part));
            let upload = state.uploads.get_mut(&query["uploadId"]).unwrap();
            let number = query["partNumber"].parse().unwrap();
            upload.parts.insert(number, part);
            if let Some(change) = faults.lock().unwrap().after_part_copy.take() {
                change(&mut state);
            }
            drop(state);
            let result = format!(
                "<CopyPartResult><ETag>{}</ETag></CopyPartResult>",
                xml_escape(&etag)
            );
            reply(&mut socket, 200, &[], result.as_bytes(), false);
        }
        "PUT" if query.contains_key("partNumber") => {
            let number: u32 = query["partNumber"].parse().unwrap();
            if faults.lock().unwrap().fail_part == Some(number) {
                reply(
                    &mut socket,
                    400,
                    &[],
                    b"<Error><Code>InvalidArgument</Code><Message>injected part failure</Message></Error>",
                    false,
                );
                return;
            }
            let mut once = faults.lock().unwrap();
            if let Some((_, came)) = once.late_part.as_mut().filter(|(late, _)| *late == number) {
                *came += 1;
                if *came == 1 {
                    return;
                }
            }
            if once.fail_part_once == Some(number) {
                once.fail_part_once = None;
                drop(once);
                let error = b"<Error><Code>InternalError</Code></Error>";
                return reply(&mut socket, 500, &[], error, false);
            }
            drop(once);
            if faults.lock().unwrap().throttle_part == Some(number) {
                reply(
                    &mut socket,
                    503,
                    &[("Retry-After".into(), "15".into())],
                    b"<Error><Code>SlowDown</Code></Error>",
                    false,
                );
                return;
            }
            if let Some(md5) = headers.get("content-md5") {
                assert_eq!(*md5, content_md5(&body));
            }
            let etag = format!("\"{}\"", md5_hex(&body));
            let mut state = state.lock().unwrap();
            let Some(upload) = state.uploads.get_mut(&query["uploadId"]) else {
                drop(state);
                return reply(
                    &mut socket,
                    404,
                    &[],
                    b"<Error><Code>NoSuchUpload</Code></Error>",
                    false,
                );
            };
            upload.parts.insert(number, body);
            match headers.get("x-amz-checksum-sha256") {
                Some(checksum) => upload.checksums.insert(number, checksum.clone()),
                None => upload.checksums.remove(&number),
            };
            drop(state);
            reply(&mut socket, 200, &[("ETag".into(), etag)], b"", false);
        }
        "PUT" if faults.lock().unwrap().fail_put.as_deref() == Some(key.as_str()) => {
            reply(
                &mut socket,
                400,
                &[],
                b"<Error><Code>InvalidArgument</Code><Message>injected write failure</Message></Error>",
                false,
            );
        }
        "PUT" if headers.contains_key("x-amz-copy-source") => {
            let source = percent_encoding::percent_decode_str(
                headers["x-amz-copy-source"].trim_start_matches('/'),
            )
            .decode_utf8()
            .unwrap()
            .into_owned();
            let (source, version) = match source.split_once("?versionId=") {
                Some((source, version)) => (source, Some(version)),
                None => (source.as_str(), None),
            };
            let (source_bucket, source_key) = source.split_once('/').unwrap();
            let source_key = match cloudflare {
                true => {
                    let mut state = state.lock().unwrap();
                    &*at_cloudflare(&mut state, source_bucket, source_key, false)
                }
                false => source_key,
            };
            let held = faults.lock().unwrap().hold_copy.clone();
            if held.is_some() {
                wait_for_release(held);
                let error = b"<Error><Code>SlowDown</Code></Error>";
                return reply(&mut socket, 503, &[], error, false);
            }
            let change = {
                let mut faults = faults.lock().unwrap();
                let change = faults.before_copy.take();
                if faults.changes_always {
                    faults.before_copy = change;
                }
                change
            };
            let changed = change.is_some();
            let mut older = None;
            // Such a copy has read its source by then, which can be the same object.
            let mut at_first = None;
            if let Some(change) = change {
                let mut state = state.lock().unwrap();
                let id = (source_bucket.to_owned(), source_key.to_owned());
                let source = state.objects.get(&id).cloned();
                let faults = faults.lock().unwrap().clone();
                if faults.keeps_versions {
                    older = source.clone();
                }
                at_first = source.filter(|_| faults.counts_from_beginning);
                change(&mut state);
            }
            let etag = headers.get("x-amz-copy-source-if-match");
            if google && etag.is_some_and(|etag| etag.contains('-')) {
                let error = b"<Error><Code>InvalidArgument</Code></Error>";
                return reply(&mut socket, 400, &[], error, false);
            }
            // Cloudflare ignores the usual condition for a copy.
            let must_be_new = match cloudflare {
                true => {
                    let condition = headers.get("cf-copy-destination-if-none-match");
                    condition.is_some_and(|v| v == "*")
                }
                false => must_be_new,
            };
            let mut state = state.lock().unwrap();
            let there = state.objects.contains_key(&(bucket.clone(), key.clone()));
            let source = (source_bucket.to_owned(), source_key.to_owned());
            let Some(mut copy) = at_first.or_else(|| state.objects.get(&source).cloned()) else {
                drop(state);
                return not_found(&mut socket);
            };
            if etag.is_some_and(|etag| *etag != copy.etag) {
                drop(state);
                return reply(&mut socket, 412, &[], FAILED, false);
            }
            let older = older.filter(|older| version == Some(generation(older).as_str()));
            let condition = match (google, cloudflare) {
                (true, _) => "x-goog-if-generation-match",
                (_, true) => "cf-copy-destination-if-match",
                _ => "if-match",
            };
            let id = (bucket.clone(), key.clone());
            if let Some((status, error)) = refusal(&state, &id, &headers, condition) {
                drop(state);
                return reply(&mut socket, status, &[], error, false);
            }
            if let Some(older) = older {
                copy = older;
            }
            if version.is_some_and(|version| version != generation(&copy)) {
                drop(state);
                let error = b"<Error><Code>NoSuchKey</Code></Error>";
                return reply(&mut socket, 404, &[], error, false);
            }
            if must_be_new && there {
                drop(state);
                let error = b"<Error><Code>PreconditionFailed</Code></Error>";
                return reply(&mut socket, 412, &[], error, false);
            }
            if headers
                .get("x-amz-metadata-directive")
                .is_some_and(|value| value == "REPLACE")
            {
                copy.headers = object_headers(&headers);
            }
            if google {
                // It only takes a moment if the class stays the same.
                let (old, new) = (class(&copy.headers, faults), class(&headers, faults));
                if old != new && copy.body.len() > 5 << 20 {
                    drop(state);
                    let error = b"<Error><Code>EntityTooLarge</Code></Error>";
                    return reply(&mut socket, 413, &[], error, false);
                }
                copy.headers
                    .insert("x-amz-storage-class".into(), new.into());
            }
            copy.last_modified = WRITE_TIME;
            let etag = copy.etag.clone();
            let others = changed && faults.lock().unwrap().counts_from_beginning;
            if !others {
                state.objects.insert((bucket, key), copy);
            }
            drop(state);
            if lose(&mut faults.lock().unwrap().lose_copies) {
                let error = b"<Error><Code>InternalError</Code></Error>";
                return reply(&mut socket, 500, &[], error, false);
            }
            let result = format!(
                "<CopyObjectResult><ETag>{}</ETag></CopyObjectResult>",
                xml_escape(&etag)
            );
            reply(&mut socket, 200, &[], result.as_bytes(), false);
        }
        "PUT" => {
            let change = {
                let mut faults = faults.lock().unwrap();
                let change = faults.before_put.take();
                if faults.changes_always {
                    faults.before_put = change;
                }
                change
            };
            if let Some(change) = change {
                change(&mut state.lock().unwrap());
            }
            let condition = match google {
                true => "x-goog-if-generation-match",
                false => "if-match",
            };
            let too_late = change.is_some() && faults.lock().unwrap().counts_puts_from_beginning;
            if let Some(md5) = headers.get("content-md5") {
                assert_eq!(*md5, content_md5(&body));
            }
            let mut state = state.lock().unwrap();
            let id = (bucket, key);
            if let Some((status, error)) = refusal(&state, &id, &headers, condition) {
                drop(state);
                return reply(&mut socket, status, &[], error, false);
            }
            if must_be_new && state.objects.contains_key(&id) {
                drop(state);
                return reply(
                    &mut socket,
                    412,
                    &[],
                    b"<Error><Code>PreconditionFailed</Code></Error>",
                    false,
                );
            }
            let etag = format!("\"{}\"", md5_hex(&body));
            if !too_late {
                let object = Stored {
                    body,
                    headers: object_headers(&headers),
                    etag: etag.clone(),
                    last_modified: WRITE_TIME,
                };
                state.objects.insert(id, object);
            }
            drop(state);
            if lose(&mut faults.lock().unwrap().lose_puts) {
                let error = b"<Error><Code>InternalError</Code></Error>";
                return reply(&mut socket, 500, &[], error, false);
            }
            reply(&mut socket, 200, &[("ETag".into(), etag)], b"", false);
        }
        "POST" if query.contains_key("uploads") => {
            let mut state = state.lock().unwrap();
            state.next_upload += 1;
            let id = format!("upload-{}", state.next_upload);
            let there = state.objects.get(&(bucket.clone(), key.clone()));
            let began_with = there.map(|object| object.etag.clone());
            state.uploads.insert(
                id.clone(),
                Upload {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    headers: object_headers(&headers),
                    parts: BTreeMap::new(),
                    checksums: BTreeMap::new(),
                    began_with,
                },
            );
            drop(state);
            let released = faults.lock().unwrap().hold_create.clone();
            wait_for_release(released);
            let xml = format!(
                "<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{}</Key><UploadId>{id}</UploadId></InitiateMultipartUploadResult>",
                xml_escape(&key)
            );
            reply(&mut socket, 200, &[], xml.as_bytes(), false);
        }
        "POST" if query.contains_key("uploadId") && faults.lock().unwrap().throttle_completion => {
            reply(
                &mut socket,
                429,
                &[("Retry-After".into(), "15".into())],
                b"<Error><Code>SlowDown</Code></Error>",
                false,
            );
        }
        "POST" if query.contains_key("uploadId") && refuses_to_complete(&key, state, faults) => {
            let slow_down = b"<Error><Code>SlowDown</Code></Error>";
            reply(&mut socket, 503, &[], slow_down, false);
        }
        "POST"
            if query.contains_key("uploadId") && faults.lock().unwrap().other_part().is_some() =>
        {
            let error = b"<Error><Code>InvalidPart</Code></Error>";
            reply(&mut socket, 400, &[], error, false);
        }
        "POST" if query.contains_key("uploadId") => {
            let xml = String::from_utf8(body).unwrap();
            state.lock().unwrap().completions.push(xml.clone());
            let numbers: Vec<u32> = xml
                .split("<PartNumber>")
                .skip(1)
                .map(|rest| rest.split('<').next().unwrap().parse().unwrap())
                .collect();
            let mut state = state.lock().unwrap();
            let counts_from_beginning = {
                let mut faults = faults.lock().unwrap();
                let change = faults.before_completion.take();
                if let Some(change) = change {
                    change(&mut state);
                }
                if faults.changes_always {
                    faults.before_completion = change;
                }
                faults.counts_from_beginning
            };
            let done = state.completed.get(&query["uploadId"]).cloned();
            if let Some(answer) = done.filter(|_| google) {
                drop(state);
                return reply(&mut socket, 200, &answer.0, answer.1.as_bytes(), false);
            }
            let Some(upload) = state.uploads.remove(&query["uploadId"]) else {
                // It was completed, and the answer got lost.
                assert!(state.completed.contains_key(&query["uploadId"]));
                drop(state);
                let error = b"<Error><Code>NoSuchUpload</Code></Error>";
                return reply(&mut socket, 404, &[], error, false);
            };
            assert_eq!(
                (upload.bucket.as_str(), upload.key.as_str()),
                (bucket.as_str(), key.as_str())
            );
            assert_eq!(
                numbers,
                upload.parts.keys().copied().collect::<Vec<_>>(),
                "complete names every uploaded part, in order"
            );
            let id = (bucket, key);
            let taken = must_be_new && state.objects.contains_key(&id);
            let taken = taken.then_some((412, FAILED));
            let refused = refusal(&state, &id, &headers, "if-match").filter(|_| !google);
            let mut refused = refused.or(taken);
            if std::mem::take(&mut faults.lock().unwrap().conflict) {
                state.spoiled.insert(query["uploadId"].clone());
            }
            if state.spoiled.contains(&query["uploadId"]) {
                let error = b"<Error><Code>ConditionalRequestConflict</Code></Error>";
                refused = Some((409, error));
            }
            if let Some((status, error)) = refused {
                // Only Cloudflare drops the upload then.
                if !cloudflare {
                    state.uploads.insert(query["uploadId"].clone(), upload);
                }
                drop(state);
                return reply(&mut socket, status, &[], error, false);
            }
            let mut digests = Vec::new();
            let mut contents = Vec::new();
            for part in upload.parts.values() {
                use md5::Digest as _;
                digests.extend(md5::Md5::digest(part));
                contents.extend_from_slice(part);
            }
            let mut etag = format!("\"{}-{}\"", md5_hex(&digests), upload.parts.len());
            if faults.lock().unwrap().empty_etags {
                etag = "\"\"".to_owned();
            }
            let object = Stored {
                body: contents,
                headers: upload.headers,
                etag: etag.clone(),
                last_modified: WRITE_TIME,
            };
            let mut fields = Vec::new();
            if google && !faults.lock().unwrap().omits_generation {
                fields.push(("x-goog-generation".to_owned(), generation(&object)));
            }
            let there = state.objects.get(&id).map(|object| &object.etag);
            if !counts_from_beginning || there == upload.began_with.as_ref() {
                state.objects.insert(id, object);
            }
            let xml = format!(
                "<CompleteMultipartUploadResult><ETag>{}</ETag></CompleteMultipartUploadResult>",
                xml_escape(&etag)
            );
            let answer = (fields.clone(), xml.clone());
            state.completed.insert(query["uploadId"].clone(), answer);
            drop(state);
            if lose(&mut faults.lock().unwrap().lose_completions) {
                let error = b"<Error><Code>InternalError</Code></Error>";
                return reply(&mut socket, 500, &[], error, false);
            }
            reply(&mut socket, 200, &fields, xml.as_bytes(), false);
        }
        "POST"
            if query.contains_key("delete") && own_form && !headers.contains_key("content-md5") =>
        {
            reply_checksum_required(&mut socket)
        }
        "POST" if query.contains_key("delete") => {
            let xml = String::from_utf8(body).unwrap();
            let mut response = String::from("<DeleteResult>");
            let mut state = state.lock().unwrap();
            for rest in xml.split("<Key>").skip(1) {
                let key = rest.split("</Key>").next().unwrap().replace("&amp;", "&");
                let key = match cloudflare {
                    true => at_cloudflare(&mut state, &bucket, &key, false),
                    false => key,
                };
                state.objects.remove(&(bucket.clone(), key.clone()));
                response.push_str(&format!(
                    "<Deleted><Key>{}</Key></Deleted>",
                    xml_escape(&key)
                ));
            }
            drop(state);
            response.push_str("</DeleteResult>");
            reply(&mut socket, 200, &[], response.as_bytes(), false);
        }
        "DELETE" if query.contains_key("uploadId") && faults.lock().unwrap().refuse_abort => {
            reply(
                &mut socket,
                403,
                &[],
                b"<Error><Code>AccessDenied</Code></Error>",
                false,
            );
        }
        "DELETE" if query.contains_key("uploadId") => {
            let mut state = state.lock().unwrap();
            let there = state.uploads.remove(&query["uploadId"]).is_some();
            state.aborted.push(key);
            drop(state);
            if !there && faults.lock().unwrap().forgets_uploads {
                let error = b"<Error><Code>NoSuchUpload</Code></Error>";
                return reply(&mut socket, 404, &[], error, false);
            }
            reply(&mut socket, 204, &[], b"", false);
        }
        "DELETE" if faults.lock().unwrap().refuse_delete => {
            let error = b"<Error><Code>AccessDenied</Code></Error>";
            reply(&mut socket, 403, &[], error, false);
        }
        "DELETE" => {
            let mut state = state.lock().unwrap();
            let id = (bucket, key);
            let version = query.get("versionId").filter(|_| google);
            let there = state.objects.get(&id);
            if google && there.is_none_or(|o| version.is_some_and(|v| *v != generation(o))) {
                drop(state);
                return not_found(&mut socket);
            }
            state.objects.remove(&id);
            drop(state);
            reply(&mut socket, 204, &[], b"", false);
        }
        _ => panic!("unexpected {method} {target}"),
    }
}

/// A syq command whose environment holds nothing from the test's own
/// AWS or SYQ_S3 settings.
fn syq(temp: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    for (name, _) in std::env::vars_os() {
        let name_bytes = name.as_encoded_bytes();
        if name_bytes.starts_with(b"AWS_") || name_bytes.starts_with(b"SYQ_S3_") {
            command.env_remove(name);
        }
    }
    command
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_CONFIG_FILE", temp.join("no-config"))
        .env("AWS_SHARED_CREDENTIALS_FILE", temp.join("no-credentials"))
        .env("XDG_CACHE_HOME", temp.join("cache"))
        .env(TREAT_HTTP_AS_HTTPS, "1")
        .current_dir(temp);
    command
}

/// Base64 secrets with `=` padding, which must never read as a prefix.
const SOURCE_SECRET: &str = "c291cmNlLXNlY3JldA==";
const DESTINATION_SECRET: &str = "ZGVzdGluYXRpb24tc2VjcmV0MQ=";

/// Settings for `src://` and `dst://` in variables alone, among settings
/// for prefixes these commands never use.
fn configure(command: &mut Command, source: &Store, destination: &Store) {
    command
        .env(
            "SYQ_S3_ENDPOINT",
            format!(
                "aws=https://unused.example|src={}|dst={}|b2=https://b2.example",
                source.address, destination.address
            ),
        )
        .env("SYQ_S3_REGION", "src=us-east-1|dst=auto|aws=eu-west-1")
        .env("SYQ_S3_PROFILE", "aws=prod|b2=backblaze")
        .env(
            "SYQ_S3_ACCESS_KEY_ID",
            "src=source-key|dst=destination-key|b2=unused",
        )
        .env(
            "SYQ_S3_SECRET_ACCESS_KEY",
            format!("src={SOURCE_SECRET}|dst={DESTINATION_SECRET}|b2=unused=="),
        )
        .env("SYQ_S3_RETRIES", "src=0|dst=0");
}

/// Give the copy a recovery cache it cannot use, so that nothing it saves
/// for a rerun reaches the disk.
fn without_cache(command: &mut Command, temp: &Path) {
    let blocked = temp.join("no-cache");
    std::fs::write(&blocked, b"not a directory").unwrap();
    command.env("XDG_CACHE_HOME", blocked);
}

/// The checkpoint databases in the copy's recovery cache.
fn databases(temp: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(temp.join("cache/syq/s3")) else {
        return Vec::new();
    };
    entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "sqlite")
        })
        .collect()
}

/// Start `command`, interrupt it once `ready` holds, and wait for it to
/// end. Returns its status, what it wrote to standard error, and how long
/// it took to stop.
fn interrupt(
    command: &mut Command,
    temp: &Path,
    ready: impl Fn() -> bool,
) -> (std::process::ExitStatus, String, Duration) {
    let errors = temp.join("interrupted-stderr");
    let mut child = command
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&errors).unwrap())
        .spawn_guarded()
        .unwrap();
    let text = || std::fs::read_to_string(&errors).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !ready() && std::time::Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "the copy ended early: {}",
            text()
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready(), "the copy never got as far as the test waits for");
    // Let the copy settle into its wait before interrupting it.
    thread::sleep(Duration::from_millis(300));
    let interrupted = std::time::Instant::now();
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if interrupted.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the copy kept waiting after it was interrupted");
        }
        thread::sleep(Duration::from_millis(10));
    };
    (status, text(), interrupted.elapsed())
}

const BIG: usize = 12 * 1024 * 1024 + 5;

fn big() -> Vec<u8> {
    (0..BIG).map(|i| (i * 7 % 251) as u8).collect()
}

fn source_store(big: &[u8]) -> Store {
    Store::start(
        "source-key",
        &[
            (
                "data",
                "logs/a.txt",
                b"alpha",
                &[
                    ("x-amz-meta-project", "archive"),
                    ("content-type", "text/plain"),
                ],
            ),
            ("data", "logs/big.bin", big, &[]),
            ("data", "logs/empty/", b"", &[]),
            ("data", "logs/sub/b.txt", b"bravo", &[]),
            ("data", "other/x.txt", b"outside", &[]),
        ],
    )
}

fn syq_metadata(stored: &Stored) -> BTreeMap<String, String> {
    stored
        .headers
        .iter()
        .filter_map(|(name, value)| {
            name.strip_prefix("x-amz-meta-syq-")
                .map(|name| (name.to_owned(), value.clone()))
        })
        .collect()
}

/// MinIO answers a request for one key of a directory with its marker, and says
/// that nothing follows.
#[test]
fn a_directory_marker_does_not_hide_the_objects_beside_it() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start(
        "source-key",
        &[
            ("data", "logs/a.txt", b"alpha", &[]),
            ("data", "logs/b.txt", b"bravo", &[]),
            ("data", "logs/c.txt", b"charlie", &[]),
        ],
    );
    let copy = |destination: &Store, divides: &str| {
        let mut command = syq(temp.path());
        configure(&mut command, &source, destination);
        command
            .args(["cp", "--no-progress"])
            .args(["--from", "src://data/logs", "--to", "dst://backup/logs"])
            .env("SYQ_TEST_S3_DIVIDE_LISTINGS", divides)
            .env("SYQ_TEST_S3_REPORT_PLAN", "1")
            .capture_output()
            .unwrap()
    };
    // The plan is made before the copy, or while the source is listed.
    for divides in ["0", source.address.as_str()] {
        let marker = [("backup", "logs/", b"".as_slice(), [].as_slice())];
        let destination = Store::start("destination-key", &marker);
        for written in [3, 0] {
            let before = destination.log().len();
            let output = copy(&destination, divides);
            let text = output_text(&output);
            assert!(output.status.success(), "{text}");
            // Only a debug build does the second, and says so.
            let streams = cfg!(debug_assertions) && divides != "0";
            assert_eq!(text.contains("copy plans as it lists"), streams, "{text}");
            let log = destination.log();
            let writes = log[before..].iter().filter(|request| request.writes());
            assert_eq!(writes.count(), written, "{divides} {text}");
        }
    }
}

#[test]
fn variables_configure_a_streaming_copy_between_two_services() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let copy = |extra: &[&str]| {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .args([
                "cp",
                "--no-progress",
                "--performance-tuning",
                "s3-part-size=5M",
            ])
            .args(["--from", "src://data/logs", "--to", "dst://backup/logs"])
            .args(extra)
            .capture_output()
            .unwrap()
    };
    let output = copy(&[]);
    assert!(output.status.success(), "{}", output_text(&output));
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(
            [
                "logs/a.txt",
                "logs/big.bin",
                "logs/empty/",
                "logs/sub/b.txt"
            ]
            .map(String::from)
        )
    );
    let a = destination.object("backup", "logs/a.txt").unwrap();
    assert_eq!(a.body, b"alpha");
    assert_eq!(a.headers["x-amz-meta-project"], "archive");
    assert_eq!(a.headers["content-type"], "text/plain");
    let metadata = syq_metadata(&a);
    assert_eq!(metadata["kind"], "file");
    assert_eq!(
        metadata["mtime"], "1735689600",
        "the source's Last-Modified time"
    );
    assert_eq!(metadata["blake3"], blake3::hash(b"alpha").to_hex().as_str());
    let copied = destination.object("backup", "logs/big.bin").unwrap();
    assert!(copied.body == big, "the large object arrived intact");
    assert!(copied.etag.ends_with("-3\""), "{}", copied.etag);
    assert_eq!(syq_metadata(&copied)["mtime"], "1735689600");
    assert_eq!(
        syq_metadata(&destination.object("backup", "logs/empty/").unwrap())["kind"],
        "dir"
    );

    // The large object took three ranged reads without If-Match (each response's
    // ETag is verified against the first) and three parts; new objects needed
    // no HEAD at either end.
    let reads: Vec<_> = source
        .log()
        .into_iter()
        .filter(|request| request.method == "GET" && request.key == "logs/big.bin")
        .collect();
    assert_eq!(reads.len(), 3, "{reads:?}");
    assert!(reads.iter().all(|r| r.headers.contains_key("range")));
    assert!(
        reads.iter().all(|r| !r.headers.contains_key("if-match")),
        "{reads:?}"
    );
    let log = destination.log();
    assert_eq!(
        log.iter()
            .filter(|r| r.method == "PUT" && r.query.contains_key("partNumber"))
            .count(),
        3
    );
    assert!(!log.iter().any(|r| r.method == "HEAD"), "{log:?}");
    // Planning checks once that no object is named like the prefix.
    assert!(!source
        .log()
        .iter()
        .any(|r| r.method == "HEAD" && r.key.starts_with("logs/")));
    assert!(!source.log().iter().any(|r| r.key == "other/x.txt"));

    // Nothing changed: the rerun compares and writes and reads nothing.
    source.clear_log();
    destination.clear_log();
    let output = copy(&[]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("Up to date") && output_text(&output).contains("4 matched"),
        "{}",
        output_text(&output)
    );
    assert!(
        !destination.log().iter().any(Request::writes),
        "{:?}",
        destination.log()
    );
    assert!(
        !source.log().iter().any(Request::reads_object),
        "{:?}",
        source.log()
    );

    // A dry run reports a changed object without reading or writing it;
    // --where narrows the copy; --prune removes what the source lacks.
    source.put("data", "logs/sub/b.txt", b"bravo, changed");
    destination.put("backup", "logs/stale.txt", b"stale");
    source.clear_log();
    destination.clear_log();
    let output = copy(&["--dry-run", "--prune"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(!destination.log().iter().any(Request::writes));
    assert!(!source.log().iter().any(Request::reads_object));
    assert!(destination.object("backup", "logs/stale.txt").is_some());
    let output = copy(&["--where", "src.size > 1MiB"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.object("backup", "logs/sub/b.txt").unwrap().body,
        b"bravo"
    );
    source.clear_log();
    destination.clear_log();
    let output = copy(&["--prune"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.object("backup", "logs/sub/b.txt").unwrap().body,
        b"bravo, changed"
    );
    // The listings showed that the sizes differ, which decides the copy.
    for log in [source.log(), destination.log()] {
        assert!(
            !log.iter()
                .any(|r| r.method == "HEAD" && r.key.ends_with("sub/b.txt")),
            "{log:?}"
        );
    }
    assert!(destination.object("backup", "logs/stale.txt").is_none());
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();
}

#[test]
fn prefixed_options_and_headers_reach_only_their_own_service() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(b"");
    let destination = Store::start("destination-key", &[]);
    let output = syq(temp.path())
        .env("SYQ_S3_ACCESS_KEY_ID", "src=source-key|dst=destination-key")
        .env(
            "SYQ_S3_SECRET_ACCESS_KEY",
            format!("src={SOURCE_SECRET}|dst={DESTINATION_SECRET}"),
        )
        .env(
            "SYQ_S3_HEADER",
            "src=X-Source-Variable: 1|dst=X-Destination-Variable: 1",
        )
        .env(
            "SYQ_S3_WRITE_HEADER",
            "dst=x-amz-server-side-encryption: AES256",
        )
        .args(["cp", "--no-progress"])
        .args(["--s3-endpoint", &format!("src={}", source.address)])
        .args(["--s3-endpoint", &format!("dst={}", destination.address)])
        .args(["--s3-region", "src=us-east-1", "--s3-region", "dst=auto"])
        .args(["--s3-retries", "src=1", "--s3-retries", "dst=2"])
        .args([
            "--s3-header",
            "src=X-Source: 1",
            "--s3-header",
            "dst=X-Destination: 1",
        ])
        .args(["--from", "src://data", "-C", "logs", "a.txt", "sub"])
        .args(["--to", "dst://backup", "--into", "copy"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(["copy/a.txt", "copy/sub/b.txt"].map(String::from))
    );
    for request in source.log() {
        assert!(
            request.headers.contains_key("x-source")
                && request.headers.contains_key("x-source-variable")
                && !request.headers.contains_key("x-destination")
                && !request.headers.contains_key("x-destination-variable")
                && !request.headers.contains_key("x-amz-server-side-encryption"),
            "{request:?}"
        );
    }
    for request in destination.log() {
        assert!(
            request.headers.contains_key("x-destination")
                && request.headers.contains_key("x-destination-variable")
                && !request.headers.contains_key("x-source"),
            "{request:?}"
        );
        let subresources = request.query.keys().filter(|name| *name != "x-id").count();
        let writes_object = (request.method == "PUT" && subresources == 0)
            || (request.method == "POST" && request.query.contains_key("uploads"));
        assert_eq!(
            request.headers.contains_key("x-amz-server-side-encryption"),
            writes_object,
            "{request:?}"
        );
    }
}

#[test]
fn the_aws_environment_reaches_only_s3_buckets() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("aws-key", &[("data", "logs/a.txt", b"alpha", &[])]);
    let destination = Store::start("destination-key", &[]);
    let ambient = |command: &mut Command| {
        command
            .env("AWS_ACCESS_KEY_ID", "aws-key")
            .env("AWS_SECRET_ACCESS_KEY", "aws-secret")
            .env("AWS_ENDPOINT_URL", &source.address)
            .env("AWS_REGION", "us-east-1")
            .env("SYQ_S3_ENDPOINT", format!("r2={}", destination.address))
            .env("SYQ_S3_ACCESS_KEY_ID", "r2=destination-key")
            .env(
                "SYQ_S3_SECRET_ACCESS_KEY",
                format!("r2={DESTINATION_SECRET}"),
            );
    };
    let mut command = syq(temp.path());
    ambient(&mut command);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--from",
            "s3://data/logs",
            "--to",
            "r2://backup/logs",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.object("backup", "logs/a.txt").unwrap().body,
        b"alpha"
    );
    // And back, from the custom prefix to the AWS configuration.
    let mut command = syq(temp.path());
    ambient(&mut command);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--from",
            "r2://backup/logs",
            "--to",
            "s3://data/restored",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        source.object("data", "restored/a.txt").unwrap().body,
        b"alpha"
    );
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();

    // A custom prefix without settings of its own takes nothing from the
    // AWS environment: it is refused before any request.
    let requests = source.log().len();
    let mut command = syq(temp.path());
    command
        .env("AWS_ACCESS_KEY_ID", "aws-key")
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret")
        .env("AWS_ENDPOINT_URL", &source.address);
    let output = command
        .args(["ls", "--on", "r2://data"])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output_text(&output).contains("r2://BUCKET names a storage service that is not configured"),
        "{}",
        output_text(&output)
    );
    assert_eq!(source.log().len(), requests);
}

#[test]
fn bucket_paths_select_key_prefixes_for_every_command() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(b"");
    let destination = Store::start("destination-key", &[]);
    let run = |args: &[&str]| {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command.args(args).capture_output().unwrap()
    };
    // With operands, the path is -C; the destination path is --into.
    let output = run(&[
        "cp",
        "--no-progress",
        "--from",
        "src://data/logs",
        "a.txt",
        "sub",
        "--to",
        "dst://backup/x/",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(["x/a.txt", "x/sub/b.txt"].map(String::from))
    );
    // A download: without operands, the contents of the path.
    let output = run(&[
        "cp",
        "--no-progress",
        "--from",
        "dst://backup/x",
        "--into",
        "local",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        std::fs::read(temp.path().join("local/a.txt")).unwrap(),
        b"alpha"
    );
    assert_eq!(
        std::fs::read(temp.path().join("local/sub/b.txt")).unwrap(),
        b"bravo"
    );
    // An upload into a path.
    let output = run(&[
        "cp",
        "--no-progress",
        "local",
        "--to",
        "src://data/uploaded",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(source.object("data", "uploaded/local/sub/b.txt").is_some());

    let printed = |output: &Output| -> Vec<String> {
        assert!(output.status.success(), "{}", output_text(output));
        let mut lines: Vec<String> = String::from_utf8(output.stdout.clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines.sort();
        lines
    };
    assert_eq!(
        printed(&run(&["ls", "--on", "dst://backup/x"])),
        ["a.txt", "sub"]
    );
    assert_eq!(
        printed(&run(&["find", "--on", "dst://backup/x"])),
        ["a.txt", "sub", "sub/b.txt"]
    );
    let output = run(&[
        "rm",
        "--no-progress",
        "--on",
        "dst://backup/x",
        "--src-non-dir",
        "a.txt",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(["x/sub/b.txt".to_owned()])
    );

    for (args, message) in [
        (
            &["cp", "--from", "src://data/logs", "-C", "other", "a.txt", "--to", "dst://backup"][..],
            "--from src://data/logs already sets the key prefix",
        ),
        (
            &["cp", "--from", "src://data/logs", "--srcs-in", "sub", "--to", "dst://backup"],
            "already selects the contents",
        ),
        (
            &["cp", "--from", "src://data", "a.txt", "--to", "dst://backup/x", "--into", "y"],
            "--to dst://backup/x already places the copy into \"x\"; pass --into with --to dst://backup",
        ),
        (
            &["cp", "--from", "src://data", "a.txt", "--to", "dst://backup/x", "--as", "y"],
            "pass --as with --to dst://backup",
        ),
        (&["ls", "--on", "dst://backup/x", "-C", "y"], "--on dst://backup/x already sets the key prefix"),
        (&["cp", "--from", "src://data/a//b", "--to", "dst://backup"], "invalid key prefix"),
    ] {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output_text(&output).contains(message), "{args:?}: {}", output_text(&output));
    }
}

#[test]
fn failed_parts_abort_the_upload_and_changed_sources_are_detected() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let copy = || {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .args([
                "cp",
                "--no-progress",
                "--performance-tuning",
                "s3-part-size=5M",
            ])
            .args([
                "--from",
                "src://data/logs",
                "big.bin",
                "--to",
                "dst://backup",
            ]);
        command
    };
    destination.faults.lock().unwrap().fail_part = Some(2);
    let output = copy().capture_output().unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(
        summary.contains("Copy incomplete") && !summary.contains("Copied "),
        "{summary}"
    );
    assert!(
        output_text(&output).contains("injected part failure"),
        "{}",
        output_text(&output)
    );
    {
        let state = destination.state.lock().unwrap();
        assert_eq!(state.aborted, ["big.bin"]);
        assert!(state.uploads.is_empty(), "no parts stay behind");
    }
    assert!(destination.object("backup", "big.bin").is_none());
    // A rerun would fail the same way, so nothing is kept for one: neither
    // the upload nor a record of it.
    assert!(databases(temp.path()).is_empty());

    destination.faults.lock().unwrap().fail_part = None;
    source.faults.lock().unwrap().change_after_get = Some("logs/big.bin".into());
    // Else all parts can be read before the change.
    let output = copy()
        .arg("--performance-tuning=s3-parts-per-object=1")
        .capture_output()
        .unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("changed during the copy"),
        "{}",
        output_text(&output)
    );
    assert_eq!(destination.state.lock().unwrap().aborted.len(), 2);
    assert!(destination.object("backup", "big.bin").is_none());
    assert!(databases(temp.path()).is_empty());

    // The next run copies the object as it now is.
    let output = copy().capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.object("backup", "big.bin").unwrap().body,
        source.object("data", "logs/big.bin").unwrap().body
    );
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();
}

/// The destination can get a part twice if one try had no answer, and have another one in the end
/// than it has confirmed. A rerun then only sends that part again.
#[test]
fn a_part_that_came_late_is_all_that_a_rerun_sends() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let copy = || {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .args(["cp", "--no-progress"])
            .args(["--performance-tuning", "s3-part-size=5M"])
            .args(["--s3-retries", "dst=2"])
            .args(["--from", "src://data/logs", "big.bin"])
            .args(["--to", "dst://backup"]);
        command.capture_output().unwrap()
    };
    let parts = || {
        let log = destination.log();
        let parts = log.iter().filter(|request| request.method == "PUT");
        parts
            .filter_map(|request| request.query.get("partNumber").cloned())
            .collect::<Vec<_>>()
    };
    destination.faults.lock().unwrap().late_part = Some((2, 0));
    let output = copy();
    assert!(!output.status.success(), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(text.contains("InvalidPart"), "{text}");
    assert!(destination.state.lock().unwrap().aborted.is_empty());
    let before = parts().len();
    let output = copy();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(parts()[before..], ["2"]);
    assert_eq!(destination.object("backup", "big.bin").unwrap().body, big);
}

#[test]
fn one_prefix_on_both_sides_copies_inside_the_service() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(b"0123456789");
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--from",
            "src://data/logs",
            "--to",
            "src://copy/logs",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        source.object("copy", "logs/sub/b.txt").unwrap().body,
        b"bravo"
    );
    assert!(
        !source.log().iter().any(Request::reads_object),
        "a copy inside one service never reads object contents"
    );
    assert!(source
        .log()
        .iter()
        .any(|request| request.headers.contains_key("x-amz-copy-source")));
    assert!(destination.log().is_empty());
}

#[test]
fn unconfigured_prefixes_and_ambiguous_options_are_refused() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(b"");
    let destination = Store::start("destination-key", &[]);
    for (args, message) in [
        (
            &["ls", "--on", "zz://bucket"][..],
            "zz://BUCKET names a storage service that is not configured",
        ),
        (
            &[
                "cp",
                "--from",
                "src://data",
                "a",
                "--to",
                "dst://backup",
                "--s3-region",
                "us-east-1",
            ],
            "--s3-region without a prefix is ambiguous between src:// and dst://",
        ),
        (
            &[
                "cp",
                "--from",
                "src://data",
                "a",
                "--to",
                "dst://backup",
                "--s3-endpoint",
                "b2=https://b2.example",
            ],
            "--s3-endpoint b2=...: this command uses no b2:// bucket",
        ),
        (
            &[
                "cp",
                "--from",
                "src://data",
                "a",
                "--to",
                "dst://backup",
                "--s3-header",
                "dst=Content-Type: text/plain",
            ],
            "is not supported for S3-to-S3 copies",
        ),
    ] {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        let output = command.args(args).capture_output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(
            output_text(&output).contains(message),
            "{args:?}: {}",
            output_text(&output)
        );
    }
    assert!(source.log().is_empty() && destination.log().is_empty());
}

fn base64_sha256(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(bytes))
}

#[test]
fn moves_between_prefixes_remove_sources_with_the_settings_the_copy_used() {
    let temp = crate::test_support::tempdir().unwrap();
    let seeds: [Seed<'_>; 3] = [
        ("data", "logs/a.txt", b"alpha", &[]),
        ("data", "logs/sub/b.txt", b"bravo", &[]),
        ("data", "keep.txt", b"keep", &[]),
    ];
    // Options naming the destination's prefix do not reach the removal,
    // which names only the source's.
    let source = Store::start("source-key", &seeds);
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args([
            "mv",
            "--no-progress",
            "--from",
            "src://data",
            "--src-dir",
            "logs",
        ])
        .args(["--to", "dst://backup", "--into", "moved"])
        .args(["--s3-region", "src=us-east-1", "--s3-region", "dst=auto"])
        .args(["--s3-header", "src=X-Pipe: a|b"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(source.keys("data"), BTreeSet::from(["keep.txt".to_owned()]));
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(["moved/logs/a.txt", "moved/logs/sub/b.txt"].map(String::from))
    );
    // The removal's requests carry the header, | and all.
    let log = source.log();
    assert!(log.iter().any(Request::writes), "{log:?}");
    assert!(
        log.iter()
            .all(|r| r.headers.get("x-pipe").map(String::as_str) == Some("a|b")),
        "{log:?}"
    );
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();

    // Unprefixed variables that configure s3:// in the copy must not
    // configure the source's prefix in the removal, which names only it:
    // here they would replace the source profile's keys with another
    // account's.
    let source = Store::start("source-key", &seeds);
    let aws = Store::start("aws-key", &[]);
    let config = temp.path().join("aws-config");
    std::fs::write(
        &config,
        "[profile source-account]\naws_access_key_id = source-key\naws_secret_access_key = source-secret\n",
    )
    .unwrap();
    let output = syq(temp.path())
        .env("AWS_CONFIG_FILE", &config)
        .env(
            "SYQ_S3_ENDPOINT",
            format!("src={}|{}", source.address, aws.address),
        )
        .env("SYQ_S3_REGION", "us-east-1")
        .env("SYQ_S3_ACCESS_KEY_ID", "aws-key")
        .env("SYQ_S3_SECRET_ACCESS_KEY", "YXdzLXNlY3JldA==")
        .env("SYQ_S3_PROFILE", "src=source-account")
        .args([
            "mv",
            "--no-progress",
            "--from",
            "src://data",
            "--src-dir",
            "logs",
        ])
        .args(["--to", "s3://backup", "--into", "moved"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(source.keys("data"), BTreeSet::from(["keep.txt".to_owned()]));
    assert_eq!(
        aws.keys("backup"),
        BTreeSet::from(["moved/logs/a.txt", "moved/logs/sub/b.txt"].map(String::from))
    );
    source.assert_only_own_credentials();
    aws.assert_only_own_credentials();
}

#[test]
fn two_prefixes_naming_one_bucket_cannot_overlap() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = Store::start(
        "one-key",
        &[
            ("data", "logs/a.txt", b"alpha", &[]),
            ("data", "logs/b.txt", b"bravo", &[]),
        ],
    );
    let run = |args: &[&str]| {
        syq(temp.path())
            .env(
                "SYQ_S3_ENDPOINT",
                format!("a={}|b={}/", store.address, store.address),
            )
            .env("SYQ_S3_ACCESS_KEY_ID", "a=one-key|b=one-key")
            .env("SYQ_S3_SECRET_ACCESS_KEY", "a=c2VjcmV0|b=c2VjcmV0")
            .args(args)
            .capture_output()
            .unwrap()
    };
    let before = store.keys("data");
    for args in [
        &[
            "cp",
            "--no-progress",
            "--from",
            "a://data/logs",
            "--to",
            "b://data/logs/inner",
        ][..],
        &[
            "cp",
            "--no-progress",
            "--from",
            "a://data",
            "logs",
            "--to",
            "b://data",
            "--into",
            "logs",
            "--prune",
        ],
        &[
            "mv",
            "--no-progress",
            "--from",
            "a://data",
            "--src-dir",
            "logs",
            "--to",
            "b://data",
            "--into",
            "logs/inner",
        ],
    ] {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            output_text(&output).contains("overlap"),
            "{args:?}: {}",
            output_text(&output)
        );
        assert_eq!(store.keys("data"), before, "{args:?}");
    }
    assert!(
        !store.log().iter().any(Request::writes),
        "{:?}",
        store.log()
    );
    // Keys that do not overlap still copy, within the one bucket.
    let output = run(&[
        "cp",
        "--no-progress",
        "--from",
        "a://data/logs",
        "--to",
        "b://data/copy",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(store.object("data", "copy/a.txt").unwrap().body, b"alpha");
}

/// Nothing tells that two endpoints lead to one bucket, as the public and the
/// internal address of a service do, but that both have the same objects.
#[test]
fn one_bucket_behind_two_endpoints_is_noticed_before_anything_is_deleted() {
    for (args, copies) in [
        (
            &[
                "mv",
                "--from",
                "a://data",
                "--srcs-in",
                "logs",
                "--to",
                "b://data/logs",
            ][..],
            false,
        ),
        (
            &[
                "mv",
                "--from",
                "a://data",
                "--srcs-in",
                "logs",
                "--to",
                "b://data/logs/sub",
            ],
            false,
        ),
        // The copies are made, and the sources are what `--prune` finds beside them.
        (
            &[
                "cp",
                "--prune",
                "--from",
                "a://data/logs/sub",
                "--to",
                "b://data/logs",
            ],
            true,
        ),
        (
            &[
                "cp",
                "--prune-before",
                "--from",
                "a://data/logs/sub",
                "--to",
                "b://data/logs",
            ],
            false,
        ),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let store = Store::start(
            "one-key",
            &[
                ("data", "logs/a.txt", b"alpha", &[]),
                ("data", "logs/sub/b.txt", b"bravo", &[]),
            ],
        );
        let before = store.keys("data");
        let other_name = store.address.replace("127.0.0.1", "localhost");
        assert_ne!(other_name, store.address);
        let output = syq(temp.path())
            .env(
                "SYQ_S3_ENDPOINT",
                format!("a={}|b={other_name}", store.address),
            )
            .env("SYQ_S3_ACCESS_KEY_ID", "a=one-key|b=one-key")
            .env("SYQ_S3_SECRET_ACCESS_KEY", "a=c2VjcmV0|b=c2VjcmV0")
            .args(args)
            .arg("--no-progress")
            .capture_output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(
            output_text(&output).contains("one bucket under two names"),
            "{args:?}: {}",
            output_text(&output)
        );
        let after = store.keys("data");
        assert!(after.is_superset(&before), "{args:?}: {after:?}");
        assert_eq!(after != before, copies, "{args:?}: {after:?}");
    }
}

/// The same keys in two buckets are no reason to refuse.
#[test]
fn a_move_replaces_an_older_object_at_the_same_key_of_another_service() {
    let temp = crate::test_support::tempdir().unwrap();
    let from = Store::start("a-key", &[("data", "logs/a.txt", b"alpha", &[])]);
    let to = Store::start("b-key", &[("data", "logs/a.txt", b"older", &[])]);
    let output = syq(temp.path())
        .env(
            "SYQ_S3_ENDPOINT",
            format!("a={}|b={}", from.address, to.address),
        )
        .env("SYQ_S3_ACCESS_KEY_ID", "a=a-key|b=b-key")
        .env("SYQ_S3_SECRET_ACCESS_KEY", "a=c2VjcmV0|b=c2VjcmV0")
        .args([
            "mv",
            "--no-progress",
            "--from",
            "a://data",
            "--srcs-in",
            "logs",
            "--to",
            "b://data/logs",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(from.keys("data").is_empty());
    assert_eq!(to.object("data", "logs/a.txt").unwrap().body, b"alpha");
}

/// The URL of `store` under an AWS endpoint's host name, which debug builds
/// resolve to the loopback address when told to.
#[cfg(debug_assertions)]
fn aws_named(store: &Store, host: &str) -> String {
    let port = store.address.rsplit_once(':').unwrap().1;
    format!("http://{host}:{port}")
}

#[cfg(debug_assertions)]
const AWS_REGIONAL: &str = "s3.us-east-1.amazonaws.com";
#[cfg(debug_assertions)]
const AWS_INTERFACE: &str = "bucket.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com";
#[cfg(debug_assertions)]
const AWS_CHINA: &str = "s3.cn-north-1.amazonaws.com.cn";
#[cfg(debug_assertions)]
const AWS_CHINA_INTERFACE: &str =
    "bucket.vpce-1a2b3c4d-5e6f.s3.cn-northwest-1.vpce.amazonaws.com.cn";
#[cfg(debug_assertions)]
const AWS_EUSC: &str = "s3.eusc-de-east-1.amazonaws.eu";
#[cfg(debug_assertions)]
const AWS_EUSC_INTERFACE: &str = "bucket.vpce-1a2b3c4d-5e6f.s3.eusc-de-east-1.vpce.amazonaws.eu";

/// A regional endpoint and a VPC interface endpoint of one AWS partition
/// reach one bucket, in the China and European Sovereign Cloud partitions as
/// in the standard one, so keys that overlap are refused before `cp` writes or
/// `mv` removes anything.
#[cfg(debug_assertions)]
#[test]
fn two_aws_endpoints_of_one_partition_name_one_bucket() {
    for (regional, interface) in [
        (AWS_REGIONAL, AWS_INTERFACE),
        (AWS_INTERFACE, AWS_REGIONAL),
        (AWS_CHINA, AWS_CHINA_INTERFACE),
        (AWS_EUSC, AWS_EUSC_INTERFACE),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let store = Store::start(
            "one-key",
            &[
                ("data", "logs/a.txt", b"alpha", &[]),
                ("data", "logs/b.txt", b"bravo", &[]),
            ],
        );
        let run = |args: &[&str]| {
            syq(temp.path())
                .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1")
                .env(
                    "SYQ_S3_ENDPOINT",
                    format!(
                        "a={}|b={}",
                        aws_named(&store, regional),
                        aws_named(&store, interface)
                    ),
                )
                .env("SYQ_S3_ACCESS_KEY_ID", "a=one-key|b=one-key")
                .env("SYQ_S3_SECRET_ACCESS_KEY", "a=c2VjcmV0|b=c2VjcmV0")
                .args(args)
                .capture_output()
                .unwrap()
        };
        let before = store.keys("data");
        for args in [
            &[
                "cp",
                "--no-progress",
                "--from",
                "a://data/logs",
                "--to",
                "b://data/logs/inner",
            ][..],
            &[
                "cp",
                "--no-progress",
                "--from",
                "a://data",
                "logs",
                "--to",
                "b://data",
                "--into",
                "logs",
                "--prune",
            ],
            &[
                "mv",
                "--no-progress",
                "--from",
                "a://data",
                "--src-dir",
                "logs",
                "--to",
                "b://data",
                "--into",
                "logs/inner",
            ],
            // Moving a directory onto itself would remove its only copy.
            &[
                "mv",
                "--no-progress",
                "--from",
                "a://data",
                "--src-dir",
                "logs",
                "--to",
                "b://data",
                "--into",
                "logs",
            ],
        ] {
            let output = run(args);
            assert!(!output.status.success(), "{regional} {args:?}");
            assert!(
                output_text(&output).contains("overlap"),
                "{regional} {args:?}: {}",
                output_text(&output)
            );
            assert_eq!(store.keys("data"), before, "{regional} {args:?}");
        }
        assert!(
            !store.log().iter().any(Request::writes),
            "{regional}: {:?}",
            store.log()
        );
        // The names reach the store: keys that do not overlap still copy.
        let output = run(&[
            "cp",
            "--no-progress",
            "--from",
            "a://data/logs",
            "--to",
            "b://data/copy",
        ]);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(store.object("data", "copy/a.txt").unwrap().body, b"alpha");
    }
}

/// Buckets of one name in two AWS partitions are two buckets: the same keys
/// copy and move from one to the other.
#[cfg(debug_assertions)]
#[test]
fn aws_partitions_never_share_a_bucket() {
    let temp = crate::test_support::tempdir().unwrap();
    let seed: &[Seed<'_>] = &[
        ("data", "logs/a.txt", b"alpha", &[]),
        ("data", "logs/b.txt", b"bravo", &[]),
    ];
    let standard = Store::start("standard-key", seed);
    let china = Store::start("china-key", &[]);
    let run = |args: &[&str]| {
        syq(temp.path())
            .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1")
            .env(
                "SYQ_S3_ENDPOINT",
                format!(
                    "aws={}|cn={}",
                    aws_named(&standard, AWS_INTERFACE),
                    aws_named(&china, AWS_CHINA)
                ),
            )
            .env("SYQ_S3_ACCESS_KEY_ID", "aws=standard-key|cn=china-key")
            .env("SYQ_S3_SECRET_ACCESS_KEY", "aws=c2VjcmV0|cn=c2VjcmV0")
            .args(args)
            .capture_output()
            .unwrap()
    };
    let output = run(&[
        "cp",
        "--no-progress",
        "--from",
        "aws://data/logs",
        "--to",
        "cn://data/logs",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(china.object("data", "logs/a.txt").unwrap().body, b"alpha");
    assert_eq!(china.keys("data"), standard.keys("data"));
    let output = run(&[
        "mv",
        "--no-progress",
        "--from",
        "aws://data",
        "--src-dir",
        "logs",
        "--to",
        "cn://data",
        "--into",
        "logs",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        standard.keys("data").is_empty(),
        "{:?}",
        standard.keys("data")
    );
    assert_eq!(china.object("data", "logs/b.txt").unwrap().body, b"bravo");
    standard.assert_only_own_credentials();
    china.assert_only_own_credentials();
}

#[test]
fn profiles_of_other_prefixes_never_take_credentials_from_the_aws_environment() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", &[("data", "a.txt", b"alpha", &[])]);
    let config = temp.path().join("aws-config");
    std::fs::write(
        &config,
        "[profile ambient]\ncredential_source = Environment\nrole_arn = arn:aws:iam::123456789012:role/copy\n\
         [profile chained]\nsource_profile = ambient\nrole_arn = arn:aws:iam::123456789012:role/copy\n",
    )
    .unwrap();
    for profile in ["src=ambient", "src=chained"] {
        let output = syq(temp.path())
            .env("AWS_CONFIG_FILE", &config)
            .env("AWS_ACCESS_KEY_ID", "source-key")
            .env("AWS_SECRET_ACCESS_KEY", "source-secret")
            .env("SYQ_S3_ENDPOINT", format!("src={}", source.address))
            .args(["ls", "--on", "src://data", "--s3-profile", profile])
            .capture_output()
            .unwrap();
        assert!(!output.status.success(), "{profile}");
        assert!(
            output_text(&output).contains("credential_source = Environment"),
            "{profile}: {}",
            output_text(&output)
        );
    }
    assert!(source.log().is_empty());
}

#[test]
fn transfer_checks_send_checksums_and_choose_the_stored_hash() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--performance-tuning",
            "s3-part-size=5M",
        ])
        .args(["--integrity-checking=transfer=sha256"])
        .args([
            "--from",
            "src://data/logs",
            "a.txt",
            "big.bin",
            "--to",
            "dst://backup",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let log = destination.log();
    let put = log
        .iter()
        .find(|r| r.method == "PUT" && r.key == "a.txt")
        .unwrap();
    assert_eq!(
        put.headers["x-amz-checksum-sha256"],
        base64_sha256(b"alpha")
    );
    let stored = destination.object("backup", "a.txt").unwrap();
    let metadata = syq_metadata(&stored);
    assert_eq!(metadata["hash-algorithm"], "sha256");
    let sha256: String = {
        use sha2::Digest as _;
        sha2::Sha256::digest(b"alpha")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert_eq!(metadata["hash"], sha256);
    let start = log
        .iter()
        .find(|r| r.method == "POST" && r.query.contains_key("uploads"))
        .unwrap();
    assert_eq!(start.headers["x-amz-checksum-algorithm"], "SHA256");
    let parts: Vec<_> = log
        .iter()
        .filter(|r| r.query.contains_key("partNumber"))
        .collect();
    assert_eq!(parts.len(), 3);
    for part in parts {
        let number: usize = part.query["partNumber"].parse().unwrap();
        let start = (number - 1) * 5 * 1024 * 1024;
        let end = (start + 5 * 1024 * 1024).min(big.len());
        assert_eq!(
            part.headers["x-amz-checksum-sha256"],
            base64_sha256(&big[start..end]),
            "part {number}"
        );
    }
    let completion = destination.state.lock().unwrap().completions[0].clone();
    assert_eq!(
        completion.matches("<ChecksumSHA256>").count(),
        3,
        "{completion}"
    );
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
}

#[test]
fn one_request_ceiling_covers_both_services() {
    let temp = crate::test_support::tempdir().unwrap();
    let keys: Vec<String> = (0..16).map(|i| format!("small/{i:02}")).collect();
    let seeds: Vec<Seed<'_>> = keys
        .iter()
        .map(|key| ("data", key.as_str(), &b"tiny"[..], &[][..]))
        .collect();
    let copy = |limit: Option<&str>| {
        let concurrency = Arc::new(Concurrency::default());
        let source = Store::start_counting("source-key", &seeds, Some(concurrency.clone()));
        let destination = Store::start_counting("destination-key", &[], Some(concurrency.clone()));
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        let output = command
            .args([
                "cp",
                "--no-progress",
                "--from",
                "src://data/small",
                "--to",
                "dst://backup",
            ])
            .args(limit.map(|limit| format!("--resource-limits=s3-requests={limit}")))
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(destination.keys("backup").len(), 16);
        concurrency.most.load(Ordering::SeqCst)
    };
    // Without a ceiling, reads and writes overlap freely.
    assert!(copy(None) > 2);
    let most = copy(Some("2"));
    assert!(most <= 2, "{most} requests at once across both services");
}

// An interrupted copy leaves its multipart upload for a rerun to go on with
// when the upload is saved in the recovery cache, as an interrupted upload
// of a file does (`resume`). One that could not be saved is aborted, within
// the grace that cancellation leaves it: nothing would find it again.
#[test]
fn cancelling_during_a_retry_wait_aborts_an_upload_that_was_not_saved() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    // The second part's read is throttled with a 15-second Retry-After.
    source.faults.lock().unwrap().throttle_range_from = Some(5 * 1024 * 1024);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    without_cache(&mut command, temp.path());
    command
        .env("SYQ_S3_RETRIES", "src=3|dst=0")
        .args([
            "cp",
            "--no-progress",
            "--performance-tuning",
            "s3-part-size=5M",
        ])
        .args([
            "--from",
            "src://data/logs",
            "big.bin",
            "--to",
            "dst://backup",
        ]);
    let (status, text, stopped) = interrupt(&mut command, temp.path(), || {
        source.log().iter().any(|r| {
            r.headers
                .get("range")
                .is_some_and(|range| range.starts_with("bytes=5242880-"))
        })
    });
    assert!(!status.success());
    assert!(stopped < Duration::from_secs(8), "{stopped:?}");
    assert_eq!(
        text.matches("cannot use the recovery cache").count(),
        1,
        "{text}"
    );
    let state = destination.state.lock().unwrap();
    assert_eq!(state.aborted, ["big.bin"]);
    assert!(state.uploads.is_empty());
    assert!(!state.objects.keys().any(|(_, key)| key == "big.bin"));
}

#[test]
fn copied_symlinks_report_their_kind() {
    let temp = crate::test_support::tempdir().unwrap();
    let link: &[(&str, &str)] = &[
        ("x-amz-meta-syq-format", "1"),
        ("x-amz-meta-syq-kind", "symlink"),
        ("x-amz-meta-syq-mode", "511"),
        ("x-amz-meta-syq-uid", "1000"),
        ("x-amz-meta-syq-gid", "1000"),
        ("x-amz-meta-syq-mtime", "1700000000"),
        ("x-amz-meta-syq-mtime-nsec", "0"),
    ];
    let source = Store::start(
        "source-key",
        &[
            ("data", "tree/link", b"target", link),
            ("data", "tree/file", b"contents", &[]),
        ],
    );
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args(["cp", "--no-progress", "--results", "results.jsonl"])
        .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let records = parsed_results(temp.path());
    let kind = |dst: &str| {
        records
            .iter()
            .find(|r| r["type"] == "operation_result" && r["dst"]["value"] == dst)
            .map(|r| (r["kind"].clone(), r["action"].clone()))
            .unwrap_or_else(|| panic!("{dst}: {records:?}"))
    };
    assert_eq!(
        kind("tree/link"),
        ("symlink".into(), "create_symlink".into())
    );
    assert_eq!(kind("tree/file"), ("file".into(), "transfer_file".into()));
    assert_eq!(
        syq_metadata(&destination.object("backup", "tree/link").unwrap())["kind"],
        "symlink"
    );
}

/// If syq loses track of an object, and nothing can happen any more, the copy ends with an
/// error and asks for a report. What else there was to copy is copied.
#[cfg(debug_assertions)]
#[test]
fn a_copy_ends_when_nothing_can_happen_any_more() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
    let set_mode = |path: &Path, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap()
    };
    let routes = [
        ("upload", ["tree", "dst://backup/tree"], "tree/b"),
        ("download", ["src://data/tree", "copied"], "tree/b"),
        // It has this answer, but never reads it.
        (
            "download",
            ["src://data/tree", "copied"],
            "the answer for tree/b",
        ),
        (
            "between_buckets",
            ["src://data/tree", "dst://backup/tree"],
            "tree/b",
        ),
    ];
    thread::scope(|scope| {
        for (route, [from, to], forgotten) in routes {
            scope.spawn(move || {
                let temp = crate::test_support::tempdir().unwrap();
                std::fs::create_dir(temp.path().join("tree")).unwrap();
                for name in ["a", "b", "c"] {
                    std::fs::write(temp.path().join("tree").join(name), name).unwrap();
                }
                let objects =
                    ["tree/a", "tree/b", "tree/c"].map(|key| ("data", key, &b"x"[..], &[][..]));
                let source = Store::start("source-key", &objects);
                let destination = Store::start("destination-key", &[]);
                let mut command = syq(temp.path());
                configure(&mut command, &source, &destination);
                command.args(["cp", "--no-progress", "--results", "results.jsonl"]);
                match route {
                    "upload" => command.args(["--srcs-in", from, "--to", to]),
                    "download" => {
                        // Where syq may write only for the time of the copy.
                        std::fs::create_dir(temp.path().join(to)).unwrap();
                        set_mode(&temp.path().join(to), 0o500);
                        command.args(["--from", from, "--into", to, "--widen-dirs=all"])
                    }
                    _ => command.args(["--from", from, "--to", to]),
                };
                command.env("SYQ_TEST_S3_FORGETS", forgotten);
                command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "10");
                let output = command.capture_output().unwrap();
                let text = output_text(&output);
                assert_eq!(output.status.code(), Some(1), "{route}: {text}");
                let link = "#event=copy-stuck&at=src/s3/transfer.rs:";
                assert_eq!(text.matches(link).count(), 1, "{route}: {text}");
                let details = format!("&s3={route}&planned=yes&files=1&tasks=");
                assert!(text.contains(&details), "{route}: {text}");
                assert!(
                    text.contains("another file for --results"),
                    "{route}: {text}"
                );
                let there = |name: &str| match route {
                    "download" => temp.path().join("copied").join(name).exists(),
                    _ => destination
                        .object("backup", &format!("tree/{name}"))
                        .is_some(),
                };
                assert_eq!(
                    ["a", "b", "c"].map(there),
                    [true, false, true],
                    "{route}: {text}"
                );
                if route == "download" {
                    let directory = temp.path().join(to);
                    let mode = directory.metadata().unwrap().mode() & 0o777;
                    set_mode(&directory, 0o700);
                    assert_eq!(mode, 0o500, "{text}");
                }
                let records = parsed_results(temp.path());
                let last = records.last().unwrap();
                assert_eq!(
                    (&last["type"], &last["exit_code"]),
                    (&"result".into(), &1.into())
                );
            });
        }
    });
}

/// A copy in which nothing can happen any more ends after a signal as well, even if whoever
/// writes its mapping goes on. And it is noticed if the answer that nobody reads is to a
/// request that was refused before.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_lost_track_ends_after_a_signal_and_after_a_refusal() {
    use std::io::Write as _;
    use std::process::Stdio;
    thread::scope(|scope| {
        scope.spawn(|| {
            let temp = crate::test_support::tempdir().unwrap();
            let keys: Vec<_> = (0..100).map(|n| format!("{n:03}")).collect();
            let objects: Vec<Seed<'_>> = (keys.iter())
                .map(|key| ("data", &**key, &b"x"[..], &[][..]))
                .collect();
            let source = Store::start("source-key", &objects);
            let destination = Store::start("destination-key", &[]);
            let mut command = syq(temp.path());
            configure(&mut command, &source, &destination);
            command.args(["cp", "--no-progress", "--mapping-fd", "0"]);
            command.args(["--from", "src://data", "--to", "dst://backup"]);
            command.env("SYQ_TEST_S3_FORGETS", "000");
            // It begins to copy after so many lines.
            command.env("SYQ_TEST_S3_MAPPING_WINDOW", "8");
            command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "10");
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = command.spawn_guarded().unwrap();
            let mut lines = child.stdin.take().unwrap();
            for key in &keys {
                let path = serde_json::json!({"encoding": "utf-8", "value": key});
                let entry = serde_json::json!({"src": path, "dst": path});
                writeln!(lines, "{entry}").unwrap();
            }
            let began = std::time::Instant::now();
            while destination.keys("backup").is_empty() {
                assert!(child.try_wait().unwrap().is_none(), "it ended");
                assert!(
                    began.elapsed() < Duration::from_secs(30),
                    "it did not begin"
                );
                thread::sleep(Duration::from_millis(20));
            }
            // Time enough to end, if it did not await more lines.
            thread::sleep(Duration::from_millis(1500));
            assert!(child.try_wait().unwrap().is_none(), "it still awaits lines");
            assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
            let asked = std::time::Instant::now();
            while child.try_wait().unwrap().is_none() {
                assert!(asked.elapsed() < Duration::from_secs(20), "it goes on");
                thread::sleep(Duration::from_millis(20));
            }
            drop(lines);
            let output = child.wait_with_output().unwrap();
            let text = output_text(&output);
            assert_eq!(output.status.code(), Some(1), "{text}");
            assert!(text.contains("interrupted"), "{text}");
            assert!(text.contains("#event=copy-stuck&"), "{text}");
        });
        scope.spawn(|| {
            let temp = crate::test_support::tempdir().unwrap();
            let body = vec![b'x'; 32 << 20];
            let store = Store::start("source-key", &[("data", "large", &body, &[])]);
            store.faults.lock().unwrap().refuse_range_once = Some(8 << 20);
            let mut command = syq(temp.path());
            configure(&mut command, &store, &store);
            command.args(["cp", "--no-progress", "--from", "src://data", "large"]);
            command.args(["--performance-tuning", "s3-part-size=8M", "--s3-retries=3"]);
            command.env(
                "SYQ_TEST_S3_FORGETS",
                "the answer for large after a refusal",
            );
            command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "10");
            let output = command.capture_output().unwrap();
            let text = output_text(&output);
            assert_eq!(output.status.code(), Some(1), "{text}");
            assert!(text.contains("#event=copy-stuck&"), "{text}");
        });
    });
}

/// A copy can do little for long that it could count: here it finds directories that are
/// there already, which takes no request and finishes no file.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_only_finds_directories_goes_on() {
    let temp = crate::test_support::tempdir().unwrap();
    let keys: Vec<_> = (0..20000).map(|n| format!("tree/{n:05}/")).collect();
    let objects: Vec<Seed<'_>> = (keys.iter())
        .map(|key| ("data", &**key, &b""[..], &[][..]))
        .collect();
    let store = Store::start("source-key", &objects);
    for key in &keys {
        let directory = temp.path().join("copied").join(&key["tree/".len()..]);
        std::fs::create_dir_all(directory).unwrap();
    }
    let mut command = syq(temp.path());
    configure(&mut command, &store, &store);
    command.args(["cp", "--no-progress", "--resource-limits", "s3-objects=2"]);
    command.args(["--from", "src://data/tree", "--into", "copied"]);
    command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "1");
    let output = command.capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
}

/// Who reads what syq prints may take long. The copy gets on in the meantime, if slowly and
/// without any request.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_prints_slowly_goes_on() {
    use std::io::Read as _;
    use std::process::Stdio;
    let temp = crate::test_support::tempdir().unwrap();
    let keys: Vec<_> = (0..3000).map(|n| format!("tree/{n:0200}")).collect();
    let objects: Vec<Seed<'_>> = keys
        .iter()
        .map(|key| ("data", &**key, &b"x"[..], &[][..]))
        .collect();
    let store = Store::start("source-key", &objects);
    let into = temp.path().join("copied");
    std::fs::create_dir(&into).unwrap();
    for key in &keys {
        std::fs::write(into.join(&key["tree/".len()..]), b"x").unwrap();
    }
    let mut command = syq(temp.path());
    configure(&mut command, &store, &store);
    command.args(["cp", "--no-progress", "-v", "--if-exists=keep"]);
    command.args(["--performance-tuning", "s3-objects=1"]);
    command.args(["--from", "src://data/tree", "--into", "copied"]);
    // Each wait is shorter than the time between two looks.
    command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "30");
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn_guarded().unwrap();
    let mut printed = child.stdout.take().unwrap();
    let (mut piece, mut text) = (vec![0; 4 << 10], 0);
    while let Ok(read @ 1..) = printed.read(&mut piece) {
        text += read;
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{text} bytes: {}",
        output_text(&output)
    );
    assert!(text > 600_000, "only {text} bytes");
}

/// A copy may wait on purpose for any time: for a program that writes a mapping, or for its
/// turn under a bandwidth limit.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_waits_on_purpose_goes_on() {
    use std::io::Write as _;
    use std::process::Stdio;
    let pause = Duration::from_millis(1500);
    thread::scope(|scope| {
        scope.spawn(|| {
            let temp = crate::test_support::tempdir().unwrap();
            let source = Store::start(
                "source-key",
                &[("data", "a", b"x", &[]), ("data", "b", b"y", &[])],
            );
            let destination = Store::start("destination-key", &[]);
            let mut command = syq(temp.path());
            configure(&mut command, &source, &destination);
            command.args(["cp", "--no-progress", "--mapping-fd", "0"]);
            command.args(["--from", "src://data", "--to", "dst://backup"]);
            command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "5");
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = command.spawn_guarded().unwrap();
            let mut lines = child.stdin.take().unwrap();
            for name in ["a", "b"] {
                let path = serde_json::json!({"encoding": "utf-8", "value": name});
                let entry = serde_json::json!({"src": path, "dst": path});
                // If this fails, syq says why it has ended.
                let _ = writeln!(lines, "{entry}");
                thread::sleep(pause);
            }
            drop(lines);
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            assert_eq!(destination.keys("backup").len(), 2);
        });
        scope.spawn(|| {
            let temp = crate::test_support::tempdir().unwrap();
            std::fs::write(temp.path().join("file"), vec![b'x'; 3 << 20]).unwrap();
            let store = Store::start("destination-key", &[]);
            let mut command = syq(temp.path());
            configure(&mut command, &store, &store);
            command.args([
                "cp",
                "--no-progress",
                "--resource-limits=bandwidth=1M",
                "file",
            ]);
            command.args(["--to", "dst://backup"]);
            command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "5");
            let started = std::time::Instant::now();
            let output = command.capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(started.elapsed() > pause, "nothing held the copy up");
        });
    });
}

/// A symlink in `/proc` reports a size of 0. It is uploaded, compared and reported as
/// one of its real size.
#[cfg(target_os = "linux")]
#[test]
fn a_symlink_that_reports_a_wrong_size_is_copied_right() {
    use std::io::{BufRead as _, Write as _};
    use std::process::Stdio;
    let temp = crate::test_support::tempdir().unwrap();
    let places = ["one", "two"].map(|name| temp.path().join(name));
    for place in &places {
        std::fs::create_dir(place).unwrap();
    }
    // A process that goes where it is told, which changes the link of its directory.
    let mut walker = Command::new("sh")
        .args(["-c", "while read -r place; do cd \"$place\"; echo; done"])
        .current_dir(&places[0])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let link = std::path::PathBuf::from(format!("/proc/{}/cwd", walker.id()));
    assert_eq!(link.symlink_metadata().unwrap().len(), 0);
    let store = Store::start("destination-key", &[]);
    let copy = |options: &[&str]| {
        let mut command = syq(temp.path());
        configure(&mut command, &store, &store);
        command.args(["cp", "--no-progress", "--src-non-dir"]);
        command.arg(&link).args(["--to", "dst://backup"]);
        let output = command.args(options).capture_output().unwrap();
        assert!(
            output.status.success(),
            "{options:?}: {}",
            output_text(&output)
        );
        output_text(&output)
    };
    let uploads = || {
        let log = store.log();
        log.iter().filter(|request| request.method == "PUT").count()
    };
    let stored = || store.object("backup", "cwd").unwrap();
    let target = |place: usize| places[place].as_os_str().as_encoded_bytes();

    let planned = copy(&["--dry-run"]);
    let size = format!("{} B", target(0).len());
    assert!(planned.contains(&size), "{planned}");
    copy(&[]);
    assert_eq!(stored().body, target(0));
    assert_eq!(syq_metadata(&stored())["kind"], "symlink");
    for options in [
        &[][..],
        &["--if-exists=error-if-different"],
        &["--compare", "hash"],
    ] {
        copy(options);
        assert_eq!(uploads(), 1, "{options:?}");
    }
    // Another target of the same length, which only its contents tell.
    writeln!(walker.stdin.as_mut().unwrap(), "{}", places[1].display()).unwrap();
    let mut moved = String::new();
    let mut answers = std::io::BufReader::new(walker.stdout.take().unwrap());
    answers.read_line(&mut moved).unwrap();
    copy(&["--compare", "hash"]);
    assert_eq!(stored().body, target(1));
    // What earlier versions uploaded.
    let key = ("backup".to_owned(), "cwd".to_owned());
    let mut empty = stored();
    (empty.body, empty.etag) = (Vec::new(), format!("\"{}\"", md5_hex(b"")));
    store.state.lock().unwrap().objects.insert(key, empty);
    copy(&[]);
    assert_eq!(stored().body, target(1));
    walker.kill().unwrap();
    walker.wait().unwrap();
}

/// One in `/proc/PID/fd` reports a size of 64. Nothing tells when its target changes, so
/// it is refused, even if the object has the size that it reports.
#[cfg(target_os = "linux")]
#[test]
fn a_symlink_that_reports_the_size_of_another_target_is_refused() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("open");
    let open = std::fs::File::create(&path).unwrap();
    let link = format!("/proc/{}/fd/{}", std::process::id(), open.as_raw_fd());
    let reported = std::fs::symlink_metadata(&link).unwrap();
    assert!(![0, path.as_os_str().len() as u64].contains(&reported.len()));
    let store = Store::start("destination-key", &[]);
    for stored in [false, true] {
        if stored {
            store.put("backup", "link", &vec![b'x'; reported.len() as usize]);
            let (seconds, nanoseconds) = (reported.mtime(), reported.mtime_nsec());
            for (name, value) in [
                ("format", "1".to_owned()),
                ("kind", "symlink".to_owned()),
                ("mode", "511".to_owned()),
                ("uid", reported.uid().to_string()),
                ("gid", reported.gid().to_string()),
                ("mtime", seconds.to_string()),
                ("mtime-nsec", nanoseconds.to_string()),
            ] {
                store.set_header("backup", "link", &format!("x-amz-meta-syq-{name}"), &value);
            }
        }
        let mut command = syq(temp.path());
        configure(&mut command, &store, &store);
        command.args(["cp", "--no-progress", "--src-non-dir", &link]);
        command.args(["--to", "dst://backup", "--as", "link"]);
        let output = command.capture_output().unwrap();
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(23), "{stored}: {text}");
        assert!(text.contains("reports a wrong size"), "{stored}: {text}");
    }
}

#[test]
fn parts_beyond_the_memory_budget_are_refused() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(b"");
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--performance-tuning",
            "s3-part-size=2G",
        ])
        .args(["--from", "src://data/logs", "--to", "dst://backup"])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output_text(&output).contains("set s3-part-size to at most 1G"),
        "{}",
        output_text(&output)
    );
    assert!(destination.log().is_empty());
}

#[test]
fn map_takes_the_contents_of_a_bucket_path() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(b"");
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args(["map", "--from", "src://data/logs/sub"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let entries: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["dst"]["value"], "b.txt");
}

#[test]
fn cancelling_while_completion_waits_to_retry_keeps_or_aborts_the_upload() {
    let big = big();
    // With a recovery cache the upload stays, every part in place; without
    // one it is aborted.
    for saved in [true, false] {
        let temp = crate::test_support::tempdir().unwrap();
        let source = source_store(&big);
        let destination = Store::start("destination-key", &[]);
        destination.faults.lock().unwrap().throttle_completion = true;
        let copy = || {
            let mut command = syq(temp.path());
            configure(&mut command, &source, &destination);
            if !saved {
                without_cache(&mut command, temp.path());
            }
            command
                .args([
                    "cp",
                    "--no-progress",
                    "--performance-tuning",
                    "s3-part-size=5M",
                ])
                .args([
                    "--from",
                    "src://data/logs",
                    "big.bin",
                    "--to",
                    "dst://backup",
                ]);
            command
        };
        let (status, text, _) = interrupt(
            copy().env("SYQ_S3_RETRIES", "src=0|dst=3"),
            temp.path(),
            || {
                destination
                    .log()
                    .iter()
                    .any(|r| r.method == "POST" && r.query.contains_key("uploadId"))
            },
        );
        assert!(!status.success(), "{text}");
        {
            let state = destination.state.lock().unwrap();
            if !saved {
                assert_eq!(state.aborted, ["big.bin"]);
                assert!(state.uploads.is_empty());
                continue;
            }
            assert!(state.aborted.is_empty(), "{:?}", state.aborted);
            assert_eq!(state.uploads.len(), 1);
            let parts = &state.uploads.values().next().unwrap().parts;
            assert_eq!(parts.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
        }
        // The rerun has nothing left to read or write: it asks which parts
        // the destination holds and completes the upload.
        destination.faults.lock().unwrap().throttle_completion = false;
        source.clear_log();
        destination.clear_log();
        let output = copy().capture_output().unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(destination.object("backup", "big.bin").unwrap().body == big);
        assert!(!source.log().iter().any(|r| r.method == "GET"));
        let log = destination.log();
        assert!(!log.iter().any(|r| r.method == "PUT"), "{log:?}");
        assert!(
            !log.iter().any(|r| r.query.contains_key("uploads")),
            "{log:?}"
        );
        assert!(databases(temp.path()).is_empty());
    }
}

#[test]
fn a_failed_write_reports_the_kind_the_source_stored() {
    let temp = crate::test_support::tempdir().unwrap();
    let link: &[(&str, &str)] = &[
        ("x-amz-meta-syq-format", "1"),
        ("x-amz-meta-syq-kind", "symlink"),
        ("x-amz-meta-syq-mode", "511"),
        ("x-amz-meta-syq-uid", "1000"),
        ("x-amz-meta-syq-gid", "1000"),
        ("x-amz-meta-syq-mtime", "1700000000"),
        ("x-amz-meta-syq-mtime-nsec", "0"),
    ];
    let source = Store::start(
        "source-key",
        &[
            ("data", "tree/link", b"target", link),
            ("data", "tree/file", b"contents", &[]),
        ],
    );
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().fail_put = Some("tree/link".into());
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--results",
            "results.jsonl",
            "--prune",
        ])
        .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    let records = parsed_results(temp.path());
    let failed = records
        .iter()
        .find(|r| r["type"] == "operation_result" && r["dst"]["value"] == "tree/link")
        .unwrap_or_else(|| panic!("{records:?}"));
    assert_eq!(failed["disposition"], "failed");
    assert_eq!(failed["kind"], "symlink");
    assert_eq!(failed["action"], "create_symlink");
    // Only the GET showed what the source stored: the destination listing
    // showed the key absent, so neither end had a HEAD.
    for log in [source.log(), destination.log()] {
        assert!(
            !log.iter()
                .any(|r| r.method == "HEAD" && r.key == "tree/link"),
            "{log:?}"
        );
    }
}

#[path = "cross_provider/refused_completions.rs"]
mod refused_completions;
#[path = "cross_provider/resume.rs"]
mod resume;
#[path = "cross_provider/upload_order.rs"]
mod upload_order;

/// A directory that a download creates stays its destination.
#[path = "cross_provider/new_directory.rs"]
mod new_directory;

#[path = "cross_provider/open_files.rs"]
mod open_files;

// Only a debug build takes any filesystem for one on the network.
#[cfg(debug_assertions)]
#[path = "cross_provider/network_downloads.rs"]
mod network_downloads;

#[path = "cross_provider/google.rs"]
mod google;

#[path = "cross_provider/backblaze.rs"]
mod backblaze;

#[path = "cross_provider/unreadable_versions.rs"]
mod unreadable_versions;

// A debug build can take this store for that of a certain service.
#[cfg(debug_assertions)]
#[path = "cross_provider/provider_copies.rs"]
mod provider_copies;

#[cfg(debug_assertions)]
#[path = "cross_provider/spellings.rs"]
mod spellings;

#[cfg(debug_assertions)]
#[path = "cross_provider/judged.rs"]
mod judged;

// Only a debug build takes this store for one that speaks HTTPS.
#[cfg(debug_assertions)]
#[path = "cross_provider/large_uploads.rs"]
mod large_uploads;
#[cfg(debug_assertions)]
#[path = "cross_provider/parts.rs"]
mod parts;

// These copies plan as they list only where the store documents byte order,
// which debug builds let a loopback server stand in for.
#[cfg(debug_assertions)]
#[path = "cross_provider/streaming.rs"]
mod streaming;

#[cfg(debug_assertions)]
#[path = "cross_provider/existence.rs"]
mod existence;

// And these tell from a debug build's report that a copy planned as it read
// its mapping.
#[cfg(debug_assertions)]
#[path = "cross_provider/mapped.rs"]
mod mapped;
