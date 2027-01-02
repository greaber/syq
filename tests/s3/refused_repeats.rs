//! An upload that must be new can be stored without an answer, and is refused when it comes again.
use super::*;
use std::{collections::BTreeMap, sync::Mutex};

type Fields = Vec<(String, String)>;
type Object = (Vec<u8>, Fields);
/// What a service with one bucket has. Each test has a process of its own.
#[derive(Default)]
struct Bucket {
    objects: BTreeMap<String, Object>,
    /// By ID, the parts of the uploads in progress, and what goes with them.
    uploads: BTreeMap<String, (BTreeMap<u32, Vec<u8>>, Fields)>,
    begun: usize,
    /// How often each name was to be given, and how often somebody has asked what has it.
    named: BTreeMap<String, usize>,
    asked: BTreeMap<String, usize>,
}
static BUCKET: Mutex<Option<Bucket>> = Mutex::new(None);
fn bucket<T>(with: impl FnOnce(&mut Bucket) -> T) -> T {
    let mut bucket = BUCKET.lock().unwrap_or_else(|error| error.into_inner());
    with(bucket.get_or_insert_default())
}

/// The name of an object begins with what becomes of the first attempt at it:
/// - `lost` and `busy` store it, and close the connection or fail;
/// - `silent` and `mute` store it as well, and do not answer while the connection is open. Nobody may
///   look what is there of `mute`;
/// - `race` and `unclear` wait for two copies, and are then like `lost` for the first one. The other
///   one finds something there, or fails once before;
/// - `half` stores only the first half of it, and closes the connection;
/// - `taken` fails, as somebody else has completed the upload in parts, with only the first of them;
/// - `again` is like `gone`, and the next attempt like `lost`;
/// - `cloned` waits until another run has completed the same upload, and fails then;
/// - `done` stores it and says that the upload in parts is gone;
/// - `vanished` is like `lost`, but the service says later that the upload in parts is gone;
/// - `late` is like `vanished`, but the service says that it gave up;
/// - `missed` closes the connection, and somebody else stores another file;
/// - `other` finds the file of somebody else there;
/// - `quiet` does as well, and the end of an upload in parts says so in an HTTP 200;
/// - `gone` does as well, but that is deleted at once;
/// - `never` says each time that something is there, though nothing is;
/// - `lapsed` fails and stores nothing, and an upload in parts is gone then;
/// - `absent` has an upload in parts that is gone when its object is to be stored, as it says in an
///   HTTP 200;
/// - `same` and `size` close the connection, and another copy stores a file with the same contents
///   or just of the same size, at another time;
/// - `blind` is like `lost`, `unseen` is like `lapsed`, and nobody may look what is there then;
/// - `record` and `running` are like `lost`. Before syq looks, another copy has begun an upload of its
///   own, or goes on with the same one.
pub(super) fn serve(
    socket: &mut TcpStream,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let key = path.strip_prefix("/bucket/").unwrap_or_default().to_owned();
    let mut body = vec![
        0;
        headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap())
    ];
    if matches!(method, "PUT" | "POST") {
        socket.read_exact(&mut body).unwrap();
    }
    let meta = || {
        let meta = headers.iter().filter(|(n, _)| n.starts_with("x-amz-meta-"));
        meta.map(|(n, v)| (n.clone(), v.clone()))
            .collect::<Vec<_>>()
    };
    let ends = method == "POST" && query.contains("uploadId=");
    let puts = method == "PUT" && !query.contains("partNumber=");
    if (ends || puts) && waits_for_another(&key) {
        let error = b"<Error><Code>SlowDown</Code></Error>";
        return reply(socket, 503, &[], error, false);
    }
    let mut bucket = BUCKET.lock().unwrap_or_else(|e| e.into_inner());
    let Bucket {
        objects,
        uploads,
        begun,
        named,
        asked,
    } = bucket.get_or_insert_default();
    if method == "HEAD" {
        *asked.entry(key.clone()).or_default() += 1;
    }
    let given = |name: &str| {
        let fields = query.split('&').find_map(|field| field.strip_prefix(name));
        fields.unwrap_or_default().to_owned()
    };
    let upload = given("uploadId=");
    let refusal = b"<Error><Code>PreconditionFailed</Code></Error>";
    let completes = method == "POST" && query.contains("uploadId=");
    let named_by = key.clone();
    let fate = |fates: &[&str]| fates.iter().any(|fate| named_by.starts_with(fate));
    match method {
        "GET" if query.contains("list-type=") || path == "/bucket" || path == "/bucket/" => {
            let prefix = given("prefix=").replace("%2F", "/");
            let object = |(key, (contents, _)): (&String, &Object)| {
                let size = contents.len();
                let date = "2020-09-13T12:26:40.000Z";
                format!("<Contents><Key>{key}</Key><Size>{size}</Size><ETag>\"etag\"</ETag><LastModified>{date}</LastModified></Contents>")
            };
            let listed = objects.iter().filter(|(key, _)| key.starts_with(&prefix));
            let listed: String = listed.map(object).collect();
            xml(
                socket,
                &format!(
                    "<ListBucketResult><IsTruncated>false</IsTruncated>{listed}</ListBucketResult>"
                ),
            );
        }
        "HEAD" if fate(&["unseen"]) && named.contains_key(&key) => {
            reply(socket, 403, &[], b"", true);
        }
        "GET" if query.contains("uploadId=") => {
            let part = |(number, data): (&u32, &Vec<u8>)| {
                let size = data.len();
                format!("<Part><PartNumber>{number}</PartNumber><ETag>\"{number}\"</ETag><Size>{size}</Size></Part>")
            };
            let Some((parts, _)) = uploads.get(&upload) else {
                let error = b"<Error><Code>NoSuchUpload</Code></Error>";
                return reply(socket, 404, &[], error, false);
            };
            let parts: String = parts.iter().map(part).collect();
            let whole = "<IsTruncated>false</IsTruncated>";
            xml(
                socket,
                &format!("<ListPartsResult>{whole}{parts}</ListPartsResult>"),
            );
        }
        "GET" if query.contains("tagging") => xml(socket, "<Tagging><TagSet></TagSet></Tagging>"),
        "HEAD" | "GET" => match objects.get(&key) {
            Some(_) if fate(&["blind", "mute"]) => reply(socket, 403, &[], b"", method == "HEAD"),
            Some((contents, meta)) => {
                if fate(&["record", "running"]) {
                    begin_another_copy(&key);
                }
                let mut fields = meta.clone();
                fields.push(("ETag".into(), "\"etag\"".into()));
                let date = "Sun, 13 Sep 2020 12:26:40 GMT";
                fields.push(("Last-Modified".into(), date.into()));
                let whole = contents.len();
                let (status, range) = match headers.get("range") {
                    Some(range) => {
                        let range = range.strip_prefix("bytes=").unwrap();
                        let (from, to) = range.split_once('-').unwrap();
                        let to = to.parse().map_or(whole, |to: usize| whole.min(to + 1));
                        let from = from.parse().unwrap();
                        let says = format!("bytes {from}-{}/{whole}", to - 1);
                        fields.push(("Content-Range".into(), says));
                        (206, from..to)
                    }
                    None => (200, 0..whole),
                };
                reply(socket, status, &fields, &contents[range], method == "HEAD");
            }
            None => reply(socket, 404, &[], b"", method == "HEAD"),
        },
        "POST" if query == "uploads" || query.starts_with("uploads=") => {
            *begun += 1;
            let id = format!("{key}~{begun}");
            uploads.insert(id.clone(), (BTreeMap::new(), meta()));
            let id = format!("<UploadId>{id}</UploadId>");
            let whole = "InitiateMultipartUploadResult";
            xml(socket, &format!("<{whole}>{id}</{whole}>"));
        }
        "PUT" if query.contains("partNumber=") => {
            let number = given("partNumber=").parse().unwrap();
            let etag = format!("\"{number}\"");
            let copied = headers.contains_key("x-amz-copy-source");
            if copied {
                body = objects[&key].0.clone();
            }
            uploads.get_mut(&upload).unwrap().0.insert(number, body);
            if copied {
                let whole = "CopyPartResult";
                return xml(socket, &format!("<{whole}><ETag>{etag}</ETag></{whole}>"));
            }
            reply(socket, 200, &[("ETag".into(), etag)], b"", false);
        }
        "DELETE" if query.contains("uploadId=") => {
            assert!(upload != "another" && !fate(&["running"]), "{target}");
            uploads.remove(&upload);
            reply(socket, 204, &[], b"", false);
        }
        "POST" if query.contains("delete") => {
            let body = String::from_utf8(body).unwrap();
            let mut deleted = String::new();
            objects.retain(|key, _| {
                let named = format!("<Key>{key}</Key>");
                let stays = !body.contains(&named);
                if !stays {
                    deleted += &format!("<Deleted>{named}</Deleted>");
                }
                stays
            });
            xml(socket, &format!("<DeleteResult>{deleted}</DeleteResult>"));
        }
        "PUT" if headers.contains_key("x-amz-copy-source") => {
            objects.get_mut(&key).unwrap().1 = meta();
            xml(
                socket,
                "<CopyObjectResult><ETag>\"etag\"</ETag></CopyObjectResult>",
            );
        }
        "PUT" | "POST" => {
            assert!(method == "PUT" || completes, "{method} {target}");
            let attempt = named.entry(key.clone()).or_default();
            *attempt += 1;
            // That of new metadata replaces the object.
            let new = headers.get("if-none-match").map(|v| &**v) == Some("*");
            assert!(new || key.ends_with("metadata") && *attempt > 1);
            let attempt = *attempt;
            let first = attempt == 1;
            let theirs = || (b"theirs".to_vec(), Vec::new());
            if first && fate(&["other", "missed", "quiet"]) {
                objects.insert(key.clone(), theirs());
            }
            if completes && fate(&["quiet"]) {
                return xml(socket, std::str::from_utf8(refusal).unwrap());
            }
            if completes && fate(&["absent"]) {
                return xml(socket, "<Error><Code>NoSuchUpload</Code></Error>");
            }
            if completes
                && !uploads.contains_key(&upload)
                && !fate(&["lost", "busy", "blind", "record", "running"])
            {
                let error = b"<Error><Code>NoSuchUpload</Code></Error>";
                return reply(socket, 404, &[], error, false);
            }
            if fate(&["unclear"]) && attempt == 2 && objects.contains_key(&key) {
                let error = b"<Error><Code>SlowDown</Code></Error>";
                return reply(socket, 503, &[], error, false);
            }
            if fate(&["never"]) {
                return reply(socket, 412, &[], refusal, false);
            }
            if first && fate(&["taken"]) {
                let (mut parts, meta) = uploads.remove(&upload).unwrap();
                objects.insert(key, (parts.remove(&1).unwrap(), meta));
                let error = b"<Error><Code>SlowDown</Code></Error>";
                return reply(socket, 503, &[], error, false);
            }
            if first && fate(&["lapsed", "unseen"]) {
                uploads.remove(&upload);
                let error = b"<Error><Code>SlowDown</Code></Error>";
                return reply(socket, 503, &[], error, false);
            }
            if first && fate(&["same", "size"]) {
                let size = match completes {
                    true => uploads[&upload].0.values().map(Vec::len).sum(),
                    false => body.len(),
                };
                let byte = if fate(&["same"]) { b'x' } else { b'y' };
                // Another copy has done so, which wanted to be the first as well.
                let id = (ID.to_owned(), THEIRS.to_owned());
                objects.insert(key, (vec![byte; size], vec![id]));
                return;
            }
            if first && fate(&["gone", "again"]) || new && !first && objects.contains_key(&key) {
                return reply(socket, 412, &[], refusal, false);
            }
            if first && fate(&["other", "quiet"]) {
                return reply(socket, 412, &[], refusal, false);
            }
            if first && fate(&["missed"]) {
                return;
            }
            if first && fate(&["half"]) {
                objects.insert(key, (body[..body.len() / 2].to_vec(), meta()));
                return;
            }
            let object = match completes {
                true => match uploads.remove(&upload) {
                    Some((parts, meta)) => (parts.into_values().flatten().collect(), meta),
                    None => panic!("{target}"),
                },
                false => (body, meta()),
            };
            objects.insert(key.clone(), object);
            if attempt == 2 && fate(&["again"]) {
                return;
            }
            let lost = [
                "lost", "vanished", "blind", "record", "running", "race", "unclear",
            ];
            if (first || !fate(&["lost"])) && fate(&lost) && attempt <= 2 {
                return;
            }
            if first && fate(&["silent", "mute"]) {
                drop(bucket);
                let _ = socket.read(&mut [0]);
                return;
            }
            if completes && fate(&["done"]) {
                let error = b"<Error><Code>NoSuchUpload</Code></Error>";
                return reply(socket, 404, &[], error, false);
            }
            if first && fate(&["late"]) {
                let error = b"<Error><Code>RequestCanceled</Code></Error>";
                return reply(socket, 408, &[], error, false);
            }
            if first && fate(&["busy"]) {
                let error = b"<Error><Code>SlowDown</Code></Error>";
                return reply(socket, 503, &[], error, false);
            }
            match completes {
                true => xml(
                    socket,
                    "<CompleteMultipartUploadResult><ETag>\"etag\"</ETag></CompleteMultipartUploadResult>",
                ),
                false => reply(socket, 200, &[("ETag".into(), "\"etag\"".into())], b"", false),
            }
        }
        _ => panic!("unexpected {method} {target}"),
    }
}
fn xml(socket: &mut TcpStream, body: &str) {
    reply(socket, 200, &[], body.as_bytes(), false);
}

/// How often each name was to be given so far, for those that wait for each other.
static CAME: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());
/// Wait for another copy, if the `fate` of an object asks for that. True if this attempt is then to
/// fail, as the other copy has done all.
fn waits_for_another(key: &str) -> bool {
    let fate = |fate: &str| key.starts_with(fate);
    if !(fate("race") || fate("unclear") || fate("cloned")) {
        return false;
    }
    let came = || CAME.lock().unwrap().get(key).copied().unwrap_or_default();
    let first = came() == 0;
    *CAME.lock().unwrap().entry(key.into()).or_default() += 1;
    let waits = || match fate("cloned") {
        true => first && bucket(|bucket| !bucket.objects.contains_key(key)),
        false => came() < 2,
    };
    let began = std::time::Instant::now();
    while waits() {
        assert!(began.elapsed() < Duration::from_secs(20), "{key} is alone");
        thread::sleep(Duration::from_millis(5));
    }
    fate("cloned") && first
}

/// Another copy has the lock of the record, or the record now names another upload.
fn begin_another_copy(key: &str) {
    for record in records() {
        let text = std::fs::read_to_string(&record).unwrap();
        let ours = format!(r#""upload_id":"{key}~1""#);
        assert!(text.contains(&ours), "{text}");
        if key == "running" {
            let lock = std::fs::File::open(record.with_extension("lock")).unwrap();
            lock.try_lock().unwrap();
            RUNNING.lock().unwrap().push(lock);
            continue;
        }
        let other = text.replace(&ours, r#""upload_id":"another""#);
        std::fs::write(record, other).unwrap();
    }
}
static RUNNING: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
static CACHE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);
fn records() -> Vec<std::path::PathBuf> {
    let cache = CACHE.lock().unwrap().clone().unwrap();
    let Ok(all) = std::fs::read_dir(cache.join("syq/s3")) else {
        return Vec::new();
    };
    let all = all.map(|entry| entry.unwrap().path());
    all.filter(|path| path.extension().is_some_and(|end| end == "json"))
        .collect()
}

const ID: &str = "x-amz-meta-syq-copy-id";
/// That of an object of another copy.
const THEIRS: &str = "0123456789abcdef";
const WHY: &str = "could not go on after that (";
const NEW: &str = "could not be created as a new object, as something may have its name";
const OWN: &str = "; an earlier attempt of this copy may have stored it";

/// Copy a file of `size` bytes, or what comes out of a pipe, to an object that is named like its
/// `fate`, and say how that ends. `says` is in the error, if it fails, and `own` if it may be the
/// user's own file.
fn refused(
    server: &Server,
    (size, pipe): (usize, bool),
    fate: &str,
    policy: &[&str],
    says: Option<&str>,
    own: bool,
) {
    let temp = test_support::tempdir().unwrap();
    let file = temp.path().join("file");
    let writer = match pipe {
        true => {
            let made = Command::new("mkfifo").arg(&file).status().unwrap();
            assert!(made.success());
            let file = file.clone();
            Some(thread::spawn(move || {
                std::fs::write(file, vec![b'x'; size])
            }))
        }
        false => {
            std::fs::write(&file, vec![b'x'; size]).unwrap();
            None
        }
    };
    let named = policy.concat().replace(['-', '='], "");
    let key = format!("{fate}-{size}-{pipe}-{named}");
    let name = match policy {
        ["--as-new"] => "--as-new",
        _ => "--as",
    };
    let output = server
        .command_with_retries(temp.path(), 2)
        .args([
            "--s3-endpoint",
            &server.address,
            "file",
            "--to",
            "s3://bucket",
        ])
        .args([name, &key, "--results", "results.jsonl"])
        .args(policy.iter().filter(|policy| **policy != "--as-new"))
        .capture_output()
        .unwrap();
    if let Some(writer) = writer {
        writer.join().unwrap().unwrap();
    }
    let text = output_text(&output);
    let case = format!("{key}: {text}");
    assert_eq!(output.status.success(), says.is_none(), "{case}");
    let keep = policy == ["--if-exists=keep"];
    assert_eq!(text.contains(OWN), own, "{case}");
    // Nothing was lost then.
    let sure = matches!(fate, "other" | "quiet");
    let may_be = text.contains("destination may have completed");
    assert!(!sure || !may_be, "{case}");
    // So it does if syq may not look.
    let looks = policy != ["--as-new"];
    let blind = matches!(fate, "blind" | "mute") || fate == "unseen" && says.is_some();
    // One that must be new only looks for an ID.
    let asks = looks || size == SINGLE;
    assert_eq!(text.contains(WHY), blind && asks, "{case}");
    assert!(!text.contains(WHY) || text.contains("403"), "{case}");
    let bucket = BUCKET.lock().unwrap_or_else(|e| e.into_inner());
    let bucket = bucket.as_ref().unwrap();
    let contents = bucket.objects.get(&key).map(|(contents, _)| contents.len());
    // Once at first, and once after a refusal. And a resumed upload can be complete without an
    // object, if somebody has deleted that since it began.
    let most = match fate {
        "again" => 3,
        "gone" if size == PARTS => 3,
        _ => 2,
    };
    let asked = bucket.asked.get(&key).copied().unwrap_or_default();
    assert!(asked <= most, "{asked} {case}");
    let fields = bucket.objects.get(&key).map(|(_, fields)| fields);
    let id = |(name, _): &&(String, String)| name == ID;
    let id = fields.and_then(|fields| fields.iter().find(id));
    // Only those have one that syq has to know as its own.
    let creates = matches!(policy, ["--as-new"] | ["--if-exists=error"]);
    let marks = creates && size == SINGLE;
    let marked = marks && contents == Some(size) || matches!(fate, "same" | "size");
    assert_eq!(id.is_some(), marked, "{case}");
    assert!(id.is_none_or(|(_, id)| id.len() == 16), "{id:?}");
    let expected = match fate {
        "other" | "missed" | "quiet" => Some("theirs".len()),
        "gone" | "again" => looks.then_some(size),
        "taken" => Some(5 << 20),
        "never" => None,
        "absent" if size == PARTS => None,
        "lapsed" | "unseen" => says.is_none().then_some(size),
        _ => Some(size),
    };
    assert_eq!(contents, expected, "{case}");
    if let Some(says) = says {
        assert!(text.contains(says), "{case}");
        // What the service said is there as well.
        let codes = ["PreconditionFailed", "NoSuchUpload"];
        let said = codes.iter().any(|code| text.contains(code));
        assert!(says != NEW || said, "{case}");
        let records = parsed_results(temp.path());
        let error = records.iter().find(|r| r["type"] == "error").unwrap();
        let conflict = error["class"] == "conflict";
        let gone = text.contains("NoSuchUpload");
        assert!(pipe || conflict != gone, "{case} {error}");
        let all = records.last().unwrap();
        let sum = ["bytes_transferred", "bytes_unchanged"].map(|n| all[n].as_u64().unwrap());
        assert!(
            pipe || sum.iter().sum::<u64>() <= size as u64,
            "{case} {all}"
        );
    } else {
        // Nothing stays behind.
        let of_this = format!("{key}~");
        let left = bucket.uploads.keys().find(|id| id.starts_with(&of_this));
        assert_eq!(left, None, "{case}");
        // Each byte counts once, as sent if this run has done so.
        let records = parsed_results(temp.path());
        let all = records.last().unwrap();
        let sent = creates || matches!(fate, "gone" | "lapsed" | "unseen" | "absent");
        let counts = match (sent, keep) {
            (true, _) => (size, 0),
            (false, false) => (0, size),
            (false, true) => (0, 0),
        };
        let counted = (&all["bytes_transferred"], &all["bytes_unchanged"]);
        let right = *counted.0 == counts.0 && *counted.1 == counts.1;
        assert!(pipe || right, "{case} {all}");
    }
}

const SINGLE: usize = 100;
const PARTS: usize = (5 << 20) + 100;

fn each(size: usize) {
    let server = Server::start("refused-repeats");
    let differ = Some("destination contents differ");
    let exists = Some("destination already exists");
    let raw = Some("PreconditionFailed");
    let new = Some(NEW);
    // Those in parts have no ID, and nobody knows whose they are.
    let parts = size == PARTS;
    let (there, refused_new) = (exists.filter(|_| parts), new.filter(|_| parts));
    thread::scope(|scope| {
        let lapsed = (size == PARTS).then_some("NoSuchUpload");
        for (policy, cases) in [
            (
                &["--if-exists=error-if-different"][..],
                [
                    ("lost", None, false),
                    ("vanished", None, false),
                    ("late", None, false),
                    ("busy", None, false),
                    ("missed", differ, false),
                    ("other", differ, false),
                    ("quiet", differ, false),
                    ("gone", None, false),
                    ("never", raw, false),
                    ("lapsed", None, false),
                    ("unseen", lapsed, lapsed.is_some()),
                    ("absent", lapsed, false),
                    ("same", None, false),
                    ("size", differ, false),
                    ("blind", raw, true),
                ],
            ),
            (
                &["--if-exists=keep"],
                [
                    ("lost", None, false),
                    ("vanished", None, false),
                    ("late", None, false),
                    ("busy", None, false),
                    ("missed", None, false),
                    ("other", None, false),
                    ("quiet", None, false),
                    ("gone", None, false),
                    ("never", raw, false),
                    ("lapsed", None, false),
                    ("unseen", lapsed, lapsed.is_some()),
                    ("absent", lapsed, false),
                    ("same", None, false),
                    ("size", None, false),
                    ("blind", raw, true),
                ],
            ),
            (
                &["--if-exists=error"],
                [
                    ("lost", there, parts),
                    ("vanished", there, parts),
                    ("late", there, parts),
                    ("busy", there, parts),
                    ("missed", exists, true),
                    ("other", exists, false),
                    ("quiet", exists, false),
                    ("gone", None, false),
                    ("never", raw, false),
                    ("lapsed", None, false),
                    ("unseen", lapsed, lapsed.is_some()),
                    ("absent", lapsed, false),
                    ("same", exists, parts),
                    ("size", exists, parts),
                    ("blind", raw, true),
                ],
            ),
            (
                &["--as-new"],
                [
                    ("lost", refused_new, parts),
                    ("vanished", refused_new, parts),
                    ("late", refused_new, parts),
                    ("busy", refused_new, parts),
                    ("missed", new, true),
                    ("other", new, false),
                    ("quiet", new, false),
                    ("gone", new, false),
                    ("never", new, false),
                    ("lapsed", lapsed.and(new), lapsed.is_some()),
                    ("unseen", lapsed.and(new), lapsed.is_some()),
                    ("absent", lapsed, false),
                    ("same", new, parts),
                    ("size", new, parts),
                    ("blind", new, true),
                ],
            ),
        ] {
            for (fate, says, own) in cases {
                let server = &server;
                scope.spawn(move || refused(server, (size, false), fate, policy, says, own));
            }
        }
    });
    let ids = bucket(|bucket| {
        let fields = bucket.objects.values().flat_map(|(_, fields)| fields);
        let ids = fields.filter(|(name, id)| name == ID && id != THEIRS);
        ids.map(|(_, id)| id.clone()).collect::<Vec<_>>()
    });
    let different: std::collections::BTreeSet<_> = ids.iter().collect();
    assert!(size == PARTS || ids.len() > 1, "{ids:?}");
    assert_eq!(different.len(), ids.len(), "{ids:?}");
}

#[test]
fn a_file_that_was_stored_without_an_answer_is_what_is_found_there() {
    each(SINGLE);
}

#[test]
fn a_large_file_that_was_stored_without_an_answer_is_what_is_found_there() {
    each(PARTS);
}

#[test]
fn a_stream_that_was_stored_without_an_answer_is_what_is_found_there() {
    let server = Server::start("refused-repeats");
    let different = &["--if-exists=error-if-different"][..];
    let (error, new) = (&["--if-exists=error"][..], &["--as-new"][..]);
    let keep = &["--if-exists=keep"][..];
    thread::scope(|scope| {
        for (policy, fate, says, own) in [
            (different, "lost", None, false),
            (
                different,
                "other",
                Some("destination contents differ"),
                false,
            ),
            (different, "vanished", None, false),
            (different, "done", None, false),
            (error, "lost", None, false),
            (error, "vanished", None, false),
            (error, "late", None, false),
            (error, "other", Some(NEW), false),
            (error, "quiet", Some(NEW), false),
            (error, "same", Some(NEW), false),
            (new, "same", Some(NEW), false),
            (new, "lost", None, false),
            (new, "blind", Some(NEW), true),
            (new, "other", Some(NEW), false),
            (new, "missed", Some(NEW), true),
            (error, "missed", Some(NEW), true),
            (new, "taken", Some(NEW), true),
            (error, "taken", Some(NEW), true),
            // Its contents are gone if they were not stored.
            (keep, "lost", Some(NEW), true),
            (keep, "other", Some(NEW), false),
            // Nobody knows whether it is there.
            (keep, "lapsed", Some(NEW), true),
            (
                different,
                "lapsed",
                Some("destination may have completed"),
                false,
            ),
        ] {
            for size in [SINGLE, PARTS] {
                if matches!(fate, "lapsed" | "taken") && size == SINGLE {
                    continue;
                }
                // Of one in parts, nobody knows whose it is.
                let creates = policy == error || policy == new;
                let unknown = creates && matches!(fate, "lost" | "vanished" | "late" | "same");
                let (says, own) = match unknown && size == PARTS {
                    true => (Some(NEW), true),
                    false => (says, own),
                };
                let server = &server;
                scope.spawn(move || refused(server, (size, true), fate, policy, says, own));
            }
        }
    });
}

/// A file that is refused or not stored must not look like one that is there, or `--prune` goes on.
#[test]
fn an_upload_that_has_lapsed_is_no_object() {
    let temp = test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for (name, fails) in [
        ("lapsed", false),
        ("unseen", true),
        ("absent", true),
        ("never", true),
    ] {
        let server = Server::start("refused-repeats");
        let tree = temp.path().join("tree");
        std::fs::write(tree.join(name), vec![b'x'; PARTS]).unwrap();
        let stale = (b"stale".to_vec(), Vec::new());
        bucket(|bucket| bucket.objects.insert("stale".into(), stale));
        let output = server
            .command_with_retries(temp.path(), 2)
            .args(["--s3-endpoint", &server.address, "--srcs-in", "tree"])
            .args(["--to", "s3://bucket", "--into", "."])
            .args(["--if-exists=keep", "--prune"])
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert_eq!(output.status.success(), !fails, "{text}");
        bucket(|bucket| {
            assert_eq!(bucket.objects.contains_key(name), !fails, "{text}");
            assert_eq!(bucket.objects.contains_key("stale"), fails, "{text}");
        });
        std::fs::remove_file(tree.join(name)).unwrap();
        bucket(|bucket| bucket.objects.clear());
    }
}

/// What is there has the same contents, and gets the metadata that the copy asks for.
#[test]
fn a_file_that_is_found_there_gets_its_metadata() {
    for size in [SINGLE, PARTS] {
        let temp = test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("file"), vec![b'x'; size]).unwrap();
        let server = Server::start("refused-repeats");
        let key = format!("same-{size}-metadata");
        let output = server
            .command_with_retries(temp.path(), 2)
            .args([
                "--s3-endpoint",
                &server.address,
                "file",
                "--to",
                "s3://bucket",
            ])
            .args([
                "--as",
                &key,
                "--if-exists=error-if-different",
                "--copy-metadata=mtime",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        let fields = bucket(|bucket| bucket.objects[&key].1.clone());
        let stored = |(name, _): &(String, String)| name == "x-amz-meta-syq-mtime";
        assert!(fields.iter().any(stored), "{fields:?}");
    }
}

/// Another copy can begin an upload of the same object as soon as this one is over, or go on with
/// the same one. The record stays then, and so does the upload.
#[test]
fn the_record_of_another_copy_stays() {
    the_record_stays("record");
}

#[test]
fn another_copy_that_goes_on_is_no_problem() {
    the_record_stays("running");
}

fn the_record_stays(name: &str) {
    let temp = test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), vec![b'x'; PARTS]).unwrap();
    *CACHE.lock().unwrap() = Some(temp.path().join("cache"));
    let server = Server::start("refused-repeats");
    let output = server
        .command_with_retries(temp.path(), 2)
        .env("XDG_CACHE_HOME", temp.path().join("cache"))
        .args([
            "--s3-endpoint",
            &server.address,
            "file",
            "--to",
            "s3://bucket",
        ])
        .args(["--as", name, "--if-exists=error-if-different"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let records: Vec<_> = records().into_iter().map(std::fs::read_to_string).collect();
    assert_eq!(records.len(), 1);
    let whose = if name == "running" {
        "running~1"
    } else {
        "another"
    };
    assert!(records[0].as_ref().unwrap().contains(whose), "{records:?}");
}

/// A rerun uses the parts that are there. They count once, also if syq looks a second time.
#[test]
fn parts_of_an_earlier_copy_count_once() {
    let temp = test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), vec![b'x'; PARTS]).unwrap();
    let server = Server::start("refused-repeats");
    for results in [&[][..], &["--results", "results.jsonl"]] {
        let output = server
            .command_with_retries(temp.path(), 2)
            .args(["--s3-endpoint", &server.address, "file"])
            .args(["--to", "s3://bucket", "--as", "never"])
            .arg("--if-exists=error-if-different")
            .args(results)
            .capture_output()
            .unwrap();
        assert!(!output.status.success(), "{}", output_text(&output));
    }
    let records = parsed_results(temp.path());
    let all = records.last().unwrap();
    assert_eq!(all["bytes_unchanged"], PARTS, "{all}");
    assert_eq!(all["bytes_transferred"], 0, "{all}");
}

/// A copy of `size` bytes with `options`, from a file or as a stream.
fn start(
    server: &Server,
    temp: &std::path::Path,
    (verb, size, pipe): (&str, usize, bool),
    options: &[&str],
) -> std::process::Child {
    let file = temp.join("file");
    std::fs::write(&file, vec![b'x'; size]).unwrap();
    // It is the same file each time.
    let time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let opened = std::fs::File::options().write(true).open(&file).unwrap();
    opened.set_modified(time).unwrap();
    let source: &[&str] = if pipe { &["--src-fd", "0"] } else { &["file"] };
    server
        .command_mode(temp, verb, 2)
        .args(["--s3-endpoint", &server.address])
        .args(source)
        .args(["--to", "s3://bucket"])
        .args(options)
        .env("XDG_CACHE_HOME", temp.join("cache"))
        .stdin(std::fs::File::open(file).unwrap())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_guarded()
        .unwrap()
}

/// Two machines want to create the same object from the same file, and both get to the upload. Only
/// one of them creates it, and knows that also if its answer gets lost. So a program can use it as
/// a lock. The other one can also have doubts, and then finds that it is not its own.
#[test]
fn only_one_of_two_copies_creates_an_object() {
    let server = Server::start("refused-repeats");
    thread::scope(|scope| {
        for (size, pipe) in [
            (SINGLE, false),
            (PARTS, false),
            (SINGLE, true),
            (PARTS, true),
        ] {
            for policy in [&["--as-new"][..], &["--if-exists=error", "--as"]] {
                for fate in ["race", "unclear"] {
                    let server = &server;
                    scope.spawn(move || {
                        let key = format!("{fate}-{size}-{pipe}-{}", policy.len());
                        let options = [policy, &[&key]].concat();
                        let copies = [(); 2].map(|()| {
                            let temp = test_support::tempdir().unwrap();
                            (
                                start(server, temp.path(), ("cp", size, pipe), &options),
                                temp,
                            )
                        });
                        let ends = copies.map(|(copy, _temp)| copy.wait_with_output().unwrap());
                        let texts = ends.each_ref().map(output_text);
                        let created = ends.iter().filter(|end| end.status.success()).count();
                        // Nobody knows who has completed one in parts.
                        let known = size == SINGLE;
                        assert_eq!(created, usize::from(known), "{key} {texts:?}");
                        let claims = texts.iter().filter(|text| text.contains(OWN)).count();
                        assert!(!known || claims == 0, "{key} {texts:?}");
                    });
                }
            }
        }
    });
}

/// Another run can go on with an upload in parts, by way of a copy of its recovery record, and
/// complete it while the first one still has doubts. Then only that one has created the object.
#[test]
fn a_clone_that_completes_an_upload_is_the_only_one_to_create_it() {
    let server = Server::start("refused-repeats");
    for policy in [&["--as-new"][..], &["--if-exists=error", "--as"]] {
        let key = format!("cloned-{}", policy.len());
        let options = [policy, &[&key]].concat();
        let temps = [(); 2].map(|()| test_support::tempdir().unwrap());
        let [one, other] = temps.each_ref().map(tempfile::TempDir::path);
        let first = start(&server, one, ("cp", PARTS, false), &options);
        let began = std::time::Instant::now();
        while !CAME.lock().unwrap().contains_key(&key) {
            assert!(began.elapsed() < Duration::from_secs(20));
            thread::sleep(Duration::from_millis(5));
        }
        let (from, to) = (one.join("cache"), other.join("cache"));
        let cloned = Command::new("cp").arg("-a").arg(from).arg(to).status();
        assert!(cloned.unwrap().success());
        let clone = start(&server, other, ("cp", PARTS, false), &options);
        let clone = clone.wait_with_output().unwrap();
        assert!(clone.status.success(), "{}", output_text(&clone));
        let first = first.wait_with_output().unwrap();
        let text = output_text(&first);
        assert!(!first.status.success(), "{text}");
        assert!(text.contains(OWN), "{text}");
        // It was the same upload.
        let begun = bucket(|bucket| std::mem::take(&mut bucket.begun));
        assert_eq!(begun, 1);
    }
}

/// A second attempt beside one without an answer is refused if that was stored. Then it is known,
/// or the error says what it may be.
#[test]
fn what_was_stored_without_an_answer_refuses_the_second_attempt() {
    let server = Server::start("refused-repeats");
    let different = &["--if-exists=error-if-different"][..];
    let raw = Some("PreconditionFailed");
    thread::scope(|scope| {
        for (fate, policy, says) in [
            ("silent", different, None),
            ("silent", &["--if-exists=keep"], None),
            ("silent", &["--if-exists=error"], None),
            ("silent", &["--as-new"], None),
            ("mute", different, raw),
        ] {
            let (server, own) = (&server, says.is_some());
            scope.spawn(move || refused(server, (SINGLE, false), fate, policy, says, own));
        }
    });
}

/// Symlinks and the markers of directories are objects as well, and so is that of the root.
#[test]
fn whatever_is_not_a_file_is_known_as_well() {
    let temp = test_support::tempdir().unwrap();
    let tree = temp.path().join("tree");
    std::fs::create_dir_all(tree.join("directory")).unwrap();
    std::os::unix::fs::symlink("nowhere", tree.join("link")).unwrap();
    let server = Server::start("refused-repeats");
    for (name, source, policy, root) in [
        ("lost-as", &["tree"][..], &["--as-new"][..], true),
        ("lost-into", &["--srcs-in", "tree"], &["--into-new"], false),
        (
            "lost-error",
            &["tree"],
            &["--if-exists=error", "--as"],
            true,
        ),
    ] {
        let output = server
            .command_with_retries(temp.path(), 2)
            .args(["--s3-endpoint", &server.address])
            .args(source)
            .args(["--to", "s3://bucket"])
            .args(policy)
            .arg(name)
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert!(output.status.success(), "{text}");
        for object in ["directory/", "link", ""]
            .into_iter()
            .take(2 + usize::from(root))
        {
            let key = format!("{name}/{object}");
            bucket(|bucket| {
                let named = bucket.named.get(&key);
                assert_eq!(named, Some(&2), "{key} {:?}", bucket.named);
                let (_, fields) = &bucket.objects[&key];
                assert!(fields.iter().any(|(name, _)| name == ID), "{key}");
            });
        }
    }
}

/// A file that is sent once more, as what was there is gone again, can get no answer either.
#[test]
fn a_file_that_is_sent_once_more_is_known_as_well() {
    let server = Server::start("refused-repeats");
    let policy = &["--if-exists=error"];
    refused(&server, (SINGLE, false), "again", policy, None, false);
}

/// A service that keeps what it has of a broken upload has not stored the file. A move keeps it
/// then.
#[test]
fn half_an_object_is_not_the_file() {
    let server = Server::start("refused-repeats");
    for pipe in [false, true] {
        for policy in [&["--as-new"][..], &["--if-exists=error", "--as"]] {
            let verbs: &[&str] = if pipe { &["cp"] } else { &["cp", "mv"] };
            for verb in verbs {
                let temp = test_support::tempdir().unwrap();
                let key = format!("half-{pipe}-{}-{verb}", policy.len());
                let options = [policy, &[&key]].concat();
                let copy = start(&server, temp.path(), (verb, SINGLE, pipe), &options);
                let output = copy.wait_with_output().unwrap();
                let text = output_text(&output);
                assert!(!output.status.success(), "{key} {text}");
                assert!(text.contains("only 50 of the 100 bytes"), "{key} {text}");
                assert!(temp.path().join("file").exists(), "{key} {text}");
            }
        }
    }
}
