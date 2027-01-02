//! An upload that must be new can be stored without an answer, and is refused when it comes again.
use super::*;
use std::{collections::BTreeMap, sync::Mutex};

type Fields = Vec<(String, String)>;
type Object = (Vec<u8>, Fields);
/// What a service with one bucket has. Each test has a process of its own.
#[derive(Default)]
struct Bucket {
    objects: BTreeMap<String, Object>,
    /// The parts of the uploads in progress, and what goes with them.
    uploads: BTreeMap<String, (BTreeMap<u32, Vec<u8>>, Fields)>,
    /// How often each name was to be given.
    named: BTreeMap<String, usize>,
}
static BUCKET: Mutex<Option<Bucket>> = Mutex::new(None);

/// The name of an object begins with what becomes of the first attempt at it:
/// - `lost` and `busy` store it, and close the connection or fail;
/// - `vanished` is like `lost`, but the service says later that the upload in parts is gone;
/// - `missed` closes the connection, and somebody else stores another file;
/// - `other` finds the file of somebody else there;
/// - `gone` does as well, but that is deleted at once;
/// - `blind` is like `lost`, and nobody may look what is there.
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
    let mut bucket = BUCKET.lock().unwrap_or_else(|e| e.into_inner());
    let Bucket {
        objects,
        uploads,
        named,
    } = bucket.get_or_insert_default();
    let refusal = b"<Error><Code>PreconditionFailed</Code></Error>";
    let completes = method == "POST" && query.contains("uploadId=");
    match method {
        "GET" if query.contains("list-type=") || path == "/bucket" || path == "/bucket/" => xml(
            socket,
            "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
        ),
        "GET" if query.contains("uploadId=") => {
            let part = |(number, data): (&u32, &Vec<u8>)| {
                let size = data.len();
                format!("<Part><PartNumber>{number}</PartNumber><ETag>\"{number}\"</ETag><Size>{size}</Size></Part>")
            };
            let parts: String = uploads[&key].0.iter().map(part).collect();
            let whole = "<IsTruncated>false</IsTruncated>";
            xml(
                socket,
                &format!("<ListPartsResult>{whole}{parts}</ListPartsResult>"),
            );
        }
        "HEAD" | "GET" => match objects.get(&key) {
            Some(_) if key.starts_with("blind") => reply(socket, 403, &[], b"", method == "HEAD"),
            Some((contents, meta)) => {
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
            uploads.insert(key, (BTreeMap::new(), meta()));
            xml(
                socket,
                "<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>",
            );
        }
        "PUT" if query.contains("partNumber=") => {
            let number = query.split("partNumber=").nth(1).unwrap();
            let number = number.split('&').next().unwrap().parse().unwrap();
            let etag = format!("\"{number}\"");
            uploads.get_mut(&key).unwrap().0.insert(number, body);
            reply(socket, 200, &[("ETag".into(), etag)], b"", false);
        }
        "DELETE" if query.contains("uploadId=") => {
            uploads.remove(&key);
            reply(socket, 204, &[], b"", false);
        }
        "PUT" | "POST" => {
            assert!(method == "PUT" || completes, "{method} {target}");
            assert_eq!(headers.get("if-none-match").map(|v| &**v), Some("*"));
            let attempt = named.entry(key.clone()).or_default();
            *attempt += 1;
            let first = *attempt == 1;
            let theirs = || (b"theirs".to_vec(), Vec::new());
            if first && (key.starts_with("other") || key.starts_with("missed")) {
                objects.insert(key.clone(), theirs());
            }
            if completes && !first && key.starts_with("vanished") {
                let error = b"<Error><Code>NoSuchUpload</Code></Error>";
                return reply(socket, 404, &[], error, false);
            }
            if first && key.starts_with("gone") || !first && objects.contains_key(&key) {
                return reply(socket, 412, &[], refusal, false);
            }
            if first && key.starts_with("other") {
                return reply(socket, 412, &[], refusal, false);
            }
            if first && key.starts_with("missed") {
                return;
            }
            let object = match completes {
                true => match uploads.remove(&key) {
                    Some((parts, meta)) => (parts.into_values().flatten().collect(), meta),
                    None => panic!("{target}"),
                },
                false => (body, meta()),
            };
            objects.insert(key.clone(), object);
            if first
                && ["lost", "vanished", "blind"]
                    .iter()
                    .any(|fate| key.starts_with(fate))
            {
                return;
            }
            if first && key.starts_with("busy") {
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

const OWN: &str = "an earlier attempt of this copy may have stored it";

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
    // A stream in parts says it in its own way.
    let says_own = [OWN, "destination may have completed"]
        .iter()
        .any(|says| text.contains(says));
    assert!(says_own == own || pipe && size == PARTS, "{case}");
    let bucket = BUCKET.lock().unwrap_or_else(|e| e.into_inner());
    let bucket = bucket.as_ref().unwrap();
    let contents = bucket.objects.get(&key).map(|(contents, _)| contents.len());
    let again = !matches!(policy, ["--as-new"] | ["--if-exists=keep"]);
    let expected = match fate {
        "other" | "missed" => Some("theirs".len()),
        "gone" => again.then_some(size),
        _ => Some(size),
    };
    assert_eq!(contents, expected, "{case}");
    if let Some(says) = says {
        assert!(text.contains(says), "{case}");
        let records = parsed_results(temp.path());
        let error = records.iter().find(|r| r["type"] == "error").unwrap();
        assert!(pipe || error["class"] == "conflict", "{records:?}");
    } else {
        // Nothing stays behind.
        assert!(!bucket.uploads.contains_key(&key), "{case}");
    }
}

const SINGLE: usize = 100;
const PARTS: usize = (5 << 20) + 100;

fn each(size: usize) {
    let server = Server::start("refused-repeats");
    let differ = Some("destination contents differ");
    let exists = Some("destination already exists");
    let raw = Some("PreconditionFailed");
    thread::scope(|scope| {
        for (policy, cases) in [
            (
                &["--if-exists=error-if-different"][..],
                [
                    ("lost", None, false),
                    ("vanished", None, false),
                    ("busy", None, false),
                    ("missed", differ, false),
                    ("other", differ, false),
                    ("gone", None, false),
                    ("blind", raw, true),
                ],
            ),
            (
                &["--if-exists=keep"],
                [
                    ("lost", None, false),
                    ("vanished", None, false),
                    ("busy", None, false),
                    ("missed", None, false),
                    ("other", None, false),
                    ("gone", None, false),
                    ("blind", None, false),
                ],
            ),
            (
                &["--if-exists=error"],
                [
                    ("lost", exists, true),
                    ("vanished", exists, true),
                    ("busy", exists, true),
                    ("missed", exists, true),
                    ("other", exists, false),
                    ("gone", None, false),
                    ("blind", raw, true),
                ],
            ),
            (
                &["--as-new"],
                [
                    ("lost", exists, true),
                    ("vanished", exists, true),
                    ("busy", exists, true),
                    ("missed", exists, true),
                    ("other", exists, false),
                    ("gone", exists, false),
                    ("blind", exists, true),
                ],
            ),
        ] {
            for (fate, says, own) in cases {
                let server = &server;
                scope.spawn(move || refused(server, (size, false), fate, policy, says, own));
            }
        }
    });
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
    thread::scope(|scope| {
        for (policy, fate, says, own) in [
            (different, "lost", None, false),
            (
                different,
                "other",
                Some("destination contents differ"),
                false,
            ),
            (error, "lost", Some("destination already exists"), true),
            (error, "other", Some("destination already exists"), false),
            (new, "lost", Some("PreconditionFailed"), true),
            (new, "other", Some("PreconditionFailed"), false),
        ] {
            for size in [SINGLE, PARTS] {
                let server = &server;
                scope.spawn(move || refused(server, (size, true), fate, policy, says, own));
            }
        }
    });
}
