//! One request of a large copy gets stuck on its connection while the others
//! are done in a moment. syq sends it again instead of waiting for it. An upload
//! goes on meanwhile, in case it is done sooner.
use super::*;

const PART: usize = 8 << 20;
const PARTS: usize = 12;
/// Enough for two second tries.
const MORE: usize = 18;
/// The part whose first request gets stuck.
const STUCK: usize = 5;
/// For how long, unless it comes again.
const HELD: Duration = Duration::from_secs(20);
/// The size of a file that is read slowly. Buffers may take a few megabytes at once.
const SLOW: u64 = 12 << 20;

fn data(offset: usize, length: usize) -> Vec<u8> {
    (offset..offset + length).map(|i| (i % 251) as u8).collect()
}

/// `gate` holds whether the part that gets stuck was requested, and whether it
/// was again.
fn stuck(part: usize, gate: &(AtomicBool, AtomicBool)) -> bool {
    if part != STUCK || !gate.0.swap(true, Ordering::SeqCst) {
        return part == STUCK;
    }
    gate.1.store(true, Ordering::SeqCst);
    false
}
fn hold(gate: &(AtomicBool, AtomicBool)) {
    let started = std::time::Instant::now();
    while !gate.1.load(Ordering::SeqCst) && started.elapsed() < HELD {
        thread::sleep(Duration::from_millis(5));
    }
}

/// Keep the buffers of connections smaller than a part, which looks sent once it is in
/// there. Linux makes room to send as many segments as may be in flight. That can be
/// hundreds if packets came in another order on earlier connections, of 64 KiB each here.
pub(super) fn keep_buffers_small(listener: &std::net::TcpListener) {
    let listener = socket2::SockRef::from(listener);
    listener.set_recv_buffer_size(64 << 10).unwrap();
    if cfg!(target_os = "linux") {
        listener.set_tcp_mss(1460).unwrap();
    }
}

pub(super) fn serve(
    socket: &mut TcpStream,
    fault: &str,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    // Of some, how often the part that gets stuck `came`.
    (gate, came): (&(AtomicBool, AtomicBool), &AtomicUsize),
    source: Option<&Path>,
) {
    let xml = |socket: &mut TcpStream, body: &str| reply(socket, 200, &[], body.as_bytes(), false);
    if matches!(method, "HEAD" | "GET") && !headers.contains_key("range") {
        // Slower answers than those of a server on the same machine, for which
        // syq plans a few large parts.
        thread::sleep(Duration::from_millis(10));
    }
    let object = |length: usize| {
        vec![
            ("Content-Length".into(), length.to_string()),
            ("ETag".into(), "\"object\"".into()),
            (
                "Last-Modified".into(),
                "Sun, 13 Sep 2020 12:26:40 GMT".into(),
            ),
        ]
    };
    match method {
        "HEAD" if target.contains("/tree/old") => reply(socket, 200, &object(9), b"", true),
        "HEAD" if fault != "held-up-download" => reply(socket, 404, &[], b"", true),
        "HEAD" => reply(socket, 200, &object(PARTS * PART), b"", true),
        "GET" if target.contains("list-type=") => {
            let old = "<Contents><Key>tree/old</Key><Size>9</Size><ETag>\"old\"</ETag><LastModified>2020-09-13T12:26:40.000Z</LastModified></Contents>";
            let old = if fault == "held-up-hung" { old } else { "" };
            let list = format!("<ListBucketResult><IsTruncated>false</IsTruncated>{old}</ListBucketResult>");
            xml(socket, &list)
        }
        "GET" => {
            let range = headers["range"].strip_prefix("bytes=").unwrap();
            let (start, end) = range.split_once('-').unwrap();
            let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
            let mut fields = object(end + 1 - start);
            let total = PARTS * PART;
            fields.push((
                "Content-Range".into(),
                format!("bytes {start}-{end}/{total}"),
            ));
            let body = data(start, end + 1 - start);
            if stuck(start / PART + 1, gate) {
                // A megabyte arrives, and then nothing.
                reply(socket, 206, &fields, &body[..1 << 20], false);
                hold(gate);
                let _ = socket.write_all(&body[1 << 20..]);
            } else {
                let again = start / PART + 1 == STUCK;
                assert!(!again || start % PART > 0, "it did not go on where it was");
                reply(socket, 206, &fields, &body, false);
            }
        }
        "POST" if target.contains("uploads") => xml(
            socket,
            "<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>",
        ),
        "PUT" if fault == "held-up-moved" => {
            let length: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; length];
            if target.split('?').next().unwrap().ends_with("/nested/file") {
                if gate.0.swap(true, Ordering::SeqCst) {
                    gate.1.store(true, Ordering::SeqCst);
                    return;
                }
                let nested = source.unwrap().parent().unwrap();
                std::fs::rename(nested, nested.with_file_name("moved")).unwrap();
                // So slowly that it takes 5 seconds.
                for piece in body.chunks_mut(64 << 10) {
                    if socket.read_exact(piece).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            } else if socket.read_exact(&mut body).is_err() {
                return;
            }
            reply(socket, 200, &[("ETag".into(), "\"put\"".into())], b"", false);
        }
        // The service has one of several files for 4 seconds before it looks whether something has
        // that name by now. Another attempt is stored at once. Somebody else has stored another
        // file since the listing, and one was there before.
        "PUT" if fault == "held-up-hung" => {
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut body).unwrap();
            let name = target.split('?').next().unwrap().rsplit('/').next().unwrap();
            let if_new = headers.get("if-none-match").is_some_and(|value| value == "*");
            if name == "taken" && if_new {
                let error = b"<Error><Code>PreconditionFailed</Code></Error>";
                return reply(socket, 412, &[], error, false);
            }
            // It is not worth it for the small one.
            assert_eq!(if_new, !["taken", "old", "small"].contains(&name), "{target}");
            if name == "hung" {
                if came.fetch_add(1, Ordering::SeqCst) == 0 {
                    // To say that the contents may follow is no answer.
                    assert_eq!(headers["expect"], "100-continue");
                    socket.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
                    thread::sleep(Duration::from_secs(4));
                }
                if gate.0.swap(true, Ordering::SeqCst) {
                    gate.1.store(true, Ordering::SeqCst);
                    let error = b"<Error><Code>PreconditionFailed</Code></Error>";
                    return reply(socket, 412, &[], error, false);
                }
            }
            reply(socket, 200, &[("ETag".into(), "\"put\"".into())], b"", false);
        }
        // One of many large files gets stuck on its connection, which stays open until the copy is
        // over. The next attempt is there in a moment, and gets no answer. Only the third does.
        "PUT" if fault == "held-up-replaced" => {
            let attempt = match target.contains("/stuck") {
                true => came.fetch_add(1, Ordering::SeqCst),
                false => 2,
            };
            if attempt > 0 {
                let length = headers["content-length"].parse::<u64>().unwrap();
                std::io::copy(&mut socket.take(length), &mut std::io::sink()).unwrap();
            }
            match attempt {
                2 => reply(socket, 200, &[("ETag".into(), "\"put\"".into())], b"", false),
                _ => hold(gate),
            }
        }
        // The service has one object or part for 15 seconds before it answers, or takes almost
        // as long to read it. Each other one takes a moment.
        "PUT" if matches!(fault, "held-up-silent" | "held-up-slow-line") => {
            if target.contains("/big?") && target.contains("partNumber=5&") {
                let first = came.fetch_add(1, Ordering::SeqCst) == 0;
                if first {
                    // The connection keeps what it has still to send after syq has given it up.
                    return thread::sleep(Duration::from_secs(18));
                }
            }
            // Among others, it is the first one that comes.
            let first = target.contains("/p/") && came.fetch_add(1, Ordering::SeqCst) == 0;
            let slow = first || ["slow", "/object?"].iter().any(|name| target.contains(name));
            let slow = slow && (!target.contains("partNumber=") || target.contains("partNumber=5&"));
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            let pieces = body.len().div_ceil(64 << 10);
            for piece in body.chunks_mut(64 << 10) {
                if slow && fault == "held-up-slow-line" {
                    thread::sleep(Duration::from_secs(13) / pieces as u32);
                }
                socket.read_exact(piece).unwrap();
            }
            let moment = Duration::from_millis(300);
            let silent = slow && fault == "held-up-silent";
            thread::sleep(if silent { Duration::from_secs(15) } else { moment });
            reply(socket, 200, &[("ETag".into(), "\"put\"".into())], b"", false);
        }
        // The first request for one part arrives whole, and is not answered, or its connection
        // ends. The second one is answered, but the service has the first one in the end, or none.
        "PUT" if matches!(fault, "held-up-answer" | "held-up-nameless" | "held-up-lost") => {
            let part = target.split("partNumber=").nth(1).unwrap();
            let part: usize = part.split('&').next().unwrap().parse().unwrap();
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut body).unwrap();
            assert!(body == data((part - 1) * PART, PART), "{target}");
            let third = part == STUCK && gate.1.load(Ordering::SeqCst);
            if stuck(part, gate) {
                if fault == "held-up-lost" {
                    return;
                }
                hold(gate);
                // The second one has its answer long before this connection ends.
                thread::sleep(Duration::from_secs(1));
                if fault == "held-up-nameless" {
                    let etag = [("ETag".into(), "\"part-first\"".into())];
                    reply(socket, 200, &etag, b"", false);
                }
                return;
            }
            if fault == "held-up-nameless" && part == STUCK {
                return reply(socket, 200, &[], b"", false);
            }
            let third = if third { "-third" } else { "" };
            let etag = vec![("ETag".into(), format!("\"part-{part}{third}\""))];
            reply(socket, 200, &etag, b"", false);
        }
        // The second request for one part, or the first one, is answered before much of it has
        // come. An object in a single request is one as well.
        "PUT" if matches!(fault, "held-up-cut" | "held-up-early") => {
            let part = target.split("partNumber=").nth(1);
            let part = part.map(|part| part.split('&').next().unwrap().parse().unwrap());
            let (start, part) = (part.unwrap_or(1) - 1, part.unwrap_or(STUCK));
            let length: usize = headers["content-length"].parse().unwrap();
            let first = came.fetch_add(usize::from(part == STUCK), Ordering::SeqCst) == 0;
            let early = part == STUCK && first == (fault == "held-up-early");
            let mut body = vec![0; if early { 64 << 10 } else { length }];
            if socket.read_exact(&mut body).is_err() {
                // Another part has ended the upload.
                return;
            }
            assert!(body == data(start * PART, body.len()), "{target}");
            if early {
                let etag = [("ETag".into(), "\"part-cut\"".into())];
                reply(socket, 200, &etag, b"", false);
                gate.1.store(true, Ordering::SeqCst);
                // Closing the connection with data in it could overtake the answer.
                thread::sleep(Duration::from_secs(2));
                return;
            }
            let mut etag = format!("\"part-{part}\"");
            if part == STUCK {
                hold(gate);
                thread::sleep(Duration::from_secs(1));
                etag = "\"part-first\"".into();
            }
            reply(socket, 200, &[("ETag".into(), etag)], b"", false);
        }
        // The service has the first of two requests for a part, and says that it lacks the second
        // one. The third one gets stuck.
        "PUT" if fault == "held-up-repair" => {
            let part = target.split("partNumber=").nth(1).unwrap();
            let part: usize = part.split('&').next().unwrap().parse().unwrap();
            let nth = match part {
                STUCK => came.fetch_add(1, Ordering::SeqCst) + 1,
                _ => 0,
            };
            if nth == 3 {
                // The connection takes what fits in its buffers.
                let started = std::time::Instant::now();
                while came.load(Ordering::SeqCst) < 4 && started.elapsed() < HELD {
                    thread::sleep(Duration::from_millis(5));
                }
                thread::sleep(Duration::from_secs(1));
            }
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            if socket.read_exact(&mut body).is_err() {
                return;
            }
            assert!(body == data((part - 1) * PART, PART), "{target}");
            match nth {
                1 => return hold(gate),
                2 => gate.1.store(true, Ordering::SeqCst),
                _ => {}
            }
            let repair = if nth > 2 { "-third" } else { "" };
            let etag = vec![("ETag".into(), format!("\"part-{part}{repair}\""))];
            reply(socket, 200, &etag, b"", false);
        }
        "DELETE" if fault == "held-up-early" => {
            let (object, query) = target.split_once('?').unwrap();
            assert_eq!(object, "/bucket/object");
            assert!(query.split('&').any(|part| part == "uploadId=id"), "{target}");
            assert!(!gate.0.swap(true, Ordering::SeqCst), "it was aborted twice");
            reply(socket, 204, &[], b"", false);
        }
        "PUT" => {
            let part = target.split("partNumber=").nth(1).unwrap();
            let part: usize = part.split('&').next().unwrap().parse().unwrap();
            let held = part == STUCK && !gate.0.swap(true, Ordering::SeqCst);
            if held {
                // The connection takes what fits in its buffers.
                hold(gate);
                // The first answer counts, and this is not to be the first one.
                thread::sleep(Duration::from_secs(1));
            }
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            if socket.read_exact(&mut body).is_err() {
                // The connection was given up.
                return;
            }
            // Until all of it has come again, the first one could still be done.
            gate.1
                .fetch_or(part == STUCK && !held, Ordering::SeqCst);
            assert!(body == data((part - 1) * PART, PART), "{target}");
            let held = if held { "-held" } else { "" };
            let etag = vec![("ETag".into(), format!("\"part-{part}{held}\""))];
            reply(socket, 200, &etag, b"", false);
        }
        "POST" if fault == "held-up-silent" => xml(
            socket,
            "<CompleteMultipartUploadResult><ETag>done</ETag></CompleteMultipartUploadResult>",
        ),
        "POST" => {
            let mut parts = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut parts).unwrap();
            let parts = String::from_utf8(parts).unwrap();
            let expected = if fault == "held-up-repair" { MORE } else { PARTS };
            assert_eq!(parts.matches("<PartNumber>").count(), expected, "{parts}");
            assert!(!parts.contains("-held"), "{parts}");
            assert!(!parts.contains("-cut"), "{parts}");
            let first = parts.contains("part-first");
            let answered = matches!(fault, "held-up-nameless" | "held-up-cut");
            assert_eq!(first, answered, "{parts}");
            let lacks = ["held-up-answer", "held-up-repair", "held-up-lost"].contains(&fault);
            if lacks && !parts.contains("-third") {
                let error = b"<Error><Code>InvalidPart</Code><Message>none</Message></Error>";
                return reply(socket, 400, &[], error, false);
            }
            xml(
                socket,
                "<CompleteMultipartUploadResult><ETag>done</ETag></CompleteMultipartUploadResult>",
            )
        }
        _ => panic!("unexpected request {method} {target}"),
    }
}

#[test]
fn a_request_stuck_on_its_connection_goes_again() {
    for upload in [true, false] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(if upload {
            "held-up-upload"
        } else {
            "held-up-download"
        });
        let mut command = server.command_with_part_size(temp.path(), 1, false);
        command
            .args(["--s3-endpoint", &server.address])
            .args(["--performance-tuning", "s3-part-size=8M"]);
        let file = temp.path().join("file");
        if upload {
            std::fs::write(&file, data(0, PARTS * PART)).unwrap();
            command.args(["file", "--to", "s3://bucket", "--as", "object"]);
        } else {
            command.args(["--from", "s3://bucket", "object", "--as", "file"]);
        }
        let started = std::time::Instant::now();
        let output = command.capture_output().unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(server.gate.1.load(Ordering::SeqCst), "it did not go again");
        assert!(started.elapsed() < HELD, "{:?}", started.elapsed());
        assert!(std::fs::read(&file).unwrap() == data(0, PARTS * PART));
    }
}

/// The service has all of a part and does not answer, so the part gets a second try. If the
/// service cannot complete the upload with the answer to that, the part goes once more.
#[test]
fn a_part_that_is_not_answered_goes_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("held-up-answer");
    let file = temp.path().join("file");
    std::fs::write(&file, data(0, PARTS * PART)).unwrap();
    let started = std::time::Instant::now();
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=8M"])
        .args(["file", "--to", "s3://bucket", "--as", "object"])
        .args(["--results", "results.jsonl"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.1.load(Ordering::SeqCst), "it did not go again");
    assert!(started.elapsed() < HELD, "{:?}", started.elapsed());
    // The part goes a third time only once the service has refused to complete the upload.
    let text = output_text(&output);
    let answers = |operation: &str| -> Vec<u64> {
        events(&text)
            .filter(|event| event["operation"] == operation)
            .filter_map(|event| event["status"].as_u64())
            .collect()
    };
    assert_eq!(answers("CompleteMultipartUpload"), [400, 200], "{text}");
    assert_eq!(answers("UploadPart"), [200; PARTS + 1], "{text}");
    // The try without an answer is there as well. None of this is a stall.
    let silent =
        |event: &serde_json::Value| event["operation"] == "UploadPart" && event["status"].is_null();
    let silent: Vec<_> = events(&text).filter(silent).collect();
    assert_eq!(silent.len(), 1, "{text}");
    assert_eq!(silent[0]["error"], "given_up", "{text}");
    assert!(text.contains(r#""stalled_s":0.0"#), "{text}");
    // It does not count twice.
    let records = parsed_results(temp.path());
    let size = Some((PARTS * PART) as u64);
    let copied = |r: &serde_json::Value| r["bytes_transferred"].as_u64() == size;
    assert!(records.iter().any(copied), "{records:?}");
}

/// The service can store a part whose connection was lost, and do so after the next try.
#[test]
fn a_part_whose_answer_was_lost_goes_once_more_if_the_service_lacks_it() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("held-up-lost");
    std::fs::write(temp.path().join("file"), data(0, PARTS * PART)).unwrap();
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=8M"])
        .args(["file", "--to", "s3://bucket", "--as", "object"])
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    let answers: Vec<_> = events(&text)
        .filter(|event| event["operation"] == "CompleteMultipartUpload")
        .filter_map(|event| event["status"].as_u64())
        .collect();
    assert_eq!(answers, [400, 200], "{text}");
}

/// The second try is answered first, but without the ETag that completing the upload needs. So
/// the answer to the first one counts.
#[test]
fn a_useless_answer_does_not_end_the_other_try() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("held-up-nameless");
    std::fs::write(temp.path().join("file"), data(0, PARTS * PART)).unwrap();
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=8M"])
        .args(["file", "--to", "s3://bucket", "--as", "object"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.1.load(Ordering::SeqCst), "it did not go again");
}

/// Copy these `contents` from a pipe, so that nobody knows how many there are before it ends.
fn stream(server: &Server, temp: &Path, contents: &[u8]) -> std::process::Output {
    let mut copy = server
        .command_with_part_size(temp, 1, false)
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=8M"])
        .args(["--src-fd", "0", "--to", "s3://bucket", "--as", "object"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let mut input = copy.stdin.take().unwrap();
    let sent = input.write_all(contents);
    drop(input);
    let output = copy.wait_with_output().unwrap();
    assert!(sent.is_ok() || !output.status.success());
    output
}

/// The same for the parts of a stream, which syq still has in memory.
#[test]
fn a_late_part_of_a_stream_goes_again() {
    for fault in ["held-up-upload", "held-up-answer", "held-up-nameless"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let started = std::time::Instant::now();
        let output = stream(&server, temp.path(), &data(0, PARTS * PART));
        let text = output_text(&output);
        assert!(output.status.success(), "{fault} {text}");
        assert!(server.gate.1.load(Ordering::SeqCst), "it did not go again");
        assert!(started.elapsed() < HELD, "{:?}", started.elapsed());
        let completed: Vec<_> = events(&text)
            .filter(|event| event["operation"] == "CompleteMultipartUpload")
            .map(|event| event["status"].as_u64().unwrap())
            .collect();
        let refused = (fault == "held-up-answer").then_some(400);
        let expected: Vec<_> = refused.into_iter().chain([200]).collect();
        assert_eq!(completed, expected, "{fault} {text}");
    }
}

/// Upload the same as a file and as a stream. One part has to come so often in the end.
fn arrives_whole(fault: &'static str, parts: usize, came: usize) {
    for streams in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let contents = data(0, parts * PART);
        let output = if streams {
            stream(&server, temp.path(), &contents)
        } else {
            std::fs::write(temp.path().join("file"), contents).unwrap();
            server
                .command_with_part_size(temp.path(), 1, false)
                .args(["--s3-endpoint", &server.address])
                .args(["--performance-tuning", "s3-part-size=8M"])
                .args(["file", "--to", "s3://bucket", "--as", "object"])
                .capture_output()
                .unwrap()
        };
        let text = output_text(&output);
        assert!(output.status.success(), "{streams} {text}");
        assert_eq!(
            server.probes.load(Ordering::SeqCst),
            came,
            "{streams} {text}"
        );
    }
}

/// An answer to a try that is not there yet does not count, and the one to the other try
/// does.
#[test]
fn a_try_accepted_before_it_was_sent_leaves_the_other_one() {
    arrives_whole("held-up-cut", PARTS, 2);
}

/// The part that goes once more can get stuck as well.
#[test]
fn a_part_that_goes_once_more_has_a_second_try() {
    arrives_whole("held-up-repair", MORE, 4);
}

/// A service cannot have stored what it accepts before all of it was sent, in parts or in a
/// single request.
#[test]
fn a_stream_accepted_before_it_was_sent_fails() {
    for length in [PARTS * PART, PART - 1] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("held-up-early");
        let output = stream(&server, temp.path(), &data(0, length));
        let text = output_text(&output);
        assert!(!output.status.success(), "{length} {text}");
        assert!(text.contains("before all of it was sent"), "{text}");
        let aborted = server.gate.0.load(Ordering::SeqCst);
        assert_eq!(aborted, length > PART, "{text}");
        assert_eq!(server.probes.load(Ordering::SeqCst), 1, "{length}");
    }
}

/// A service that refuses a new file once something has its name can get another attempt beside
/// one that it does not answer. Then the first one does no harm, however late it is.
#[cfg(target_os = "linux")]
#[test]
fn a_new_file_that_is_not_answered_comes_twice_and_is_stored_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("held-up-hung");
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    // The others are as large, so they tell how long an answer usually takes.
    for name in ["a", "b", "c", "d", "e", "f", "old", "taken", "hung"] {
        std::fs::write(temp.path().join("tree").join(name), vec![0; 2 << 20]).unwrap();
    }
    std::fs::write(temp.path().join("tree/small"), vec![0; (64 << 10) - 1]).unwrap();
    let port = server.address.rsplit_once(':').unwrap().1;
    let started = std::time::Instant::now();
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1")
        .args(["--s3-endpoint"])
        .arg(format!("http://s3.us-east-1.amazonaws.com:{port}"))
        .args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", "tree"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let took = started.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}");
    assert_eq!(server.probes.load(Ordering::SeqCst), 2);
    // The copy is over by then.
    while !server.gate.1.load(Ordering::SeqCst) {
        assert!(started.elapsed() < HELD, "the first one was never refused");
        thread::sleep(Duration::from_millis(50));
    }
}

/// A large file that gets stuck has another attempt beside it. Once that has sent all, only its
/// answer counts. The old connection still has most of the file, and knows of it.
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_was_replaced_and_is_not_answered_comes_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("held-up-replaced");
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for name in (0..119).map(|n| n.to_string()).chain(["stuck".into()]) {
        let file = std::fs::File::create(temp.path().join("tree").join(name)).unwrap();
        file.set_len(5 << 20).unwrap();
    }
    let port = server.address.rsplit_once(':').unwrap().1;
    let started = std::time::Instant::now();
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1")
        .args(["--s3-endpoint"])
        .arg(format!("http://s3.us-east-1.amazonaws.com:{port}"))
        .args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", "tree"])
        .capture_output()
        .unwrap();
    let took = started.elapsed();
    server.gate.1.store(true, Ordering::SeqCst);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(took < HELD / 2, "{took:?}");
    assert_eq!(server.probes.load(Ordering::SeqCst), 3);
}

/// What a copy to a server with this `fault` says about a stall, and for how long it stood
/// still.
fn stalls(fault: &'static str, prepare: impl Fn(&Path, &mut Command)) -> (Vec<String>, u64) {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start(fault);
    let mut command = server.command_with_part_size(temp.path(), 1, false);
    command
        .args(["--s3-endpoint", &server.address, "--stats"])
        .args(["--results", "results.jsonl"])
        .args(["--performance-tuning", "s3-part-size=8M"]);
    prepare(temp.path(), &mut command);
    let output = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_guarded()
        .unwrap()
        .wait_with_output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    let about = |line: &&str| line.contains("S3 request") || line.starts_with("stalled: ");
    let said = text.lines().filter(about).map(String::from).collect();
    let records = parsed_results(temp.path());
    let stalled = &records.last().unwrap()["timings"]["stalled_ms"];
    (said, stalled.as_u64().unwrap())
}
#[cfg(target_os = "linux")]
fn is_told(said: &[String], stalled_ms: u64) {
    assert!(
        (11_000..17_000).contains(&stalled_ms),
        "{stalled_ms} {said:?}"
    );
    assert_eq!(said.len(), 2, "{said:?}");
    let notice = "s: all data of 1 upload was sent and confirmed, but there is no answer yet";
    assert!(said.iter().any(|line| line.ends_with(notice)), "{said:?}");
    let seconds = (stalled_ms as f64 / 1000.0).round();
    assert!(said.contains(&format!("stalled: {seconds} s")), "{said:?}");
}

/// However small it is.
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_the_service_does_not_answer_is_a_stall() {
    let (said, stalled_ms) = stalls("held-up-silent", |temp, command| {
        std::fs::write(temp.join("slow"), "small").unwrap();
        command.args(["slow", "--to", "s3://bucket", "--as", "slow"]);
    });
    is_told(&said, stalled_ms);
}
/// Also if there is nothing in it.
#[cfg(target_os = "linux")]
#[test]
fn an_empty_file_that_the_service_does_not_answer_is_a_stall() {
    let (said, stalled_ms) = stalls("held-up-silent", |temp, command| {
        std::fs::write(temp.join("slow"), "").unwrap();
        command.args(["slow", "--to", "s3://bucket", "--as", "slow"]);
    });
    is_told(&said, stalled_ms);
}
/// A second try gets no answer either. It is the same part.
#[cfg(target_os = "linux")]
#[test]
fn a_part_of_a_stream_that_the_service_does_not_answer_is_a_stall() {
    let (said, stalled_ms) = stalls("held-up-silent", |temp, command| {
        std::fs::write(temp.join("input"), data(0, PARTS * PART)).unwrap();
        let input = std::fs::File::open(temp.join("input")).unwrap();
        command.args(["--src-fd", "0", "--to", "s3://bucket", "--as", "object"]);
        command.stdin(input);
    });
    is_told(&said, stalled_ms);
}

/// A connection that got stuck before, and was replaced by a second try, still has data that
/// nobody takes.
#[cfg(target_os = "linux")]
#[test]
fn a_connection_that_was_given_up_does_not_hide_a_stall() {
    let (said, stalled_ms) = stalls("held-up-silent", |temp, command| {
        std::fs::create_dir(temp.join("tree")).unwrap();
        std::fs::write(temp.join("tree/big"), data(0, PARTS * PART)).unwrap();
        std::fs::write(temp.join("tree/slow"), "small").unwrap();
        command.args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", "tree"]);
    });
    assert!(
        (10_000..16_000).contains(&stalled_ms),
        "{stalled_ms} {said:?}"
    );
    assert_eq!(said.len(), 2, "{said:?}");
}

/// The connection has all of it long before the service does.
#[test]
fn a_slow_line_is_no_stall() {
    let (said, stalled_ms) = stalls("held-up-slow-line", |temp, command| {
        std::fs::write(temp.join("slow"), vec![0; 1 << 20]).unwrap();
        command.args(["slow", "--to", "s3://bucket", "--as", "slow"]);
    });
    assert_eq!((said, stalled_ms), (vec![], 0));
}

/// Syq itself sends it slowly.
#[test]
fn a_limited_rate_is_no_stall() {
    limited_rate(|_, command| _ = command.arg("file"));
}
/// A stream is in memory before that.
#[test]
fn a_limited_rate_for_a_stream_is_no_stall() {
    limited_rate(|file, command| {
        command.args(["--src-fd", "0"]);
        command.stdin(std::fs::File::open(file).unwrap());
    });
}
fn limited_rate(from: impl Fn(&Path, &mut Command)) {
    let (said, stalled_ms) = stalls("held-up-slow-line", |temp, command| {
        let file = temp.join("file");
        std::fs::write(&file, vec![0; 400 << 10]).unwrap();
        from(&file, command);
        command.args(["--link", "src->dst,bwlimit=32K"]);
        command.args(["--to", "s3://bucket", "--as", "file"]);
    });
    assert_eq!((said, stalled_ms), (vec![], 0));
}

/// The others go on meanwhile.
#[test]
fn one_slow_answer_among_many_is_no_stall() {
    let (said, stalled_ms) = stalls("held-up-silent", |temp, command| {
        std::fs::create_dir(temp.join("tree")).unwrap();
        for i in 0..60 {
            std::fs::write(temp.join(format!("tree/{i}")), "small").unwrap();
        }
        command.args(["--performance-tuning", "s3-requests=2"]);
        command.args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", "p"]);
    });
    assert_eq!((said, stalled_ms), (vec![], 0));
}

/// Small files can go over connections of their own, which the SDK knows nothing of.
#[cfg(target_os = "linux")]
#[test]
fn one_of_many_files_that_the_service_does_not_answer_is_a_stall() {
    let (said, stalled_ms) = stalls("held-up-silent", |temp, command| {
        std::fs::create_dir(temp.join("tree")).unwrap();
        // Each of them has a connection for itself.
        for i in 0..30 {
            std::fs::write(temp.join(format!("tree/{i}")), "small").unwrap();
        }
        command.env("SYQ_S3_LANES", "all");
        // Nor does the copy seem to have lost track, although that would show sooner.
        command.env("SYQ_TEST_S3_STUCK_EVERY_MS", "20");
        command.args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", "p"]);
    });
    is_told(&said, stalled_ms);
}

/// What the requests of a copy with `SYQ_S3_DIAGNOSTICS` did.
fn events(text: &str) -> impl Iterator<Item = serde_json::Value> {
    text.lines()
        .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
        .map(|report| serde_json::from_str::<serde_json::Value>(report).unwrap())
        .and_then(|report| report["events"].as_array().cloned())
        .into_iter()
        .flatten()
}

/// A file is found by its path again for each request that sends it, also if
/// that is because the last one got stuck.
#[test]
fn a_file_that_moved_does_not_go_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let tree = temp.path().join("tree");
    for directory in ["nested", "others"] {
        std::fs::create_dir_all(tree.join(directory)).unwrap();
    }
    let sparse = |name: &str, size: u64| {
        let file = std::fs::File::create(tree.join(name)).unwrap();
        file.set_len(size).unwrap();
    };
    sparse("nested/file", SLOW);
    for i in 0..10 {
        sparse(&format!("others/{i}"), 12 << 20);
    }
    let server = Server::with_source("held-up-moved", Some(&tree.join("nested/file")));
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=64M"])
        .args([
            "--srcs-in",
            "tree",
            "--to",
            "s3://bucket",
            "--into",
            "backup",
            "--results",
            "results.jsonl",
        ])
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    // It was found slow, and then the file was not found any more. If the others are done
    // by then, the slow one goes on.
    let mut events = events(&text);
    let slow = |event: serde_json::Value| {
        let phases = ["request_overdue", "request_late"];
        phases.iter().any(|phase| event["phase"] == *phase) && event["bytes"] == SLOW
    };
    assert!(events.any(slow), "{text}");
    let records = parsed_results(temp.path());
    let mut failed = records.iter().filter(|r| r["disposition"] == "failed");
    assert_eq!(
        failed.next().unwrap()["os_kind"],
        "not_found",
        "{records:?}"
    );
    assert!(failed.next().is_none(), "{records:?}");
    assert!(server.gate.0.load(Ordering::SeqCst), "it was not sent");
    assert!(!server.gate.1.load(Ordering::SeqCst), "it was sent again");
}
