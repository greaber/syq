//! One request of a large copy gets stuck on its connection while the others
//! are done in a moment. syq sends it again instead of waiting for it.
use super::*;

#[cfg(target_os = "linux")]
#[path = "../support/own_network.rs"]
mod own_network;

const PART: usize = 8 << 20;
const PARTS: usize = 12;
/// The part whose first request gets stuck.
const STUCK: usize = 5;
/// For how long, unless it comes again.
const HELD: Duration = Duration::from_secs(20);
/// For how long a service only pauses. A dead connection would end in half the time.
const PAUSED: Duration = Duration::from_secs(5);
/// The size of a file that is read slowly. Buffers may take a few megabytes at once.
const SLOW: u64 = 32 << 20;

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
    gate: &(AtomicBool, AtomicBool),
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
        "HEAD" if fault != "held-up-download" => reply(socket, 404, &[], b"", true),
        "HEAD" => reply(socket, 200, &object(PARTS * PART), b"", true),
        "GET" if target.contains("list-type=") => xml(
            socket,
            "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
        ),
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
                // So slowly that it would take over 25 seconds.
                for piece in body.chunks_mut(64 << 10) {
                    if socket.read_exact(piece).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            } else if socket.read_exact(&mut body).is_err() {
                return;
            }
            reply(socket, 200, &[("ETag".into(), "\"put\"".into())], b"", false);
        }
        "PUT" => {
            let part = target.split("partNumber=").nth(1).unwrap();
            let part: usize = part.split('&').next().unwrap().parse().unwrap();
            let held = stuck(part, gate);
            // The connection takes what fits in its buffers.
            if held && fault == "held-up-paused" {
                thread::sleep(PAUSED);
            } else if held {
                #[cfg(target_os = "linux")]
                if fault == "held-up-dead" {
                    own_network::drop_all(socket);
                    hold(gate);
                    // It would also go again once this end is closed.
                    assert!(gate.1.load(Ordering::SeqCst), "syq did not notice");
                    return;
                }
                hold(gate);
            }
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            if socket.read_exact(&mut body).is_err() {
                // The connection was given up.
                return;
            }
            assert!(body == data((part - 1) * PART, PART), "{target}");
            let held = if held { "-held" } else { "" };
            let etag = vec![("ETag".into(), format!("\"part-{part}{held}\""))];
            reply(socket, 200, &etag, b"", false);
        }
        "POST" => {
            let mut parts = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut parts).unwrap();
            let parts = String::from_utf8(parts).unwrap();
            assert_eq!(parts.matches("<PartNumber>").count(), PARTS, "{parts}");
            let held = parts.contains("-held");
            assert_eq!(held, fault == "held-up-paused", "{parts}");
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

/// Upload with a fixed number of requests. Then a part does not go again only because it
/// is slower than the others. Returns whether it did.
fn a_part_goes_again(fault: &'static str) -> bool {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), data(0, PARTS * PART)).unwrap();
    let server = Server::start(fault);
    let output = server
        .command_with_part_size(temp.path(), 5, false)
        .env("SYQ_TEST_S3_LOOK_MS", "300")
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=8M,s3-requests=3"])
        .args(["file", "--to", "s3://bucket", "--as", "object"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::SeqCst), "no part got stuck");
    server.gate.1.load(Ordering::SeqCst)
}

/// The other end of a connection is gone, as after a change of networks. Only on Linux
/// can a test arrange that.
#[cfg(target_os = "linux")]
#[test]
fn a_part_on_a_dead_connection_goes_again() {
    if own_network::in_own_network("held_up::a_part_on_a_dead_connection_goes_again") {
        assert!(a_part_goes_again("held-up-dead"));
    }
}

/// The other end is there, but reads nothing for a while.
#[test]
fn a_part_that_is_not_read_for_a_while_goes_on() {
    assert!(!a_part_goes_again("held-up-paused"));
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
    // It was found overdue, and then the file was not found any more.
    let mut events = text
        .lines()
        .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
        .map(|report| serde_json::from_str::<serde_json::Value>(report).unwrap())
        .and_then(|report| report["events"].as_array().cloned())
        .into_iter()
        .flatten();
    let overdue =
        |event: serde_json::Value| event["phase"] == "request_overdue" && event["bytes"] == SLOW;
    assert!(events.any(overdue), "{text}");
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
