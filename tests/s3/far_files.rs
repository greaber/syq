//! Whole copies to a service far away, which takes one of the files only little by little.
use super::*;

const SIZE: usize = 4 << 20;

/// The service is far away for a debug build, and so its answers take a while. It takes three
/// seconds and more for the first attempt at `held`.
pub(super) fn serve(
    socket: &mut TcpStream,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    // Whether the first attempt ended before the service had it, and how many there were.
    (ended, came): (&AtomicBool, &AtomicUsize),
) {
    thread::sleep(Duration::from_millis(60));
    if method == "HEAD" {
        let fields = [
            ("Content-Length".into(), "9".into()),
            ("ETag".into(), "\"old\"".into()),
            (
                "Last-Modified".into(),
                "Sun, 13 Sep 2020 12:26:40 GMT".into(),
            ),
        ];
        return match target.ends_with("/old/held") {
            true => reply(socket, 200, &fields, b"", true),
            false => reply(socket, 404, &[], b"", true),
        };
    }
    if method == "GET" {
        let old = "<Contents><Key>old/held</Key><Size>9</Size><ETag>\"old\"</ETag><LastModified>2020-09-13T12:26:40.000Z</LastModified></Contents>";
        let old = if target.contains("old") { old } else { "" };
        let list =
            format!("<ListBucketResult><IsTruncated>false</IsTruncated>{old}</ListBucketResult>");
        return reply(socket, 200, &[], list.as_bytes(), false);
    }
    assert_eq!(method, "PUT", "{target}");
    assert_eq!(headers["content-length"], SIZE.to_string());
    let held = target.contains("/held") && came.fetch_add(1, Ordering::SeqCst) == 0;
    for piece in vec![0; SIZE].chunks_mut(128 << 10) {
        if held {
            thread::sleep(Duration::from_millis(100));
        }
        if socket.read_exact(piece).is_err() {
            return ended.store(held, Ordering::SeqCst);
        }
    }
    reply(
        socket,
        200,
        &[("ETag".into(), "\"put\"".into())],
        b"",
        false,
    );
}

/// Copy some files and the one that is held up below `into`. How many attempts at that there were.
/// Two requests go at a time. With more, one of the others could look held up for a moment where
/// processors are busy, and use up what may go twice.
fn copy(into: &str, options: &[&str]) -> usize {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("far-files");
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for name in ["a", "b", "c", "d", "e", "held"] {
        std::fs::write(temp.path().join("tree").join(name), vec![0; SIZE]).unwrap();
    }
    let port = server.address.rsplit_once(':').unwrap().1;
    let started = std::time::Instant::now();
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1")
        .env("SYQ_TEST_S3_ROUND_TRIP_MS", "40")
        .args(["--performance-tuning", "s3-requests=2"])
        .arg("--s3-endpoint")
        .arg(format!("http://s3.us-east-1.amazonaws.com:{port}"))
        .args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", into])
        .args(options)
        .capture_output()
        .unwrap();
    let took = started.elapsed();
    assert!(output.status.success(), "{}", output_text(&output));
    let came = server.probes.load(Ordering::SeqCst);
    assert_eq!(came > 1, took < Duration::from_secs(3), "{came} {took:?}");
    // The worker of the service sees it in a moment.
    while came > 1 && !server.gate.0.load(Ordering::SeqCst) {
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(3), "the first one went on");
        thread::sleep(Duration::from_millis(5));
    }
    came
}

/// It has another attempt once all others are done. That comes only if each of them counts.
#[test]
#[cfg(target_os = "linux")]
fn a_new_file_that_is_held_up_at_the_end_goes_twice() {
    assert_eq!(copy("new", &[]), 2);
}

/// The service would not refuse one of two attempts at this.
#[test]
fn a_file_that_is_held_up_and_replaces_another_goes_once() {
    assert_eq!(copy("old", &[]), 1);
}

/// These may replace nothing. So the service refuses one of two attempts at them, and syq would
/// have to look whose it has.
#[test]
fn a_file_that_is_held_up_and_keeps_others_goes_once() {
    assert_eq!(copy("new", &["--if-exists", "keep"]), 1);
}
#[test]
fn a_file_that_is_held_up_and_has_to_be_new_goes_once() {
    assert_eq!(copy("new", &["--if-exists", "error"]), 1);
}
