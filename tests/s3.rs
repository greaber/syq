//! Network fault tests use a local independent HTTP fixture. Real S3 protocol
//! and signature interoperability are exercised by scripts/test-s3.py.
#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use crate::process::CommandExt as _;
#[path = "support/temp.rs"]
mod test_support;

#[path = "s3/streams.rs"]
mod streams;

#[path = "s3/file_options.rs"]
mod file_options;

#[path = "s3/mv.rs"]
mod mv;

#[path = "s3/listing.rs"]
mod listing;

#[path = "support/nofile.rs"]
mod nofile;

#[path = "s3/compare.rs"]
mod compare;

#[path = "s3/checking.rs"]
mod checking;

#[path = "s3/map.rs"]
mod map;

#[path = "s3/expressions.rs"]
mod expressions;

#[path = "s3/metadata_updates.rs"]
mod metadata_updates;

#[path = "s3/metadata_fields.rs"]
mod metadata_fields;

#[path = "s3/existing_policy.rs"]
mod existing_policy;

#[path = "s3/rechecks.rs"]
mod rechecks;

#[path = "s3/recovery.rs"]
mod recovery;

#[path = "s3/file_body.rs"]
mod file_body;

#[path = "s3/far_files.rs"]
mod far_files;
#[path = "s3/held_up.rs"]
mod held_up;
#[path = "s3/late_attempts.rs"]
mod late_attempts;
#[path = "s3/refused_repeats.rs"]
mod refused_repeats;

#[path = "s3/directory_permissions.rs"]
mod directory_permissions;

#[path = "support/executable.rs"]
mod executable;

#[path = "s3/server_copies.rs"]
mod server_copies;

#[path = "s3/directory_markers.rs"]
mod directory_markers;

#[path = "s3/cross_provider.rs"]
mod cross_provider;

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command, Output},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

/// Tests pass this with `--s3-write-header`; the server rejects it on any
/// request other than PutObject, CopyObject, or CreateMultipartUpload.
const WRITE_PROBE: &str = "x-syq-write-probe";
const TREAT_HTTP_AS_HTTPS: &str = "SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS";

struct Server {
    address: String,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    thread: Option<thread::JoinHandle<()>>,
    gate: Arc<(AtomicBool, AtomicBool)>,
    /// Requests carrying the write-only probe header; `serve` checks each one.
    probes: Arc<AtomicUsize>,
}
impl Server {
    fn start(fault: &'static str) -> Self {
        Self::with_source(fault, None)
    }
    fn with_source(fault: &'static str, source: Option<&Path>) -> Self {
        let source = source.map(Arc::<Path>::from);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if fault.starts_with("held-up") {
            held_up::keep_buffers_small(&listener);
        }
        if fault == "far-files" {
            let listener = socket2::SockRef::from(&listener);
            listener.set_recv_buffer_size(64 << 10).unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new((AtomicBool::new(false), AtomicBool::new(false)));
        let probes = Arc::new(AtomicUsize::new(0));
        let worker_probes = probes.clone();
        let worker_gate = gate.clone();
        let stopping = stop.clone();
        let count = requests.clone();
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let count = count.clone();
                        let gate = worker_gate.clone();
                        let probes = worker_probes.clone();
                        let source = source.clone();
                        workers.push(thread::spawn(move || {
                            serve(socket, fault, count, gate, probes, source.as_deref())
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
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
            stop,
            requests,
            thread: Some(handle),
            gate,
            probes,
        }
    }
    fn command(&self, temp: &Path) -> Command {
        self.command_with_retries(temp, 0)
    }
    fn command_for(&self, temp: &Path, mode: &str) -> Command {
        self.command_mode(temp, mode, 0)
    }
    fn command_with_retries(&self, temp: &Path, retries: u32) -> Command {
        self.command_mode(temp, "cp", retries)
    }
    fn command_mode(&self, temp: &Path, mode: &str, retries: u32) -> Command {
        self.command_mode_with_part_size(temp, mode, retries, true)
    }
    fn command_with_part_size(&self, temp: &Path, retries: u32, explicit: bool) -> Command {
        self.command_mode_with_part_size(temp, "cp", retries, explicit)
    }
    fn command_mode_with_part_size(
        &self,
        temp: &Path,
        mode: &str,
        retries: u32,
        explicit: bool,
    ) -> Command {
        let retries = retries.to_string();
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        if mode == "rm" {
            command.args([
                "rm",
                "--s3-region",
                "us-east-1",
                "--s3-header",
                "X-Tigris-Consistent: true",
                "--no-progress",
            ]);
        } else {
            command.args([
                "cp",
                "--s3-region",
                "us-east-1",
                "--s3-retries",
                &retries,
                "--s3-header",
                "X-Tigris-Consistent: true",
                "--no-progress",
                "--performance-tuning",
                "s3-parts-per-object=3",
            ]);
        }
        command
            .env("AWS_ACCESS_KEY_ID", "test-access")
            .env("AWS_SECRET_ACCESS_KEY", "test-secret")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env_remove("AWS_ENDPOINT_URL")
            .env_remove("AWS_ENDPOINT_URL_S3")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_CONFIG_FILE", temp.join("no-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", temp.join("no-credentials"))
            .env("XDG_CACHE_HOME", temp.join("cache"))
            // These servers speak plain HTTP; test the HTTPS upload behavior.
            // Tests of plain-HTTP uploads remove this.
            .env(TREAT_HTTP_AS_HTTPS, "1")
            .current_dir(temp);
        if mode == "cp" && explicit {
            command.args(["--performance-tuning", "s3-part-size=5M"]);
        }
        command
    }
    /// As `command`, but an object has eight parts in flight, not three:
    /// enough failures in a row to look like an outage.
    fn command_with_eight_parts_at_once(&self, temp: &Path) -> Command {
        let usual = self.command(temp);
        let mut command = Command::new(usual.get_program());
        command.current_dir(temp).args(usual.get_args().map(|arg| {
            if arg == "s3-parts-per-object=3" {
                "s3-parts-per-object=8".as_ref()
            } else {
                arg
            }
        }));
        for (name, value) in usual.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command
    }
    fn cp(&self, temp: &Path, args: &[&str]) -> Output {
        self.command(temp)
            .args(["--s3-endpoint", &self.address])
            .args(args)
            .capture_output()
            .unwrap()
    }
    /// Like `cp`, at a server taken to list in byte order, as this one does:
    /// only there may a destination listing show a key absent. Release
    /// builds cannot take a loopback endpoint to.
    #[cfg(debug_assertions)]
    fn cp_in_byte_order(&self, temp: &Path, args: &[&str]) -> Output {
        self.command(temp)
            .env("SYQ_TEST_S3_DIVIDE_LISTINGS", "1")
            .args(["--s3-endpoint", &self.address])
            .args(args)
            .capture_output()
            .unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}

const SIZE: usize = 6 * 1024 * 1024 + 7;
/// PutObject, CopyObject, or CreateMultipartUpload, judged independently of
/// syq's own classification.
fn writes_object(method: &str, target: &str) -> bool {
    let query = target
        .split_once('?')
        .map_or(vec![], |(_, query)| query.split('&').collect());
    let keys = query
        .iter()
        .map(|pair| pair.split('=').next().unwrap())
        .filter(|key| *key != "x-id")
        .collect::<Vec<_>>();
    match method {
        "PUT" => keys.is_empty(),
        "POST" => keys == ["uploads"],
        _ => false,
    }
}

/// Content-MD5 as S3 request headers encode it.
fn content_md5(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use md5::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(bytes))
}

/// No request checksum and an unsigned payload: HTTPS protects the transfer.
fn assert_unchecked_upload(headers: &std::collections::HashMap<String, String>) {
    assert!(
        !headers
            .keys()
            .any(|name| name.starts_with("x-amz-checksum") || name == "content-md5"),
        "{headers:?}"
    );
    assert_eq!(headers["x-amz-content-sha256"], "UNSIGNED-PAYLOAD");
}

/// What a client sent up to the end of its headers, and nothing of the body
/// after them. It is cut short if the connection ends or fails first. Taking
/// them byte by byte would need a system call for each, which was most of what
/// these tests cost.
fn read_head(socket: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    // Not on the stack: some servers keep those of all their threads to the end.
    let mut chunk = vec![0; 4096];
    while let Ok(ready @ 1..) = socket.peek(&mut chunk) {
        let before = head.len();
        head.extend_from_slice(&chunk[..ready]);
        // The end can have begun in what came before.
        let from = before.saturating_sub(3);
        let end = head[from..].windows(4).position(|four| four == b"\r\n\r\n");
        if let Some(at) = end {
            head.truncate(from + at + 4);
        }
        let taken = head.len() - before;
        if socket.read_exact(&mut chunk[..taken]).is_err() {
            head.truncate(before);
            break;
        }
        if end.is_some() {
            break;
        }
    }
    head
}

#[test]
fn read_head_takes_the_headers_and_leaves_the_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // The pieces that arrive one after another, and the headers to expect. A
    // look at the socket shows 4 KiB, so longer headers take several.
    let mut cases = Vec::new();
    let body = b"\r\n\r\n\0\xffbody\r\n\r\n";
    for filler in [0, 4070, 4096, 70_000] {
        let head = format!("PUT /k HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(filler)).into_bytes();
        for cut in head.len() - 4..=head.len() {
            let sent = [&head[..], body].concat();
            cases.push((
                vec![sent[..cut].to_vec(), sent[cut..].to_vec()],
                head.clone(),
            ));
        }
        cases.push((vec![[&head[..], body].concat()], head.clone()));
        // The connection ends in the middle of the headers.
        let part = head[..head.len() - 1].to_vec();
        cases.push((vec![part.clone()], part));
    }
    for (pieces, expected) in cases {
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_nodelay(true).unwrap();
        let mut server = listener.accept().unwrap().0;
        let whole = expected.ends_with(b"\r\n\r\n");
        let sending = thread::spawn(move || {
            for piece in pieces {
                client.write_all(&piece).unwrap();
                thread::sleep(Duration::from_millis(20));
            }
        });
        assert!(read_head(&mut server) == expected);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, if whole { &body[..] } else { b"" });
        sending.join().unwrap();
    }
}

/// An AWS bucket with an Object Lock default retention period rejects
/// uploads without Content-MD5 or a checksum.
fn reply_checksum_required(socket: &mut TcpStream) {
    reply(
        socket,
        400,
        &[],
        b"<Error><Code>InvalidRequest</Code><Message>Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters</Message></Error>",
        false,
    );
}

/// The next request on a connection and its headers, unless the client is done
/// or sends too much.
fn next_request(
    socket: &mut TcpStream,
    requests: &AtomicUsize,
) -> Option<(String, std::collections::HashMap<String, String>)> {
    let raw = read_head(socket);
    if !raw.ends_with(b"\r\n\r\n") || raw.len() > 65536 {
        return None;
    }
    requests.fetch_add(1, Ordering::Relaxed);
    let text = String::from_utf8(raw).unwrap();
    let headers = text
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Some((text, headers))
}

/// What holds for every request that these tests make of storage.
fn check_request(
    first: &str,
    headers: &std::collections::HashMap<String, String>,
    probes: &AtomicUsize,
) {
    let authorization = headers.get("authorization").unwrap();
    assert!(
        authorization.contains("x-tigris-consistent"),
        "custom header was not signed"
    );
    assert_eq!(
        headers.get("x-tigris-consistent").map(String::as_str),
        Some("true")
    );
    if headers.contains_key(WRITE_PROBE) {
        let mut words = first.split_whitespace();
        assert!(
            writes_object(words.next().unwrap(), words.next().unwrap()),
            "object-writing header on {first}"
        );
        probes.fetch_add(1, Ordering::Relaxed);
    }
}

fn serve(
    mut socket: TcpStream,
    fault: &str,
    requests: Arc<AtomicUsize>,
    gate: Arc<(AtomicBool, AtomicBool)>,
    probes: Arc<AtomicUsize>,
    source: Option<&Path>,
) {
    // BSD can inherit the listener's nonblocking mode; this handler uses
    // blocking I/O with timeouts on every platform.
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let Some((text, headers)) = next_request(&mut socket, &requests) else {
        return;
    };
    let first = text.lines().next().unwrap();
    let method = first.split_whitespace().next().unwrap();
    if fault.starts_with("from-server") {
        server_copies::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
        );
        return;
    }
    check_request(first, &headers, &probes);
    if fault.starts_with("compare") {
        compare::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
            &requests,
        );
        return;
    }
    if fault == "checking" {
        checking::serve(
            &mut socket,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
        );
        return;
    }
    if fault.starts_with("existing-policy") {
        existing_policy::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
        );
        return;
    }
    if fault.starts_with("file-body-") {
        file_body::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
        );
        return;
    }
    if fault == "far-files" {
        let target = first.split_whitespace().nth(1).unwrap();
        far_files::serve(&mut socket, method, target, &headers, (&gate.0, &probes));
        return;
    }
    if fault == "late-attempts" {
        let target = first.split_whitespace().nth(1).unwrap();
        late_attempts::serve(&mut socket, method, target, &headers);
        return;
    }
    if fault == "refused-repeats" {
        let target = first.split_whitespace().nth(1).unwrap();
        refused_repeats::serve(&mut socket, method, target, &headers);
        return;
    }
    if fault.starts_with("held-up-") {
        held_up::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            (&gate, &probes),
            source,
        );
        return;
    }
    if fault.starts_with("recovery-upload-") {
        recovery::serve_upload(
            &mut socket,
            fault,
            source,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
        );
        return;
    }
    if fault.starts_with("mapping-plan-") {
        let path = first.split_whitespace().nth(1).unwrap();
        if method == "HEAD" {
            if fault.starts_with("mapping-plan-serial") {
                assert!(
                    !gate.0.swap(true, Ordering::AcqRel),
                    "exceeded the HEAD request limit"
                );
                thread::sleep(Duration::from_millis(10));
                gate.0.store(false, Ordering::Release);
            } else if path == "/bucket/first" || path == "/bucket/first/" {
                if fault == "mapping-plan-marker" && !path.ends_with('/') {
                    reply(&mut socket, 404, &[], b"", true);
                    return;
                }
                // The first source (including its marker fallback) must not
                // prevent other metadata requests from making progress.
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut report = std::time::Instant::now() + Duration::from_secs(1);
                while !gate.0.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                    if std::time::Instant::now() >= report {
                        eprintln!("mapping fixture: waiting for concurrent HEAD");
                        report += Duration::from_secs(1);
                    }
                }
                assert!(
                    gate.0.load(Ordering::Acquire),
                    "mapping HEADs did not overlap"
                );
            } else {
                gate.0.store(true, Ordering::Release);
            }
            if path.starts_with("/bucket/file39") {
                let status = match fault {
                    "mapping-plan-missing" => Some(404),
                    "mapping-plan-denied" => Some(403),
                    _ => None,
                };
                if let Some(status) = status {
                    reply(&mut socket, status, &[], b"", true);
                    return;
                }
                gate.1.store(true, Ordering::Release);
            }
        } else {
            assert_eq!(method, "GET");
            assert!(
                matches!(fault, "mapping-plan-ok" | "mapping-plan-marker")
                    || fault.starts_with("mapping-plan-serial"),
                "copied before completing source validation"
            );
            assert!(
                gate.1.load(Ordering::Acquire),
                "copied before inspecting the last source"
            );
            assert!(!headers.contains_key("if-match"));
        }
        let data: &[u8] = if path.ends_with('/') { b"" } else { b"data" };
        reply(
            &mut socket,
            200,
            &[
                ("Content-Length".into(), data.len().to_string()),
                ("ETag".into(), "\"planned\"".into()),
            ],
            data,
            method == "HEAD",
        );
        return;
    }
    if fault.starts_with("metadata-fields-") {
        metadata_fields::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
        );
        return;
    }
    if fault.starts_with("metadata-update-") {
        metadata_updates::serve(
            &mut socket,
            fault,
            method,
            first.split_whitespace().nth(1).unwrap(),
            &headers,
            &gate,
        );
        return;
    }
    if fault == "mapping-metadata-rerun" {
        let data = vec![b'x'; 65536];
        let fields = vec![
            ("ETag".into(), "\"mapping-object\"".into()),
            ("Content-Length".into(), data.len().to_string()),
            ("x-amz-meta-syq-format".into(), "1".into()),
            ("x-amz-meta-syq-kind".into(), "file".into()),
            ("x-amz-meta-syq-mode".into(), "416".into()),
            ("x-amz-meta-syq-uid".into(), "0".into()),
            ("x-amz-meta-syq-gid".into(), "0".into()),
            ("x-amz-meta-syq-mtime".into(), "123".into()),
            ("x-amz-meta-syq-mtime-nsec".into(), "456".into()),
        ];
        match method {
            "HEAD" if !gate.0.load(Ordering::Acquire) => reply(&mut socket, 404, &[], b"", true),
            "HEAD" => reply(&mut socket, 200, &fields, b"", true),
            "GET" => reply(&mut socket, 200, &fields, &data, false),
            "PUT" => {
                let length: usize = headers["content-length"].parse().unwrap();
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                assert_eq!(body, data);
                assert_eq!(headers["x-amz-meta-syq-mtime"], "123");
                assert_eq!(headers["x-amz-meta-syq-mtime-nsec"], "456");
                gate.0.store(true, Ordering::Release);
                reply(
                    &mut socket,
                    200,
                    &[("ETag".into(), "\"mapping-object\"".into())],
                    b"",
                    false,
                );
            }
            _ => panic!("unexpected mapping request {first}"),
        }
        return;
    }
    if fault == "copy-root-marker"
        || fault == "copy-root-marker-owned"
        || fault == "copy-root-marker-foreign"
    {
        let path = first.split_whitespace().nth(1).unwrap();
        match (method, path.split('?').next().unwrap()) {
            ("HEAD", "/source/data") => reply(&mut socket, 404, &[], b"", true),
            // Shows that no object needs to be asked about.
            ("GET", "/destination/") if path.contains("list-type=2") => reply(&mut socket, 200, &[],
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>", false),
            ("GET", "/source/") if path.contains("list-type=2") => reply(&mut socket, 200, &[],
                b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>data/</Key><Size>0</Size></Contents><Contents><Key>data/child</Key><Size>4</Size></Contents></ListBucketResult>", false),
            ("HEAD", "/source/data/") => {
                let mut fields: Vec<(String, String)> = vec![
                    ("Content-Length".into(), "0".into()),
                    ("ETag".into(), "\"marker\"".into()),
                    ("Last-Modified".into(), "Wed, 01 Jan 2020 00:00:00 GMT".into()),
                ];
                if fault != "copy-root-marker" {
                    // The owned marker records the test's own account, which
                    // a download may give the directory without privilege;
                    // the foreign one an account and group it may not.
                    let (uid, gid) = if fault == "copy-root-marker-owned" {
                        unsafe { (libc::geteuid(), libc::getegid()) }
                    } else {
                        foreign_owner()
                    };
                    for (name, value) in [
                        ("format", "1".to_owned()),
                        ("kind", "dir".to_owned()),
                        ("mode", "493".to_owned()),
                        ("uid", uid.to_string()),
                        ("gid", gid.to_string()),
                        ("mtime", "1577836800".to_owned()),
                        ("mtime-nsec", "0".to_owned()),
                    ] {
                        fields.push((format!("x-amz-meta-syq-{name}"), value));
                    }
                }
                reply(&mut socket, 200, &fields, b"", true)
            }
            ("GET", "/source/data/child") => reply(&mut socket, 200,
                &[("ETag".into(), "\"source\"".into())], b"data", false),
            ("HEAD", "/source/data/child") => reply(&mut socket, 200,
                &[("Content-Length".into(), "4".into()), ("ETag".into(), "\"source\"".into())], b"", true),
            ("PUT", "/destination/child") => reply(&mut socket, 200, &[],
                b"<CopyObjectResult><ETag>&quot;copied&quot;</ETag></CopyObjectResult>", false),
            _ => panic!("unexpected root-marker request: {first}"),
        }
        return;
    }
    if fault == "marker-head-failure" {
        let path = first.split_whitespace().nth(1).unwrap();
        if method == "HEAD" {
            reply(
                &mut socket,
                if path == "/source/data/marker/" {
                    403
                } else {
                    404
                },
                &[],
                b"",
                true,
            );
        } else {
            assert_eq!(method, "GET", "mutation after failed source HEAD");
            let body = if path.starts_with("/source/") {
                "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>data/marker/</Key><Size>0</Size></Contents></ListBucketResult>"
            } else {
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
            };
            reply(&mut socket, 200, &[], body.as_bytes(), false);
        }
        return;
    }
    if fault == "server-tree-region"
        && first
            .split_whitespace()
            .nth(1)
            .unwrap()
            .starts_with("/destination")
    {
        assert_eq!(method, "GET", "copying continued after discovery failed");
        reply(
            &mut socket,
            301,
            &[("x-amz-bucket-region".into(), "eu-central-1".into())],
            b"",
            false,
        );
        return;
    }
    if fault.starts_with("server-tree") {
        let path = first.split_whitespace().nth(1).unwrap();
        if method == "HEAD" {
            if path == "/source/data" {
                reply(&mut socket, 404, &[], b"", true);
            } else if path.starts_with("/destination/")
                && (fault.ends_with("unsupported") || fault.ends_with("denied"))
            {
                // Destinations listed at the source's size are compared, so
                // their HEADs ask for checksums while the service allows it.
                let checksums = headers.contains_key("x-amz-checksum-mode");
                if fault.ends_with("unsupported") {
                    assert!(
                        !(checksums && path.ends_with("/b")),
                        "unsupported checksum mode retried on another object"
                    );
                }
                let mut fields = vec![("Content-Length".into(), "4".into())];
                if fault.ends_with("denied") && path.ends_with("/b") {
                    assert!(
                        checksums,
                        "one object's permission failure disabled other checksum reads"
                    );
                    // Only the matching SHA-256 shows that b need not be copied.
                    fields.push(("ETag".into(), "\"other\"".into()));
                    fields.push(("x-amz-checksum-type".into(), "FULL_OBJECT".into()));
                    fields.push(("x-amz-checksum-sha256".into(), "AAAA".into()));
                } else {
                    fields.push(("ETag".into(), "\"source\"".into()));
                }
                reply(&mut socket, 200, &fields, b"", true);
            } else if path.starts_with("/destination/")
                && (fault.ends_with("skipped") || fault.ends_with("missing"))
            {
                if fault.ends_with("missing") {
                    reply(&mut socket, 404, &[], b"", true);
                } else {
                    reply(
                        &mut socket,
                        200,
                        &[
                            ("Content-Length".into(), "4".into()),
                            ("ETag".into(), "\"source\"".into()),
                        ],
                        b"",
                        true,
                    );
                }
            } else {
                assert!(
                    path.starts_with("/source/data/"),
                    "unnecessary destination HEAD: {path}"
                );
                let checksums = headers.contains_key("x-amz-checksum-mode");
                if fault.ends_with("unsupported") && checksums {
                    // A service that does not implement checksum reads is
                    // remembered: no other object asks again.
                    assert!(
                        !gate.0.swap(true, Ordering::SeqCst),
                        "unsupported checksum mode retried on another object"
                    );
                    reply(&mut socket, 501, &[], b"", true);
                } else if fault.ends_with("denied") && path.ends_with("/a") && checksums {
                    // A denial can depend on the object, as with KMS keys.
                    reply(&mut socket, 403, &[], b"", true);
                } else {
                    // No other destination here can match by checksum: none is
                    // listed with the source's size, or it is kept anyway.
                    assert!(fault.ends_with("denied") || !checksums);
                    let mut fields = vec![
                        ("Content-Length".into(), "4".into()),
                        ("ETag".into(), "\"source\"".into()),
                    ];
                    if fault.ends_with("denied") && path.ends_with("/b") {
                        assert!(
                            checksums,
                            "one object's permission failure disabled other checksum reads"
                        );
                        fields.push(("x-amz-checksum-type".into(), "FULL_OBJECT".into()));
                        fields.push(("x-amz-checksum-sha256".into(), "AAAA".into()));
                    }
                    reply(&mut socket, 200, &fields, b"", true);
                }
            }
        } else if method == "GET" {
            let keys: &[&str] = if path.starts_with("/source?") || path.starts_with("/source/?") {
                &["data/a", "data/b"]
            } else {
                // A copy that goes by what exists lists it before it copies, and
                // again to prune.
                let twice = fault.ends_with("skipped") || fault.ends_with("missing");
                assert!(
                    !gate.1.swap(true, Ordering::SeqCst) || twice,
                    "destination listing was not reused for prune"
                );
                if fault.ends_with("skipped") || fault.ends_with("missing") {
                    &["out/a/part1", "out/b/part1"]
                } else if fault.ends_with("unsupported") || fault.ends_with("denied") {
                    &["out/a", "out/b"]
                } else if fault.ends_with("prune") || fault.ends_with("changed") {
                    &["out/a/part1"]
                } else {
                    &[]
                }
            };
            let entries: String = keys
                .iter()
                .map(|key| format!("<Contents><Key>{key}</Key><Size>4</Size></Contents>"))
                .collect();
            let body = format!(
                "<ListBucketResult><IsTruncated>false</IsTruncated>{entries}</ListBucketResult>"
            );
            reply(&mut socket, 200, &[], body.as_bytes(), false);
        } else if method == "PUT" {
            assert!(
                matches!(
                    path.split('?').next().unwrap(),
                    "/destination/out/a" | "/destination/out/b"
                ),
                "{path}"
            );
            assert!(
                !fault.ends_with("unsupported") && !fault.ends_with("denied"),
                "matching object was copied: {path}"
            );
            assert_eq!(headers.get("if-none-match").map(String::as_str), None);
            assert_eq!(headers["x-amz-copy-source-if-match"], "\"source\"");
            if fault.ends_with("changed") {
                reply(
                    &mut socket,
                    412,
                    &[],
                    b"<Error><Code>PreconditionFailed</Code></Error>",
                    false,
                );
                return;
            }
            reply(
                &mut socket,
                200,
                &[],
                b"<CopyObjectResult><ETag>&quot;copied&quot;</ETag></CopyObjectResult>",
                false,
            );
        } else if method == "POST" && path.contains("delete") {
            assert!(fault.ends_with("prune"));
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            assert!(body.contains("<Key>out/a/part1</Key>"), "{body}");
            assert_eq!(body.matches("<Key>").count(), 1);
            reply(
                &mut socket,
                200,
                &[],
                b"<DeleteResult><Deleted><Key>out/a/part1</Key></Deleted></DeleteResult>",
                false,
            );
        } else {
            panic!("unexpected server-copy request: {first}");
        }
        return;
    }
    if fault == "symlink-transfer-denied" {
        let path = first.split_whitespace().nth(1).unwrap();
        if method == "GET" && path.contains("list-type=2") {
            reply(&mut socket, 200, &[],
                b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>data/original</Key><Size>4</Size></Contents></ListBucketResult>", false);
        } else if method == "HEAD" && path == "/source/data" {
            reply(&mut socket, 404, &[], b"", true);
        } else if method == "HEAD" && path.starts_with("/source/") {
            let mut fields = vec![
                ("Content-Length".into(), "4".into()),
                ("ETag".into(), "\"source-etag\"".into()),
            ];
            for (name, value) in [
                ("syq-format", "1"),
                ("syq-kind", "symlink"),
                ("syq-mode", "511"),
                ("syq-uid", "0"),
                ("syq-gid", "0"),
                ("syq-mtime", "1700000000"),
                ("syq-mtime-nsec", "0"),
            ] {
                fields.push((format!("x-amz-meta-{name}"), value.into()));
            }
            reply(&mut socket, 200, &fields, b"", true);
        } else {
            assert!(method == "HEAD" || method == "GET", "{first}");
            reply(
                &mut socket,
                403,
                &[],
                b"<Error><Code>AccessDenied</Code></Error>",
                method == "HEAD",
            );
        }
        return;
    }
    if fault.starts_with("server-copy") {
        let path = first.split_whitespace().nth(1).unwrap();
        let multipart = fault.contains("multipart");
        let comparison = fault.contains("compare");
        if fault.contains("mapping-metadata")
            && ((method == "PUT" && !multipart) || (method == "POST" && path.contains("uploads")))
        {
            assert_eq!(headers["x-amz-meta-syq-mode"], "416");
            assert_eq!(headers["x-amz-meta-syq-mtime"], "123");
            assert_eq!(headers["x-amz-meta-syq-mtime-nsec"], "456");
            assert_eq!(headers["expires"], "0");
            assert_eq!(headers["x-amz-meta-project"], "keep");
            if !multipart {
                assert_eq!(headers["x-amz-metadata-directive"], "REPLACE");
            }
        }

        if fault.contains("override-storage-class") && !writes_object(method, path) {
            assert_eq!(headers["x-amz-storage-class"], "STANDARD", "{first}");
        } else if fault.contains("storage-class") {
            assert_eq!(
                headers["x-amz-storage-class"], "INTELLIGENT_TIERING",
                "{first}"
            );
        } else {
            assert!(
                !headers.contains_key("x-amz-storage-class"),
                "source class must not be preserved by default"
            );
        }
        if method == "GET"
            && path.contains("list-type=2")
            && fault == "server-copy-multipart-cached-unsupported"
        {
            reply(
                &mut socket,
                200,
                &[],
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
                false,
            );
        } else if method == "HEAD" {
            if fault == "server-copy-heads-overlap" && path.starts_with("/source/") {
                let (mine, other) = if path == "/source/original" {
                    (&gate.0, &gate.1)
                } else {
                    (&gate.1, &gate.0)
                };
                mine.store(true, Ordering::Release);
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while !other.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
                assert!(
                    other.load(Ordering::Acquire),
                    "source planning HEADs did not overlap"
                );
            }
            if matches!(
                fault,
                "server-copy-compare-unavailable"
                    | "server-copy-compare-bad-request"
                    | "server-copy-compare-unsupported"
            ) && headers.contains_key("x-amz-checksum-mode")
            {
                let status = match fault {
                    "server-copy-compare-bad-request" => 400,
                    "server-copy-compare-unsupported" => 501,
                    _ => 403,
                };
                reply(&mut socket, status, &[], b"", true);
                return;
            }
            if fault == "server-copy-compare-recheck-down"
                && path.starts_with("/source/")
                && headers.contains_key("x-amz-checksum-mode")
            {
                reply(&mut socket, 503, &[], b"", true);
                return;
            }
            // Like S3, report checksums only when asked for them.
            let checksums = headers.contains_key("x-amz-checksum-mode");
            let source = path.starts_with("/source/");
            if source || comparison {
                let same_etag = !matches!(
                    fault,
                    "server-copy-compare-checksum"
                        | "server-copy-compare-composite"
                        | "server-copy-compare-crc32"
                        | "server-copy-compare-crc64"
                        | "server-copy-compare-hash"
                );
                let mut fields = vec![
                    (
                        "Content-Length".into(),
                        if fault == "server-copy-automatic" {
                            (32 * 1024 * 1024).to_string()
                        } else if fault == "server-copy-compare-time-tie" && !source {
                            "3".into()
                        } else if multipart {
                            (6 * 1024 * 1024).to_string()
                        } else {
                            "4".into()
                        },
                    ),
                    (
                        "ETag".into(),
                        if source
                            && fault == "server-copy-multipart-replaced"
                            && gate.0.load(Ordering::Acquire)
                        {
                            "\"newer-etag\"".into()
                        } else if source && fault == "server-copy-compare-crc64" {
                            // Uploaded in parts; the destination was copied in
                            // one request, so the ETags can never match.
                            "\"source-etag-3\"".into()
                        } else if source || same_etag {
                            "\"source-etag\"".into()
                        } else {
                            "\"different-etag\"".into()
                        },
                    ),
                    ("Expires".into(), "0".into()),
                    ("x-amz-storage-class".into(), "STANDARD_IA".into()),
                    (
                        "x-amz-website-redirect-location".into(),
                        "/new-location".into(),
                    ),
                    (
                        "Last-Modified".into(),
                        if source
                            && fault == "server-copy-multipart-replaced-and-restored"
                            && gate.0.load(Ordering::Acquire)
                        {
                            "Wed, 01 Jan 2020 00:00:05 GMT".into()
                        } else if source {
                            "Wed, 01 Jan 2020 00:00:00 GMT".into()
                        } else {
                            "Thu, 02 Jan 2020 00:00:00 GMT".into()
                        },
                    ),
                ];
                if checksums
                    && matches!(
                        fault,
                        "server-copy-compare-checksum"
                            | "server-copy-compare-composite"
                            | "server-copy-compare-conflict"
                            | "server-copy-compare-crc32"
                            | "server-copy-compare-crc64"
                            | "server-copy-compare-crc64-differs"
                            | "server-copy-compare-hash-differs"
                            | "server-copy-compare-recheck-down"
                    )
                {
                    fields.push((
                        "x-amz-checksum-type".into(),
                        if fault.ends_with("composite") {
                            "COMPOSITE".into()
                        } else {
                            "FULL_OBJECT".into()
                        },
                    ));
                    if fault.ends_with("crc32") {
                        // 32-bit CRCs and SHA-1 never decide, even when they agree.
                        for name in ["crc32c", "crc32", "sha1"] {
                            fields.push((format!("x-amz-checksum-{name}"), "AAAA".into()));
                        }
                    } else if fault.contains("crc64") {
                        fields.push((
                            "x-amz-checksum-crc64nvme".into(),
                            if !source && fault.ends_with("differs") {
                                "BBBB".into()
                            } else {
                                "AAAA".into()
                            },
                        ));
                    } else {
                        fields.push((
                            "x-amz-checksum-sha256".into(),
                            if !source && fault.ends_with("conflict") {
                                "BBBB".into()
                            } else {
                                "AAAA".into()
                            },
                        ));
                    }
                }
                if fault.contains("mapping-metadata") {
                    fields.push(("x-amz-meta-project".into(), "keep".into()));
                }
                if path.contains("versionId=old") {
                    fields.push(("x-amz-version-id".into(), "old".into()));
                }
                if fault == "server-copy-versioned" && source {
                    fields.push(("x-amz-version-id".into(), "snapshot-version".into()));
                }
                if fault.ends_with("zero-tags") {
                    fields.push(("x-amz-tagging-count".into(), "0".into()));
                }
                if fault.ends_with("tags-denied") || fault.ends_with("-known-unsupported") {
                    fields.push(("x-amz-tagging-count".into(), "1".into()));
                }
                if matches!(
                    fault,
                    "server-copy-compare-hash" | "server-copy-compare-hash-differs"
                ) {
                    // Syq's own hashes decide, whatever the ETags say.
                    let hash = if !source && fault.ends_with("differs") {
                        "0".repeat(64)
                    } else {
                        "1".repeat(64)
                    };
                    for (name, value) in [
                        ("format", "1"),
                        ("kind", "file"),
                        ("mode", "420"),
                        ("uid", "0"),
                        ("gid", "0"),
                        ("mtime", "10"),
                        ("mtime-nsec", "0"),
                        ("blake3", &hash),
                    ] {
                        fields.push((format!("x-amz-meta-syq-{name}"), value.into()));
                    }
                }
                if fault == "server-copy-compare-time-tie" {
                    for (name, value) in [
                        ("format", "1"),
                        ("kind", "file"),
                        ("mode", "420"),
                        ("uid", "0"),
                        ("gid", "0"),
                        ("mtime", "10"),
                        ("mtime-nsec", "0"),
                    ] {
                        fields.push((format!("x-amz-meta-syq-{name}"), value.into()));
                    }
                }
                if fault == "server-copy-compare-metadata" {
                    fields.push((
                        "x-amz-meta-project".into(),
                        if source { "new".into() } else { "old".into() },
                    ));
                }
                reply(&mut socket, 200, &fields, b"", true);
            } else {
                reply(&mut socket, 404, &[], b"", true);
            }
        } else if multipart && path.contains("tagging") {
            assert!(!fault.ends_with("zero-tags"));
            if fault.ends_with("unsupported") {
                assert!(
                    !gate.0.swap(true, Ordering::Relaxed),
                    "tag probe was not cached"
                );
                reply(
                    &mut socket,
                    501,
                    &[],
                    b"<Error><Code>NotImplemented</Code></Error>",
                    false,
                );
                return;
            }
            if fault.ends_with("denied") {
                reply(
                    &mut socket,
                    403,
                    &[],
                    b"<Error><Code>AccessDenied</Code></Error>",
                    false,
                );
                return;
            }
            assert_eq!(method, "GET");
            reply(
                &mut socket,
                200,
                &[],
                if fault == "server-copy-multipart-tag-encoding" {
                    "<Tagging><TagSet><Tag><Key>project name</Key><Value>a b+c/é</Value></Tag></TagSet></Tagging>".as_bytes()
                } else {
                    b"<Tagging><TagSet/></Tagging>"
                },
                false,
            );
        } else if multipart && method == "POST" && path.contains("uploads") {
            if fault == "server-copy-multipart-tag-encoding" {
                assert_eq!(
                    headers["x-amz-tagging"],
                    "project%20name=a%20b%2Bc%2F%C3%A9"
                );
            }
            assert_eq!(headers.get("expires").map(String::as_str), Some("0"));
            reply(&mut socket, 200, &[], b"<InitiateMultipartUploadResult><UploadId>owned</UploadId></InitiateMultipartUploadResult>", false);
        } else if multipart && method == "POST" {
            assert_eq!(headers.get("if-none-match").map(String::as_str), None);
            let length: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; length];
            socket.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            assert!(
                body.find("<PartNumber>1</PartNumber>").unwrap()
                    < body.find("<PartNumber>2</PartNumber>").unwrap()
            );
            assert!(!fault.ends_with("fails") && !fault.contains("replaced"));
            reply(&mut socket, 200, &[], b"<CompleteMultipartUploadResult><ETag>&quot;complete&quot;</ETag></CompleteMultipartUploadResult>", false);
        } else if multipart && method == "DELETE" {
            assert!(path.contains("uploadId=owned"));
            if fault == "server-copy-multipart-drain-fails" {
                assert!(
                    gate.1.load(Ordering::Acquire),
                    "abort raced unfinished second part"
                );
            }
            reply(&mut socket, 204, &[], b"", false);
        } else if method == "PUT" {
            if fault == "server-copy-multipart-cached-unsupported" {
                assert!(matches!(
                    path.split('?').next().unwrap(),
                    "/destination/copied/original" | "/destination/copied/other"
                ));
            } else {
                assert_eq!(path.split('?').next().unwrap(), "/destination/copied");
            }
            assert_eq!(
                headers["x-amz-copy-source"],
                if fault == "server-copy-versioned" {
                    "source/original?versionId=snapshot-version"
                } else if fault == "server-copy-multipart-cached-unsupported"
                    && path.starts_with("/destination/copied/other?")
                {
                    "source/other"
                } else {
                    "source/original"
                }
            );
            assert_eq!(headers["x-amz-copy-source-if-match"], "\"source-etag\"");
            if multipart {
                assert!(path.contains("uploadId=owned"));
                let first = headers["x-amz-copy-source-range"] == "bytes=0-5242879";
                if !first {
                    assert_eq!(headers["x-amz-copy-source-range"], "bytes=5242880-6291455");
                }
                if matches!(
                    fault,
                    "server-copy-multipart-parallel" | "server-copy-multipart-drain-fails"
                ) {
                    if first {
                        gate.0.store(true, Ordering::Release);
                        let deadline = std::time::Instant::now() + Duration::from_secs(3);
                        while !gate.1.load(Ordering::Acquire)
                            && std::time::Instant::now() < deadline
                        {
                            thread::sleep(Duration::from_millis(2));
                        }
                        assert!(gate.1.load(Ordering::Acquire), "parts did not overlap");
                        if fault.ends_with("fails") {
                            gate.0.store(false, Ordering::Release);
                            while gate.1.load(Ordering::Acquire)
                                && std::time::Instant::now() < deadline
                            {
                                thread::sleep(Duration::from_millis(2));
                            }
                            assert!(
                                !gate.1.load(Ordering::Acquire),
                                "second part did not acknowledge failure"
                            );
                        }
                    } else {
                        let deadline = std::time::Instant::now() + Duration::from_secs(3);
                        while !gate.0.load(Ordering::Acquire)
                            && std::time::Instant::now() < deadline
                        {
                            thread::sleep(Duration::from_millis(2));
                        }
                        assert!(gate.0.load(Ordering::Acquire), "first part did not start");
                        gate.1.store(true, Ordering::Release);
                        if fault.ends_with("fails") {
                            while gate.0.load(Ordering::Acquire)
                                && std::time::Instant::now() < deadline
                            {
                                thread::sleep(Duration::from_millis(2));
                            }
                            assert!(
                                !gate.0.load(Ordering::Acquire),
                                "first part did not acknowledge overlap"
                            );
                            gate.1.store(false, Ordering::Release);
                            thread::sleep(Duration::from_millis(100));
                            gate.1.store(true, Ordering::Release);
                        }
                    }
                }
                // Someone replaces the source while its last part is copied, or puts the
                // same back. This service copies parts of whatever is there.
                let last = headers["x-amz-copy-source-range"] != "bytes=0-5242879";
                if last && fault.contains("server-copy-multipart-replaced") {
                    gate.0.store(true, Ordering::Release);
                }
                if fault.ends_with("fails") && first {
                    reply(
                        &mut socket,
                        412,
                        &[],
                        b"<Error><Code>PreconditionFailed</Code></Error>",
                        false,
                    );
                } else {
                    reply(
                        &mut socket,
                        200,
                        &[],
                        b"<CopyPartResult><ETag>&quot;part&quot;</ETag></CopyPartResult>",
                        false,
                    );
                }
            } else {
                assert_eq!(
                    headers.get("if-none-match").map(String::as_str),
                    (fault == "server-copy-only-new").then_some("*")
                );
                assert_eq!(headers["x-amz-website-redirect-location"], "/new-location");
                assert!(
                    !matches!(
                        fault,
                        "server-copy-compare-etag"
                            | "server-copy-compare-checksum"
                            | "server-copy-compare-hash"
                            | "server-copy-compare-unavailable"
                            | "server-copy-compare-recheck-down"
                            | "server-copy-compare-crc64"
                    ),
                    "unchanged object was copied"
                );
                if fault.ends_with("fails") {
                    reply(
                        &mut socket,
                        412,
                        &[],
                        b"<Error><Code>PreconditionFailed</Code></Error>",
                        false,
                    );
                } else {
                    reply(
                        &mut socket,
                        200,
                        &[],
                        b"<CopyObjectResult><ETag>&quot;copied&quot;</ETag></CopyObjectResult>",
                        false,
                    );
                }
            }
        } else {
            panic!("server-side copy must not read or relay contents: {first}");
        }
        return;
    }
    if fault == "rm-explicit-collision" {
        let body = if method == "HEAD" {
            assert!(first.contains("/bucket/foo "));
            ""
        } else if first.contains("versions") {
            if first.contains("delimiter=") {
                "<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>foo</Key><VersionId>file</VersionId><IsLatest>true</IsLatest></Version></ListVersionsResult>"
            } else {
                assert!(first.contains("prefix=foo%2F"));
                "<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>foo/</Key><VersionId>root</VersionId></Version><Version><Key>foo/nested/child</Key><VersionId>child</VersionId></Version></ListVersionsResult>"
            }
        } else {
            assert!(first.contains("prefix=foo%2F"));
            "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>foo/</Key><Size>0</Size></Contents><Contents><Key>foo/nested/child</Key><Size>4</Size></Contents></ListBucketResult>"
        };
        reply(&mut socket, 200, &[], body.as_bytes(), method == "HEAD");
        return;
    }
    if fault == "remove-planning-interrupt" {
        assert_eq!(method, "GET");
        gate.0.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !gate.1.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        // The client must exit before this response is released.
        return;
    }
    if fault == "remove-exact-bounded" {
        assert_eq!(method, "GET");
        assert!(first.contains("delimiter="));
        let body = if first.contains("version-id-marker=old") {
            br#"<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>ghost-other/</NextKeyMarker><DeleteMarker><Key>ghost</Key><VersionId>hidden</VersionId><IsLatest>true</IsLatest></DeleteMarker><CommonPrefixes><Prefix>ghost-other/</Prefix></CommonPrefixes></ListVersionsResult>"#.as_slice()
        } else {
            assert!(!first.contains("key-marker="));
            br#"<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>ghost[opaque-cache-state]</NextKeyMarker><NextVersionIdMarker>old</NextVersionIdMarker><Version><Key>ghost</Key><VersionId>old</VersionId><IsLatest>false</IsLatest></Version></ListVersionsResult>"#.as_slice()
        };
        reply(&mut socket, 200, &[], body, false);
        return;
    }
    if fault == "remove-refused-batches" {
        // One data version cannot be deleted, so no delete marker may be.
        let body = if method == "GET" && !first.contains("delimiter=") {
            "<ListVersionsResult><IsTruncated>false</IsTruncated><DeleteMarker><Key>tree/key</Key><VersionId>marker</VersionId></DeleteMarker><Version><Key>tree/key</Key><VersionId>v1</VersionId></Version><Version><Key>tree/key</Key><VersionId>v2</VersionId></Version></ListVersionsResult>"
        } else {
            "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"
        };
        let status = match method {
            "GET" => 200,
            "POST" => 501,
            _ if first.contains("versionId=v1") => 403,
            _ => {
                assert!(first.contains("versionId=v2"), "{first}");
                204
            }
        };
        let body = if status == 200 { body } else { "" };
        reply(&mut socket, status, &[], body.as_bytes(), false);
        return;
    }
    if fault == "remove-ghost" {
        assert_eq!(method, "GET");
        assert!(first.contains("versions"));
        if first.contains("delimiter=") {
            reply(&mut socket, 200, &[], br#"<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>ghost</Key><VersionId>old</VersionId><IsLatest>false</IsLatest></Version><DeleteMarker><Key>ghost</Key><VersionId>hidden</VersionId><IsLatest>true</IsLatest></DeleteMarker></ListVersionsResult>"#, false);
            return;
        }
        reply(&mut socket, 200, &[], br#"<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>ghost/child</Key><VersionId>child</VersionId><IsLatest>true</IsLatest></Version></ListVersionsResult>"#, false);
        return;
    }
    if fault == "remove-prefix-check" {
        if method == "HEAD" {
            reply(&mut socket, 404, &[], b"", true);
        } else {
            assert_eq!(method, "GET");
            assert!(
                first.contains("max-keys=2&"),
                "existence probe must be bounded"
            );
            assert!(first.contains("prefix=tree%2F"));
            reply(&mut socket, 200, &[], b"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>tree/child</Key><Size>0</Size></Contents></ListBucketResult>", false);
        }
        return;
    }
    if fault == "remove-late-refusal" {
        // The first key's answer comes after far more failures than stop a
        // copy. A refusal lowers the limit, so none comes before enough
        // requests are here.
        assert_eq!(method, "HEAD");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while requests.load(Ordering::SeqCst) < 20 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        if first.contains("/bucket/k00 ") {
            thread::sleep(Duration::from_millis(300));
            reply(&mut socket, 403, &[], b"", true);
        } else {
            reply(&mut socket, 503, &[], b"", true);
        }
        return;
    }
    if fault == "remove-head-limit" {
        // Refuse whatever comes while eight others are being answered. That
        // takes until six were refused, which is too many of the first 32 to
        // pass for chance, and a while longer.
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        static REFUSED: AtomicUsize = AtomicUsize::new(0);
        assert_eq!(method, "HEAD");
        let refused = ACTIVE.fetch_add(1, Ordering::SeqCst) >= 8;
        if refused {
            REFUSED.fetch_add(1, Ordering::SeqCst);
        } else {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while REFUSED.load(Ordering::SeqCst) < 6 && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            thread::sleep(Duration::from_millis(50));
        }
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
        let status = if refused { 503 } else { 200 };
        reply(&mut socket, status, &[], b"", true);
        return;
    }
    if fault == "remove-head-throttle" {
        assert_eq!(method, "HEAD");
        if requests.load(Ordering::Relaxed) == 1 {
            reply(&mut socket, 429, &[], b"", true);
        } else {
            // rm only needs existence; even metadata from a future format is removable.
            reply(
                &mut socket,
                200,
                &[("x-amz-meta-syq-format".into(), "999".into())],
                b"",
                true,
            );
        }
        return;
    }
    if fault.starts_with("remove-bulk") && method == "GET" && !first.contains("delimiter=") {
        let second = first.contains("version-id-marker=");
        let range = if second { 1000..1001 } else { 0..1000 };
        let mut entries = range.map(|i| format!("<Version><Key>tree/key</Key><VersionId>v{i}</VersionId><IsLatest>false</IsLatest></Version>")).collect::<String>();
        if second {
            entries.push_str("<DeleteMarker><Key>tree/key</Key><VersionId>marker</VersionId><IsLatest>true</IsLatest></DeleteMarker>");
        }
        let cursor = if second {
            "<IsTruncated>false</IsTruncated>"
        } else {
            "<IsTruncated>true</IsTruncated><NextKeyMarker>tree/key</NextKeyMarker><NextVersionIdMarker>v999</NextVersionIdMarker>"
        };
        reply(
            &mut socket,
            200,
            &[],
            format!("<ListVersionsResult>{cursor}{entries}</ListVersionsResult>").as_bytes(),
            false,
        );
        return;
    }
    if fault.starts_with("remove-") {
        if method == "GET" && first.contains("delimiter=") {
            reply(
                &mut socket,
                200,
                &[],
                b"<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>",
                false,
            );
            return;
        }
        if method == "GET" {
            assert!(first.contains("versions"));
            let body = if fault == "remove-outside" {
                "<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>outside/key</Key><VersionId>v</VersionId></Version></ListVersionsResult>"
            } else if fault == "remove-no-id" {
                "<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>tree/key</Key></Version></ListVersionsResult>"
            } else if fault == "remove-unexpected-key-marker" {
                "<ListVersionsResult><IsTruncated>false</IsTruncated><NextKeyMarker>tree/key</NextKeyMarker><Version><Key>tree/key</Key><VersionId>v</VersionId></Version></ListVersionsResult>"
            } else if fault == "remove-unexpected-version-marker" {
                "<ListVersionsResult><IsTruncated>false</IsTruncated><NextVersionIdMarker>v</NextVersionIdMarker><Version><Key>tree/key</Key><VersionId>v</VersionId></Version></ListVersionsResult>"
            } else if fault == "remove-undecided" {
                "<ListVersionsResult><Version><Key>tree/key</Key><VersionId>v</VersionId></Version></ListVersionsResult>"
            } else if fault == "remove-no-cursor" {
                "<ListVersionsResult><IsTruncated>true</IsTruncated><Version><Key>tree/key</Key><VersionId>v</VersionId></Version></ListVersionsResult>"
            } else if first.contains("version-id-marker=v1") {
                "<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>tree/key</Key><VersionId>v2</VersionId></Version></ListVersionsResult>"
            } else {
                "<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>tree/key</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker><DeleteMarker><Key>tree/key</Key><VersionId>marker</VersionId></DeleteMarker><Version><Key>tree/key</Key><VersionId>v1</VersionId></Version></ListVersionsResult>"
            };
            let body = if fault.starts_with("remove-null") {
                body.replace("<VersionId>v1</VersionId>", "<VersionId>null</VersionId>")
            } else {
                body.to_owned()
            };
            reply(&mut socket, 200, &[], body.as_bytes(), false);
        } else {
            assert_eq!(method, "POST");
            assert!(first.contains("delete"));
            let length: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; length];
            socket.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            let versions: Vec<_> = body
                .split("<VersionId>")
                .skip(1)
                .map(|s| s.split("</VersionId>").next().unwrap())
                .collect();
            assert!(!versions.is_empty() && versions.len() <= 1000);
            let markers = versions.contains(&"marker");
            assert!(
                !markers || versions.len() == 1,
                "mixed data and marker phase"
            );
            if !matches!(fault, "remove-ok" | "remove-null" | "remove-bulk") {
                assert!(!markers, "must preserve markers after data failure");
            }
            if fault == "remove-bulk-interrupt" {
                gate.0.store(true, Ordering::SeqCst);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !gate.1.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
                assert!(
                    gate.1.load(Ordering::SeqCst),
                    "test did not release in-flight deletion"
                );
            }
            if matches!(fault, "remove-bulk" | "remove-bulk-failure") && !markers {
                let (arrived, peer) = if versions.len() == 1000 {
                    (&gate.0, &gate.1)
                } else {
                    (&gate.1, &gate.0)
                };
                arrived.store(true, Ordering::SeqCst);
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !peer.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
                assert!(peer.load(Ordering::SeqCst), "removal batches ran serially");
                if versions.len() == 1000 {
                    thread::sleep(Duration::from_millis(200));
                }
            }
            if fault == "remove-denied"
                || (fault == "remove-bulk-failure" && versions.len() == 1000)
            {
                reply(
                    &mut socket,
                    403,
                    &[],
                    b"<Error><Code>AccessDenied</Code><Message>denied</Message></Error>",
                    false,
                );
            } else {
                let entries = versions.iter().rev().map(|version| {
                    if fault == "remove-null-marker-created" && *version == "null" {
                        "<Deleted><Key>tree/key</Key><DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>new-marker</DeleteMarkerVersionId></Deleted>".to_owned()
                    } else if fault == "remove-null-marker-ambiguous" && *version == "null" {
                        "<Deleted><Key>tree/key</Key><DeleteMarker>true</DeleteMarker></Deleted>".to_owned()
                    } else if fault == "remove-marker-created" && *version == "v1" {
                        "<Deleted><Key>tree/key</Key><VersionId>v1</VersionId><DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>new-marker</DeleteMarkerVersionId></Deleted>".to_owned()
                    } else if *version == "marker" {
                        "<Deleted><Key>tree/key</Key><VersionId>marker</VersionId><DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>marker</DeleteMarkerVersionId></Deleted>".to_owned()
                    } else if fault == "remove-null" && *version == "null" {
                        "<Deleted><Key>tree/key</Key></Deleted>".to_owned()
                    } else if fault == "remove-mixed" && *version == "v1" {
                        format!("<Error><Key>tree/key</Key><VersionId>{version}</VersionId><Code>AccessDenied</Code><Message>denied</Message></Error>")
                    } else if fault == "remove-omitted" && *version == "v1" {
                        String::new()
                    } else {
                        format!("<Deleted><Key>tree/key</Key><VersionId>{version}</VersionId></Deleted>")
                    }
                }).collect::<String>();
                reply(
                    &mut socket,
                    200,
                    &[],
                    format!("<DeleteResult>{entries}</DeleteResult>").as_bytes(),
                    false,
                );
            }
        }
        return;
    }
    if fault == "parts-unordered" || fault == "parts-prefix-policy" {
        // A preview asks about each of 12,000 objects. On a busy machine, not all
        // of as many connections would be made in time.
        // Setting these can fail on macOS once the client has gone.
        let _ = socket.set_nodelay(true);
        let _ = socket.set_read_timeout(Some(Duration::from_secs(60)));
        serve_unordered_parts(&mut socket, method, first, &probes, fault);
        while let Some((text, headers)) = next_request(&mut socket, &requests) {
            let first = text.lines().next().unwrap();
            check_request(first, &headers, &probes);
            let method = first.split_whitespace().next().unwrap();
            serve_unordered_parts(&mut socket, method, first, &probes, fault);
        }
        return;
    }
    if fault.starts_with("parallel-") {
        if method == "HEAD" {
            if first.starts_with("HEAD /bucket/tree ") {
                reply(&mut socket, 404, &[], b"", true);
            } else {
                reply(
                    &mut socket,
                    200,
                    &[
                        ("Content-Length".into(), "1".into()),
                        ("ETag".into(), "\"source\"".into()),
                    ],
                    b"",
                    true,
                );
            }
            return;
        }
        assert_eq!(method, "GET", "enumeration must not mutate storage");
        assert!(
            first.contains("list-type=2"),
            "enumeration must not download bodies"
        );
        let target = first.split_whitespace().nth(1).unwrap();
        let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
        let prefix = query["prefix"].as_ref();
        let delimiter = query.contains_key("delimiter");
        let token = query.get("continuation-token").map(|s| s.as_ref());
        if fault == "parallel-serial" {
            assert!(
                !delimiter && prefix == "tree/",
                "one request slot must stay flat"
            );
        }
        let denied = (fault == "parallel-prefix-policy" && prefix != "tree/")
            || (fault == "parallel-delimiter-policy" && delimiter)
            || (fault == "parallel-listing-failure"
                && (prefix == "tree/b/" || token == Some("last")));
        if denied {
            reply(
                &mut socket,
                403,
                &[],
                b"<Error><Code>AccessDenied</Code></Error>",
                false,
            );
            return;
        }
        let body = if delimiter {
            "<IsTruncated>false</IsTruncated><CommonPrefixes><Prefix>tree/a/</Prefix></CommonPrefixes><CommonPrefixes><Prefix>tree/b/</Prefix></CommonPrefixes>".to_owned()
        } else {
            let (range, next) = match (prefix, token) {
                ("tree/" | "tree/a/", None) => (0..1000, Some("next")),
                ("tree/", Some("next")) => (1000..2000, Some("last")),
                ("tree/a/", Some("next")) => (1000..2000, None),
                ("tree/", Some("last")) | ("tree/b/", None) => (2000..3000, Some("tail")),
                ("tree/" | "tree/b/", Some("tail")) => (3000..4000, None),
                other => panic!("unexpected listing {other:?}"),
            };
            let contents = range
                .map(|i| {
                    format!(
                        "<Contents><Key>tree/{}/{i:04}</Key><Size>1</Size></Contents>",
                        if i < 2000 { "a" } else { "b" }
                    )
                })
                .collect::<String>();
            format!(
                "<IsTruncated>{}</IsTruncated>{}{contents}",
                next.is_some(),
                next.map(|token| format!("<NextContinuationToken>{token}</NextContinuationToken>"))
                    .unwrap_or_default()
            )
        };
        reply(
            &mut socket,
            200,
            &[],
            format!("<ListBucketResult>{body}</ListBucketResult>").as_bytes(),
            false,
        );
        return;
    }
    if fault == "latency-pages" {
        serve_latency_pages(&mut socket, first);
        return;
    }
    if fault == "copy-pages" {
        serve_copy_pages(&mut socket, first, &probes);
        return;
    }
    if fault == "copy-empty" {
        serve_copy_empty(&mut socket, first, &probes, &gate);
        return;
    }
    if fault.starts_with("empty-destination") {
        // A destination prefix that holds nothing, or under `-one` only an
        // object no planned key names. Listings ignore where they are asked
        // to start, so nothing can rely on the order of their keys.
        let target = first.split_whitespace().nth(1).unwrap();
        if method == "GET" && target.contains("list-type=2") {
            assert!(target.contains("prefix=data%2F"), "{first}");
            assert!(!target.contains("continuation-token"), "{first}");
            probes.fetch_add(1, Ordering::Relaxed);
            let contents = if fault.ends_with("-one") {
                "<Contents><Key>data/unrelated</Key><Size>1</Size></Contents>"
            } else {
                ""
            };
            let ending = if fault.ends_with("-undecided") {
                ""
            } else {
                "<IsTruncated>false</IsTruncated>"
            };
            let listing = format!("<ListBucketResult>{ending}{contents}</ListBucketResult>");
            reply(&mut socket, 200, &[], listing.as_bytes(), false);
            return;
        }
        let key = target.split('?').next().unwrap();
        assert!(key.contains("/data/f"), "{first}");
        if method == "HEAD" {
            reply(&mut socket, 404, &[], b"", true);
            return;
        }
        assert_eq!(method, "PUT", "{first}");
        // Policies that must not replace an object still write conditionally.
        assert_eq!(
            headers.get("if-none-match").map(String::as_str),
            fault.ends_with("-new").then_some("*"),
            "{first}"
        );
        let mut bytes = [0];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [b'x']);
        gate.0.store(true, Ordering::Relaxed);
        reply(
            &mut socket,
            200,
            &[("ETag".into(), r#""written""#.into())],
            b"",
            false,
        );
        return;
    }
    if fault.starts_with("upload-selection") {
        let target = first.split_whitespace().nth(1).unwrap();
        if method == "GET" && target.contains("list-type=2") {
            assert!(target.contains("prefix=data%2F"));
            probes.fetch_add(1, Ordering::Relaxed);
            if fault.ends_with("denied") {
                reply(
                    &mut socket,
                    403,
                    &[],
                    b"<Error><Code>AccessDenied</Code></Error>",
                    false,
                );
            } else if fault.contains("sparse") {
                let token = probes.load(Ordering::Relaxed);
                let listing = format!(
                    "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>{token}</NextContinuationToken><Contents><Key>data/unrelated-{token}</Key><Size>1</Size></Contents></ListBucketResult>"
                );
                reply(&mut socket, 200, &[], listing.as_bytes(), false);
            } else {
                let keys: String = (0..128)
                    .step_by(2)
                    .map(|n| format!("<Contents><Key>data/f{n:03}</Key><Size>1</Size></Contents>"))
                    .collect();
                let listing = format!(
                    "<ListBucketResult><IsTruncated>false</IsTruncated>{keys}</ListBucketResult>"
                );
                reply(&mut socket, 200, &[], listing.as_bytes(), false);
            }
            return;
        }

        let key = target.split('?').next().unwrap();
        let index: usize = key.rsplit_once("/data/f").unwrap().1.parse().unwrap();
        let exists = index.is_multiple_of(2);
        if method == "HEAD" {
            if exists {
                reply(
                    &mut socket,
                    200,
                    &[
                        ("Content-Length".into(), "1".into()),
                        ("ETag".into(), r#""old""#.into()),
                    ],
                    b"",
                    true,
                );
            } else {
                reply(&mut socket, 404, &[], b"", true);
            }
        } else {
            assert_eq!(method, "PUT");
            assert_eq!(exists, fault.ends_with("only"));
            assert_eq!(
                headers.get("if-none-match").map(String::as_str),
                (!exists).then_some("*")
            );
            let mut bytes = [0];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, [b'x']);
            reply(
                &mut socket,
                200,
                &[("ETag".into(), r#""written""#.into())],
                b"",
                false,
            );
        }
        return;
    }
    if fault.starts_with("upload-pages") {
        serve_upload_pages(&mut socket, first, &probes, fault == "upload-pages-fail");
        return;
    }
    if fault.starts_with("wrong-region") {
        // A prefix is looked up with a HEAD and a listing at once. Hold one of
        // them back so each gets a turn at being the first failure.
        let held_back = match fault {
            "wrong-region-head-last" => "HEAD",
            "wrong-region-listing-last" => "GET",
            _ => "",
        };
        if method == held_back {
            thread::sleep(Duration::from_millis(300));
        }
        let region = ("x-amz-bucket-region".to_owned(), "eu-central-1".to_owned());
        reply(&mut socket, 301, &[region], b"", method == "HEAD");
        return;
    }
    if fault.starts_with("prune-") {
        if fault.starts_with("prune-timing") {
            if method == "HEAD" {
                reply(&mut socket, 404, &[], b"", true);
                return;
            }
            if method == "PUT" {
                let length: usize = headers["content-length"].parse().unwrap();
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                assert_eq!(body, b"payload");
                if fault == "prune-timing-before" {
                    assert!(gate.1.load(Ordering::Acquire), "uploaded before pruning");
                }
                gate.0.store(true, Ordering::Release);
                reply(&mut socket, 200, &[], b"", false);
                return;
            }
        }
        if method == "GET" {
            let keys: Vec<String> = match fault {
                "prune-outside" => vec!["elsewhere/extra".into()],
                "prune-invalid" => vec!["mirror/bad//key".into()],
                "prune-folder-content" => vec!["mirror/bad/".into()],
                "prune-batch" | "prune-request-failure" | "prune-concurrent" => {
                    (0..1001).map(|i| format!("mirror/extra{i:04}")).collect()
                }
                "prune-mixed" => vec!["mirror/extra".into(), "mirror/good".into()],
                _ => vec!["mirror/extra".into()],
            };
            // Respect S3's 1000-item page limit, including delimiter probes.
            let start = if first.contains("continuation-token=next") {
                1000
            } else {
                0
            };
            let truncated = keys.len() > start + 1000;
            let next = if truncated {
                "<NextContinuationToken>next</NextContinuationToken>"
            } else {
                ""
            };
            let contents = keys
                .iter()
                .skip(start)
                .take(1000)
                .map(|key| format!("<Contents><Key>{key}</Key><Size>1</Size></Contents>"))
                .collect::<String>();
            let body = format!(
                "<ListBucketResult><IsTruncated>{truncated}</IsTruncated>{next}{contents}</ListBucketResult>"
            );
            reply(&mut socket, 200, &[], body.as_bytes(), false);
        } else {
            assert_eq!(method, "POST");
            assert!(first.contains("delete"));
            let length: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; length];
            socket.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            let keys: Vec<_> = body
                .split("<Key>")
                .skip(1)
                .map(|s| s.split("</Key>").next().unwrap())
                .collect();
            assert!(!keys.is_empty() && keys.len() <= 1000);
            if fault == "prune-timing-before" {
                assert!(!gate.0.load(Ordering::Acquire), "pruned after uploading");
                gate.1.store(true, Ordering::Release);
            }
            if fault == "prune-timing" {
                assert!(gate.0.load(Ordering::Acquire), "pruned before uploading");
                thread::sleep(Duration::from_millis(2100));
            }
            if fault == "prune-concurrent" {
                let (arrived, peer) = if keys.len() == 1000 {
                    (&gate.0, &gate.1)
                } else {
                    (&gate.1, &gate.0)
                };
                arrived.store(true, Ordering::SeqCst);
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !peer.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
                assert!(peer.load(Ordering::SeqCst), "deletion batches ran serially");
            }
            if fault == "prune-denied" || (fault == "prune-request-failure" && keys.len() == 1000) {
                reply(
                    &mut socket,
                    403,
                    &[],
                    b"<Error><Code>AccessDenied</Code><Message>denied</Message></Error>",
                    false,
                );
            } else {
                let entries = keys.iter().map(|key| if fault == "prune-mixed" && *key == "mirror/extra" {
                    format!("<Error><Key>{key}</Key><Code>AccessDenied</Code><Message>denied</Message></Error>")
                } else {
                    format!("<Deleted><Key>{key}</Key></Deleted>")
                }).collect::<String>();
                reply(
                    &mut socket,
                    200,
                    &[],
                    format!("<DeleteResult>{entries}</DeleteResult>").as_bytes(),
                    false,
                );
            }
        }
        return;
    }
    if fault.starts_with("listing-") {
        let target = first.split_whitespace().nth(1).unwrap();
        let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
        let query = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        if fault == "listing-exists" && method == "HEAD" {
            // Only the listing can establish that this directory exists.
            assert_eq!(url.path(), "/bucket/data");
        }
        if method == "HEAD"
            && (url.path() == "/bucket/data"
                || fault.starts_with("listing-budget")
                || fault == "listing-present"
                || fault == "listing-complete")
        {
            reply(&mut socket, 404, &[], b"", true);
            return;
        }
        if query.contains_key("list-type") {
            assert_eq!(method, "GET");
            let prefix = query.get("prefix").unwrap().as_ref();
            if !matches!(
                fault,
                "listing-nested" | "listing-deep" | "listing-nested-wide"
            ) {
                assert_eq!(prefix, "data/");
            }
            let object =
                |key: &str| format!("<Contents><Key>{key}</Key><Size>{SIZE}</Size></Contents>");
            let (body, truncated) = match fault {
                "listing-nested" | "listing-deep" | "listing-nested-wide" => {
                    let depth = if fault == "listing-deep" { 12 } else { 1 };
                    let parent = format!("data/{}", "level/".repeat(depth));
                    let excluded = format!("{parent}archive/");
                    if query.contains_key("delimiter") {
                        if prefix == parent {
                            let mut body = format!(
                                "<CommonPrefixes><Prefix>{excluded}</Prefix></CommonPrefixes>"
                            );
                            if fault == "listing-nested-wide" {
                                body.push_str(&format!("<CommonPrefixes><Prefix>{parent}a/</Prefix></CommonPrefixes><CommonPrefixes><Prefix>{parent}b/</Prefix></CommonPrefixes>"));
                            }
                            (body, false)
                        } else {
                            assert!(parent.starts_with(prefix));
                            (format!("<CommonPrefixes><Prefix>{prefix}level/</Prefix></CommonPrefixes>"), false)
                        }
                    } else {
                        (
                            object(&format!("{excluded}file")),
                            !query.contains_key("continuation-token"),
                        )
                    }
                }
                "listing-ignored-root" | "listing-empty" => (
                    if fault == "listing-empty" {
                        String::new()
                    } else {
                        object("data/archive/file")
                    },
                    false,
                ),
                "listing-exists" => {
                    assert_eq!(query.get("max-keys").map(|s| s.as_ref()), Some("2"));
                    assert!(!query.contains_key("continuation-token"));
                    (object("data/other"), true)
                }
                "listing-budget" | "listing-budget-many" => {
                    assert!(
                        !query.contains_key("continuation-token"),
                        "upload enumerated a large destination"
                    );
                    (object("data/other"), true)
                }
                "listing-present" => {
                    assert_eq!(
                        query.get("start-after").map(|s| s.as_ref()),
                        Some("data/ond"),
                        "the listing starts at the first planned key"
                    );
                    (object("data/one"), false)
                }
                "listing-complete" => (String::new(), false),
                "listing-adaptive" | "listing-all-ignored" | "listing-wide" => {
                    assert!(
                        fault == "listing-wide" || !query.contains_key("continuation-token"),
                        "enumerated an excluded subtree"
                    );
                    if query.contains_key("delimiter") {
                        assert_eq!(query["delimiter"], "/");
                        let mut body =
                            "<CommonPrefixes><Prefix>data/archive/</Prefix></CommonPrefixes>"
                                .to_owned();
                        if fault == "listing-adaptive" {
                            body.push_str(&object("data/file"));
                        }
                        if fault == "listing-wide" {
                            body.push_str("<CommonPrefixes><Prefix>data/a/</Prefix></CommonPrefixes><CommonPrefixes><Prefix>data/b/</Prefix></CommonPrefixes>");
                        }
                        (body, false)
                    } else {
                        // Even a malformed descendant need not be interpreted
                        // when its whole directory is excluded.
                        (
                            object("data/archive/../invalid"),
                            !query.contains_key("continuation-token"),
                        )
                    }
                }
                "listing-flat" | "listing-mixed" => {
                    assert!(
                        !query.contains_key("delimiter"),
                        "filename filter caused directory traversal"
                    );
                    let mut body = object("data/dir/file.tmp");
                    if fault == "listing-mixed" && !query.contains_key("continuation-token") {
                        body.push_str(&object("data/archive/file"));
                    }
                    (body, !query.contains_key("continuation-token"))
                }
                _ => panic!("unknown listing fixture"),
            };
            let next = if truncated {
                "<NextContinuationToken>next</NextContinuationToken>"
            } else {
                ""
            };
            let xml = format!("<ListBucketResult><IsTruncated>{truncated}</IsTruncated>{next}{body}</ListBucketResult>");
            reply(&mut socket, 200, &[], xml.as_bytes(), false);
            return;
        }
    }
    if fault == "timeout-get" {
        // Listing answers, then every object GET times out on the service's
        // side, an error S3 sends with HTTP 400 and retries are meant for.
        let target = first.split_whitespace().nth(1).unwrap();
        if method == "GET" && target.contains("list-type=") {
            let entries: String = (0..40)
                .map(|n| format!("<Contents><Key>data/f{n}</Key><Size>1</Size><ETag>&quot;e&quot;</ETag></Contents>"))
                .collect();
            let body = format!(
                "<ListBucketResult><IsTruncated>false</IsTruncated>{entries}</ListBucketResult>"
            );
            reply(&mut socket, 200, &[], body.as_bytes(), false);
        } else if method == "GET" {
            probes.fetch_add(1, Ordering::Relaxed);
            reply(
                &mut socket,
                400,
                &[],
                b"<Error><Code>RequestTimeout</Code></Error>",
                false,
            );
        } else {
            reply(&mut socket, 404, &[], b"", method == "HEAD");
        }
        return;
    }
    if fault == "unreadable-object" {
        let bad = first.contains("/bucket/bad");
        let mut fields = vec![("ETag".into(), "\"fixture\"".into())];
        match method {
            "HEAD" => {
                let size = if bad { 64 << 20 } else { 4 };
                fields.push(("Content-Length".into(), size.to_string()));
                reply(&mut socket, 200, &fields, b"", true);
            }
            "GET" if bad => {
                // Fail its eight ranges together: one that failed first would
                // keep those not sent yet from being sent at all.
                probes.fetch_add(1, Ordering::Relaxed);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while probes.load(Ordering::Relaxed) < 8 && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
                let body = b"<Error><Code>InternalError</Code></Error>";
                reply(&mut socket, 500, &[], body, false);
            }
            _ => reply(&mut socket, 200, &fields, b"good", false),
        }
        return;
    }
    if fault == "unavailable-put" || fault == "unavailable-copy" {
        // Planning succeeds, then every upload, or every source HEAD a
        // server-side copy starts with, fails as if the service were down.
        let length: usize = headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap());
        let mut body = vec![0; length];
        socket.read_exact(&mut body).unwrap();
        let unavailable = || b"<Error><Code>ServiceUnavailable</Code></Error>".as_slice();
        match method {
            "GET" => {
                let entries: String = if first
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .starts_with("/source")
                {
                    (0..40)
                        .map(|n| {
                            format!(
                                "<Contents><Key>data/f{n}</Key><Size>1</Size><ETag>&quot;source&quot;</ETag></Contents>"
                            )
                        })
                        .collect()
                } else {
                    String::new()
                };
                let body = format!(
                    "<ListBucketResult><IsTruncated>false</IsTruncated>{entries}</ListBucketResult>"
                );
                reply(&mut socket, 200, &[], body.as_bytes(), false);
            }
            "HEAD"
                if fault == "unavailable-copy"
                    && first
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .starts_with("/source/data/") =>
            {
                probes.fetch_add(1, Ordering::Relaxed);
                reply(&mut socket, 503, &[], b"", true);
            }
            "HEAD" => reply(&mut socket, 404, &[], b"", true),
            "PUT" => {
                probes.fetch_add(1, Ordering::Relaxed);
                reply(&mut socket, 503, &[], unavailable(), false);
            }
            _ => panic!("unexpected {first}"),
        }
        return;
    }
    if fault == "object-lock-upload" {
        match method {
            "HEAD" => reply(&mut socket, 404, &[], b"", true),
            "GET" => reply(
                &mut socket,
                200,
                &[],
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
                false,
            ),
            "PUT" => {
                let length: usize = headers["content-length"].parse().unwrap();
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                assert_eq!(headers["x-amz-content-sha256"], "UNSIGNED-PAYLOAD");
                if let Some(checksum) = headers.get("content-md5") {
                    assert_eq!(*checksum, content_md5(&body));
                    gate.0.store(true, Ordering::Release);
                    reply(
                        &mut socket,
                        200,
                        &[("ETag".into(), "\"put\"".into())],
                        b"",
                        false,
                    );
                } else {
                    assert!(!headers
                        .keys()
                        .any(|name| name.starts_with("x-amz-checksum")));
                    probes.fetch_add(1, Ordering::Relaxed);
                    reply_checksum_required(&mut socket);
                }
            }
            _ => panic!("unexpected {first}"),
        }
        return;
    }
    if fault.starts_with("upload-") {
        if method == "HEAD" {
            reply(&mut socket, 404, &[], b"", true);
            return;
        }
        assert_eq!(method, "PUT");
        let length: usize = headers["content-length"].parse().unwrap();
        let mut body = vec![0; length];
        socket.read_exact(&mut body).unwrap();
        if let Some(status) = match fault {
            "upload-throttle-always" => Some(429),
            "upload-transient-always" => Some(503),
            _ => None,
        } {
            reply(&mut socket, status, &[], b"", false);
            return;
        }
        if fault == "upload-corrupt-once" && !gate.0.swap(true, Ordering::SeqCst) {
            reply(
                &mut socket,
                400,
                &[],
                b"<Error><Code>BadDigest</Code><Message>The Content-MD5 you specified did not match what we received.</Message></Error>",
                false,
            );
            return;
        }
        if fault == "upload-corrupt-once" {
            reply(
                &mut socket,
                200,
                &[("ETag".into(), "\"stored\"".into())],
                b"",
                false,
            );
            return;
        }
        if fault == "upload-timeout-code-once" {
            if !gate.0.swap(true, Ordering::SeqCst) {
                // S3 reports a slow request body as RequestTimeout with HTTP 400.
                reply(
                    &mut socket,
                    400,
                    &[],
                    b"<Error><Code>RequestTimeout</Code><Message>slow</Message></Error>",
                    false,
                );
            } else {
                reply(
                    &mut socket,
                    200,
                    &[("ETag".into(), "\"stored\"".into())],
                    b"",
                    false,
                );
            }
            return;
        }
        use sha2::Digest as _;
        assert_unchecked_upload(&headers);
        if fault == "upload-metadata" {
            assert_eq!(headers["x-amz-meta-syq-mode"], "416");
            assert_eq!(headers["x-amz-meta-syq-mtime"], "123");
            assert_eq!(headers["x-amz-meta-syq-mtime-nsec"], "456");
        }

        if matches!(fault, "upload-md5" | "upload-sha256") {
            let digest = if fault == "upload-md5" {
                md5::Md5::digest(&body)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            } else {
                sha2::Sha256::digest(&body)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            };
            assert_eq!(headers["x-amz-meta-syq-format"], "2");
            assert_eq!(headers["x-amz-meta-syq-hash"], digest);
            assert_eq!(
                headers["x-amz-meta-syq-hash-algorithm"],
                if fault == "upload-md5" {
                    "md5"
                } else {
                    "sha256"
                }
            );
            assert!(!headers.contains_key("x-amz-meta-syq-blake3"));
        } else {
            assert_eq!(headers["x-amz-meta-syq-format"], "1");
            assert_eq!(
                headers["x-amz-meta-syq-blake3"],
                blake3::hash(&body).to_hex().to_string()
            );
        }
        gate.0.store(true, Ordering::Release);
        reply(
            &mut socket,
            200,
            &[("ETag".into(), "\"uploaded\"".into())],
            b"",
            false,
        );
        return;
    }
    if (method == "HEAD"
        && (fault == "single-throttle-always"
            || (matches!(fault, "single-throttle-once" | "single-transient-once")
                && !gate.0.swap(true, Ordering::SeqCst))))
        || (method == "GET"
            && fault == "single-get-throttle-once"
            && !gate.0.swap(true, Ordering::SeqCst))
    {
        let status = if fault == "single-transient-once" {
            503
        } else {
            429
        };
        reply(&mut socket, status, &[], b"", false);
        return;
    }
    if method == "GET" {
        if let Some((status, body)) = match fault {
            "single-get-denied" => Some((403, &b""[..])),
            "single-get-missing" => Some((404, &b""[..])),
            "single-get-timeout" => Some((408, &b""[..])),
            "single-get-conflict" => Some((409, &b""[..])),
            "single-get-throttle-always" => Some((429, &b""[..])),
            "single-get-transient-always" => Some((503, &b""[..])),
            "single-get-timeout-code-always" => Some((
                400,
                &b"<Error><Code>RequestTimeout</Code><Message>slow</Message></Error>"[..],
            )),
            _ => None,
        } {
            reply(&mut socket, status, &[], body, false);
            return;
        }
    }
    if fault == "head-denied" && method == "HEAD" {
        reply(&mut socket, 403, &[], b"", false);
        return;
    }
    if fault == "missing" {
        reply(&mut socket, 404, &[], b"", false);
        return;
    }
    let size = if matches!(fault, "prefix-recovery-balanced" | "denied-get") {
        65 << 20
    } else if matches!(fault, "single-swap" | "single-sparse-streamed") {
        // Above the 128 KiB inline single-GET buffer so `.partial` exists while streaming.
        256 * 1024
    } else if fault.starts_with("single")
        || (fault.starts_with("prefix-")
            && fault != "prefix-multipart"
            && !fault.starts_with("prefix-recovery"))
    {
        65536
    } else {
        SIZE
    };
    let data = if fault.ends_with("-sparse") || fault == "single-sparse-streamed" {
        file_options::payload(size)
    } else if fault == "patterned" {
        (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>()
    } else {
        vec![b'x'; size]
    };
    let hash = blake3::hash(&data).to_hex().to_string();
    let mut fields = vec![
        ("ETag".to_owned(), "\"fixture-v1\"".to_owned()),
        (
            "Last-Modified".into(),
            "Tue, 14 Nov 2023 22:13:20 GMT".into(),
        ),
        ("x-amz-meta-syq-format".into(), "1".into()),
        ("x-amz-meta-syq-kind".into(), "file".into()),
        ("x-amz-meta-syq-mode".into(), "420".into()),
        ("x-amz-meta-syq-uid".into(), "0".into()),
        ("x-amz-meta-syq-gid".into(), "0".into()),
        ("x-amz-meta-syq-mtime".into(), "1700000000".into()),
        ("x-amz-meta-syq-mtime-nsec".into(), "0".into()),
        ("x-amz-meta-syq-blake3".into(), hash),
    ];
    if fault.starts_with("single-upload-") {
        if fault == "single-upload-nohash" {
            fields.retain(|(key, _)| key != "x-amz-meta-syq-blake3");
        }
        if method == "PUT" {
            let length: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; length];
            socket.read_exact(&mut body).unwrap();
            gate.0.store(true, Ordering::Release);
            reply(
                &mut socket,
                200,
                &[("ETag".into(), "\"replaced\"".into())],
                b"",
                false,
            );
            return;
        }
        if method == "GET" {
            gate.1.store(true, Ordering::Release);
        }
    }
    if fault.starts_with("prefix-") {
        let target = first.split_whitespace().nth(1).unwrap();
        let path = target.split('?').next().unwrap();
        if method == "HEAD" && path == "/bucket/data" {
            if fault.starts_with("prefix-recovery") {
                probes.fetch_add(1, Ordering::Relaxed);
            }
            // Require overlapping discovery except in the serial fixtures.
            // The balanced retry has a single request slot on both runs.
            let in_turn = matches!(
                fault,
                "prefix-recovery-all-in-turn" | "prefix-recovery-balanced"
            );
            gate.1.fetch_or(in_turn, Ordering::AcqRel);
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut report = std::time::Instant::now() + Duration::from_secs(1);
            while !gate.1.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
                if std::time::Instant::now() >= report {
                    eprintln!("prefix fixture: HEAD is waiting for LIST");
                    report += Duration::from_secs(1);
                }
            }
            assert!(gate.1.load(Ordering::Acquire), "LIST did not overlap HEAD");
            if fault == "prefix-multipart" {
                // Reuse the gate for range overlap only after discovery finishes.
                gate.1.store(false, Ordering::Release);
            }
            if fault != "prefix-collision" {
                reply(&mut socket, 404, &[], b"", false);
                return;
            }
        } else if method == "GET" && target.contains("list-type=2") {
            assert!(target.contains("prefix=data%2F"));
            gate.1.store(true, Ordering::Release);
            if fault == "prefix-list-error" {
                reply(
                    &mut socket,
                    403,
                    &[],
                    b"<Error><Code>AccessDenied</Code></Error>",
                    false,
                );
            } else {
                let extra = if fault == "prefix-recovery-mixed" {
                    format!("<Contents><Key>data/linked</Key><Size>{size}</Size></Contents>")
                } else {
                    String::new()
                };
                let listing = format!("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>data/file</Key><Size>{size}</Size></Contents>{extra}</ListBucketResult>");
                reply(&mut socket, 200, &[], listing.as_bytes(), false);
            }
            return;
        } else if fault == "prefix-recovery-mixed" && path == "/bucket/data/linked" {
            assert_eq!(method, "HEAD");
        } else {
            assert_eq!(path, "/bucket/data/file");
            assert!(
                matches!(fault, "prefix-ok" | "prefix-multipart")
                    || fault.starts_with("prefix-recovery"),
                "copied before validating discovery"
            );
        }
    }
    let recovery_run = probes.load(Ordering::Relaxed);
    if fault.starts_with("prefix-recovery") && recovery_run == 1 {
        // Fail whole-file verification after all ranges are checkpointed.
        // The same bytes can be reused with corrected metadata on retry.
        fields
            .iter_mut()
            .find(|(key, _)| key == "x-amz-meta-syq-blake3")
            .unwrap()
            .1 = blake3::hash(b"wrong hash").to_hex().to_string();
    }
    if method == "HEAD" {
        fields.push(("Content-Length".into(), size.to_string()));
        reply(&mut socket, 200, &fields, b"", true);
        return;
    }
    assert_eq!(method, "GET");
    if fault == "denied-get" {
        reply(&mut socket, 403, &[], b"", false);
        return;
    }
    let Some(range) = headers.get("range") else {
        if fault == "single-swap" {
            let mut head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n");
            for (name, value) in &fields {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            socket.write_all(head.as_bytes()).unwrap();
            socket.write_all(&data[..size / 2]).unwrap();
            gate.0.store(true, Ordering::Release);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !gate.1.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            assert!(
                gate.1.load(Ordering::Acquire),
                "pathname-swap fixture timed out awaiting release"
            );
            let _ = socket.write_all(&data[size / 2..]);
            return;
        }
        let mut data = data;
        if fault == "single-corrupt" {
            data[0] = b'!';
        }
        if fault == "single-truncated" {
            fields.push(("Content-Length".into(), size.to_string()));
            data.truncate(size / 2);
        }
        if fault == "single-length" {
            data.push(b'!');
        }
        reply(&mut socket, 200, &fields, &data, false);
        return;
    };
    let (start, end) = range
        .strip_prefix("bytes=")
        .unwrap()
        .split_once('-')
        .unwrap();
    let start: usize = start.parse().unwrap();
    let end: usize = end.parse().unwrap();
    if recovery_run > 1
        && (fault.starts_with("prefix-recovery-all")
            || (fault == "prefix-recovery-first" && start == 0))
    {
        // Retrying must not request a range already recorded and present locally.
        reply(&mut socket, 403, &[], b"", false);
        return;
    }
    if fault == "second-range-held-once" {
        if start == 0 && gate.1.load(Ordering::SeqCst) {
            reply(&mut socket, 403, &[], b"", false);
            return;
        }
        if start > 0 && !gate.0.swap(true, Ordering::SeqCst) {
            // Until the client is gone.
            socket
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            let _ = std::io::copy(&mut socket, &mut std::io::sink());
            return;
        }
    }
    if fault == "ignore-range" {
        reply(&mut socket, 200, &fields, &data, false);
        return;
    }
    // Another part of the same object than was asked for, or only some of it, as a cache may.
    let off = usize::from(fault == "other-range" && start > 0);
    let end = match fault == "part-of-range" && start > 0 {
        true => (start + end) / 2,
        false => end,
    };
    fields.push((
        "Content-Range".into(),
        format!("bytes {}-{}/{size}", start - off, end - off),
    ));
    if fault == "etag" || (fault == "later-etag" && start > 0) {
        fields[0].1 = "\"different\"".into();
    }
    let mut body = data[start..=end].to_vec();
    if matches!(fault, "initial-range-overlap" | "prefix-multipart") {
        if start == 0 {
            let mut head = format!(
                "HTTP/1.1 206 Fixture\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (name, value) in &fields {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            // The HEAD that found an object by its key described it already:
            // its ranges need not wait for the first one's headers either.
            let named = fault == "initial-range-overlap";
            if !named {
                socket.write_all(head.as_bytes()).unwrap();
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut report = std::time::Instant::now() + Duration::from_secs(1);
            while !gate.1.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
                if std::time::Instant::now() >= report {
                    eprintln!("range fixture: first body is waiting for the next range");
                    report += Duration::from_secs(1);
                }
            }
            assert!(
                gate.1.load(Ordering::Acquire),
                "next range did not overlap first body"
            );
            if named {
                let _ = socket.write_all(head.as_bytes());
            }
            let _ = socket.write_all(&body);
            return;
        }
        assert_eq!(headers.get("if-match"), None);
        gate.1.store(true, Ordering::Release);
    }
    if fault == "corrupt" {
        body[0] = b'!';
    }
    if fault == "retry-sparse" && start == 0 && !gate.0.swap(true, Ordering::SeqCst) {
        // The retry returns holes where the first attempt already wrote data.
        fields.push(("Content-Length".into(), body.len().to_string()));
        body.truncate(body.len() / 2);
        body.fill(17);
    } else if fault == "truncated" {
        fields.push(("Content-Length".into(), body.len().to_string()));
        body.truncate(body.len() / 2);
    }
    reply(&mut socket, 206, &fields, &body, false);
}
fn reply(
    socket: &mut TcpStream,
    status: u16,
    fields: &[(String, String)],
    body: &[u8],
    head: bool,
) {
    let closing = [("Connection".to_owned(), "close".to_owned())];
    reply_and_stay(socket, status, &[&closing, fields].concat(), body, head);
}
/// Like `reply`, but the client can use the connection for its next request.
fn reply_and_stay(
    socket: &mut TcpStream,
    status: u16,
    fields: &[(String, String)],
    body: &[u8],
    head: bool,
) {
    let mut response = format!("HTTP/1.1 {status} Fixture\r\n");
    for (k, v) in fields {
        response.push_str(&format!("{k}: {v}\r\n"));
    }
    if !fields
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        response.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    response.push_str("\r\n");
    let _ = socket.write_all(response.as_bytes());
    if !head {
        let _ = socket.write_all(body);
    }
}
#[test]
fn s3_fixture_completes_response_on_inherited_nonblocking_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (socket, _) = listener.accept().unwrap();
    // Reproduce BSD's accepted-socket mode on every platform and force the
    // response to exceed the available send buffer before the client reads.
    socket.set_nonblocking(true).unwrap();
    socket2::SockRef::from(&socket)
        .set_send_buffer_size(4096)
        .unwrap();
    client
        .write_all(b"GET /bucket/data HTTP/1.1\r\nAuthorization: x-tigris-consistent\r\nX-Tigris-Consistent: true\r\n\r\n")
        .unwrap();
    let worker = thread::spawn(move || {
        serve(
            socket,
            "ok",
            Arc::new(AtomicUsize::new(0)),
            Arc::new((AtomicBool::new(false), AtomicBool::new(false))),
            Arc::new(AtomicUsize::new(0)),
            None,
        )
    });
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    worker.join().unwrap();
    let body = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .map(|end| &response[end + 4..])
        .expect("HTTP response headers");
    assert_eq!(body.len(), SIZE);
    assert!(body.iter().all(|&byte| byte == b'x'));
}

fn output_text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
fn parsed_results(temp: &Path) -> Vec<serde_json::Value> {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/automation.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let text = std::fs::read_to_string(temp.join("results.jsonl")).unwrap();
    let values = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect::<Vec<_>>();
    for value in &values {
        let errors = validator
            .iter_errors(value)
            .map(|e| e.to_string())
            .collect::<Vec<_>>();
        assert!(errors.is_empty(), "{value}: {errors:?}");
    }
    assert_eq!(values.last().unwrap()["type"], "result");
    values
}
fn validate_results(temp: &Path) {
    let values = parsed_results(temp);
    assert!(values[0]["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "s3" && e["host"] == "s3://bucket"));
}
#[test]
fn s3_ranges_signed_headers_metadata_and_results() {
    let server = Server::start("patterned");
    let temp = crate::test_support::tempdir().unwrap();
    // A hostname exercises the production DNS resolver as parallel GETs
    // make new connections to this fixture.
    let endpoint = server.address.replacen("127.0.0.1", "localhost", 1);
    let output = server
        .command(temp.path())
        .args(["--s3-endpoint", &endpoint])
        .args([
            "--from",
            "s3://bucket",
            "data",
            "--as",
            "download",
            "--integrity-checking=transfer=blake3",
            "--results",
            "results.jsonl",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        std::fs::read(temp.path().join("download")).unwrap(),
        (0..SIZE).map(|i| (i % 251) as u8).collect::<Vec<_>>()
    );
    validate_results(temp.path());
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
}
#[test]
fn s3_mapping_download_overlaps_heads_and_validates_before_copying() {
    for (fault, error) in [
        ("mapping-plan-ok", None),
        ("mapping-plan-marker", None),
        ("mapping-plan-serial-tuning", None),
        ("mapping-plan-serial-resource", None),
        (
            "mapping-plan-missing",
            Some("source object or directory marker is missing"),
        ),
        ("mapping-plan-denied", Some("S3 HEAD")),
        ("mapping-plan-collision", Some("file/directory collision")),
        (
            "mapping-plan-kind",
            Some("source type does not match mapping"),
        ),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let destination = temp.path().join("out");
        std::fs::create_dir(&destination).unwrap();
        // More than one metadata window: an error at the end must still prevent
        // even the first valid entry from being copied.
        let manifest = (0..40)
            .map(|i| {
                let source = if i == 0 {
                    "first".into()
                } else {
                    format!("file{i}")
                };
                let target = if fault == "mapping-plan-collision" && i == 39 {
                    "file0/child".into()
                } else {
                    format!("file{i}")
                };
                let mut entry = serde_json::json!({
                    "src": {"encoding": "utf-8", "value": source},
                    "dst": {"encoding": "utf-8", "value": target},
                });
                if fault == "mapping-plan-kind" && i == 39 {
                    entry["kind"] = "dir".into();
                }
                format!("{entry}\n")
            })
            .collect::<String>();
        std::fs::write(temp.path().join("mapping.jsonl"), manifest).unwrap();
        let limit = if fault == "mapping-plan-serial-tuning" {
            "--performance-tuning=s3-requests=1"
        } else if fault == "mapping-plan-serial-resource" {
            "--resource-limits=s3-requests=1"
        } else {
            "--performance-tuning=s3-requests=4"
        };
        let output = server.cp(
            temp.path(),
            &[
                limit,
                "--from",
                "s3://bucket",
                "--mapping",
                "mapping.jsonl",
                "--into",
                destination.to_str().unwrap(),
            ],
        );
        if let Some(error) = error {
            assert!(!output.status.success(), "{fault}");
            assert!(
                output_text(&output).contains(error),
                "{fault}: {}",
                output_text(&output)
            );
            assert_eq!(
                std::fs::read_dir(&destination).unwrap().count(),
                0,
                "{fault}"
            );
        } else {
            assert!(output.status.success(), "{fault}: {}", output_text(&output));
            for i in 0..40 {
                let path = destination.join(format!("file{i}"));
                if i == 0 && fault == "mapping-plan-marker" {
                    assert!(path.is_dir());
                } else {
                    assert_eq!(std::fs::read(path).unwrap(), b"data");
                }
            }
        }
    }
}

#[test]
fn s3_rerun_checks_share_the_request_limit_with_transfers() {
    use checking::{CHANGED, GETS, HEADS, MODIFIED, REQUESTS, SIZE, UNCHANGED};
    let _counting = checking::exclusive();
    let server = Server::start("checking");
    let temp = crate::test_support::tempdir().unwrap();
    let destination = temp.path().join("out");
    std::fs::create_dir(&destination).unwrap();
    let name = |index| destination.join(&checking::key(index)["data/".len()..]);
    let modified = std::time::UNIX_EPOCH + Duration::from_secs(MODIFIED);
    let copy = |extra: &[&str]| {
        for index in 0..UNCHANGED {
            // Only size and time are compared, so the files can stay sparse.
            let file = std::fs::File::create(name(index)).unwrap();
            file.set_len(SIZE).unwrap();
            file.set_modified(modified).unwrap();
        }
        for index in UNCHANGED..UNCHANGED + CHANGED {
            let _ = std::fs::remove_file(name(index));
        }
        for counter in [&HEADS, &GETS, &REQUESTS] {
            counter.reset();
        }
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--s3-endpoint", &server.address])
            .args(extra)
            .args(["--from", "s3://bucket", "--srcs-in", "data", "--into"])
            .arg(&destination)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        for index in UNCHANGED..UNCHANGED + CHANGED {
            assert_eq!(std::fs::read(name(index)).unwrap(), b"x");
        }
        assert_eq!(std::fs::metadata(name(0)).unwrap().len(), SIZE);
    };
    // A count the user fixed bounds checks and transfers together.
    copy(&["--performance-tuning=s3-requests=24"]);
    assert!(
        (2..=24).contains(&REQUESTS.peak()),
        "{} requests at once",
        REQUESTS.peak()
    );
    // Otherwise the checks of unchanged objects show the limit what more
    // requests achieve, and it grows from the 32 every copy starts with.
    copy(&[]);
    assert!(
        HEADS.peak() > 32,
        "{} metadata requests at once",
        HEADS.peak()
    );
    assert!(REQUESTS.peak() <= 256, "{} requests", REQUESTS.peak());
}

#[test]
fn s3_upload_rerun_checks_share_the_request_limit_with_transfers() {
    use checking::{CHANGED, HEADS, MODIFIED, PUTS, REQUESTS, SIZE, UNCHANGED};
    use std::os::unix::fs::PermissionsExt;
    let _counting = checking::exclusive();
    let server = Server::start("checking");
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("data");
    std::fs::create_dir(&source).unwrap();
    let name = |index| source.join(&checking::key(index)["data/".len()..]);
    let modified = std::time::UNIX_EPOCH + Duration::from_secs(MODIFIED);
    for index in 0..UNCHANGED {
        // The destination shows the same size and time, so the files can
        // stay sparse: nothing reads them.
        let file = std::fs::File::create(name(index)).unwrap();
        file.set_len(SIZE).unwrap();
        file.set_modified(modified).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }
    for index in UNCHANGED..UNCHANGED + CHANGED {
        std::fs::write(name(index), b"x").unwrap();
    }
    let copy = |extra: &[&str]| {
        for counter in [&HEADS, &PUTS, &REQUESTS] {
            counter.reset();
        }
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--s3-endpoint", &server.address])
            .args(extra)
            .args(["--srcs-in", "data", "--to", "s3://bucket", "--into", "data"])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(PUTS.peak() > 0, "nothing uploaded");
    };
    // The HEADs that check whether a file needs uploading take request
    // permits like the uploads, so a count the user fixed bounds both.
    copy(&["--performance-tuning=s3-requests=24"]);
    assert!(
        (2..=24).contains(&REQUESTS.peak()),
        "{} requests at once",
        REQUESTS.peak()
    );
    // Otherwise they show the limit what more requests achieve, and it
    // grows from the 32 every copy starts with.
    copy(&[]);
    assert!(
        HEADS.peak() > 32,
        "{} metadata requests at once",
        HEADS.peak()
    );
    assert!(REQUESTS.peak() <= 256, "{} requests", REQUESTS.peak());
}

#[test]
fn s3_prefix_discovery_overlaps_reads_and_checks_both_results() {
    for fault in ["prefix-ok", "prefix-collision", "prefix-list-error"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://bucket",
                "--srcs-in",
                "data",
                "--into",
                "download",
            ],
        );
        assert_eq!(
            output.status.success(),
            fault == "prefix-ok",
            "{fault}: {}",
            output_text(&output)
        );
        if fault == "prefix-ok" {
            assert_eq!(
                std::fs::read(temp.path().join("download/file")).unwrap(),
                vec![b'x'; 65536]
            );
            assert_eq!(server.requests.load(Ordering::Relaxed), 3);
        } else {
            assert!(!temp.path().join("download/file").exists());
            let requests = server.requests.load(Ordering::Relaxed);
            if fault == "prefix-list-error" {
                // A failed LIST can cancel HEAD before it reaches the server.
                assert!((1..=2).contains(&requests), "{fault}: {requests} requests");
            } else {
                assert_eq!(requests, 2, "{fault}");
            }
            let error = output_text(&output);
            assert!(
                error.contains(if fault == "prefix-collision" {
                    "selector requires a prefix but an object exists"
                } else {
                    "S3 listing failed"
                }),
                "{error}"
            );
        }
    }
}
#[test]
fn s3_named_multipart_download_starts_every_range_at_once() {
    let server = Server::start("initial-range-overlap");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &["--from", "s3://bucket", "data", "--as", "download"],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        std::fs::read(temp.path().join("download")).unwrap(),
        vec![b'x'; SIZE]
    );
    // One selector HEAD and two range GETs.
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
}

#[cfg(debug_assertions)]
#[test]
fn s3_late_close_preserves_download_destination() {
    for (fixture, expected_size, multipart) in [
        ("single-ok", 65536, false),
        ("ok", SIZE, false),
        ("ok", SIZE, true),
    ] {
        for existing in [false, true] {
            let server = Server::start(fixture);
            let temp = crate::test_support::tempdir().unwrap();
            let destination = temp.path().join("download");
            if existing {
                std::fs::write(&destination, b"original").unwrap();
            }
            let mut command = server.command_with_part_size(temp.path(), 0, multipart);
            command.args([
                "--s3-endpoint",
                &server.address,
                "--from",
                "s3://bucket",
                "data/file",
                "--as",
                "download",
            ]);
            // `single-ok` exercises the <=128 KiB inline path; `ok` without
            // explicit 5 MiB parts exercises the streaming single-GET path;
            // explicit 5 MiB parts take the checkpointed ranged path.
            let output = command
                .env("SYQ_TEST_FAIL_WRITER_CLOSE", "download")
                .capture_output()
                .unwrap();
            assert!(!output.status.success(), "{}", output_text(&output));
            assert!(
                output_text(&output).contains("check destination writes"),
                "{}",
                output_text(&output)
            );
            if existing {
                assert_eq!(std::fs::read(&destination).unwrap(), b"original");
            } else {
                assert!(!destination.exists());
            }
            if !multipart {
                assert!(!std::fs::read_dir(temp.path()).unwrap().any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".partial")));
            }
            let retry = command
                .env_remove("SYQ_TEST_FAIL_WRITER_CLOSE")
                .capture_output()
                .unwrap();
            assert!(retry.status.success(), "{}", output_text(&retry));
            assert_eq!(
                std::fs::read(&destination).unwrap(),
                vec![b'x'; expected_size]
            );
        }
    }
}

/// An object that can be found but not read, for lack of a decryption
/// permission for example, leaves nothing for a rerun to go on with.
#[test]
fn s3_refused_multipart_download_leaves_no_partial_or_record() {
    let server = Server::start("denied-get");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server
        .command_with_part_size(temp.path(), 0, true)
        .args(["--s3-endpoint", &server.address])
        .args(["--resource-limits", "s3-requests=1"])
        .args(["--from", "s3://bucket", "data/file", "--as", "download"])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("HTTP 403"),
        "{}",
        output_text(&output)
    );
    // The HEAD, and the first of thirteen ranges.
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    assert_nothing_to_resume(temp.path());
}

fn assert_nothing_to_resume(temp: &Path) {
    let names = std::fs::read_dir(temp)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let names: Vec<_> = names.filter(|name| name != "cache").collect();
    assert!(names.is_empty(), "{names:?}");
    assert!(!temp.join("cache/syq/s3").exists());
}

/// To create a record, and its lock, and remove it again changes a directory
/// four times. On a disk that is busy with the copy, each of them waits. So a
/// download has one only if it takes longer.
#[test]
fn s3_quick_multipart_download_creates_no_recovery_record() {
    let server = Server::start("ok");
    let temp = crate::test_support::tempdir().unwrap();
    let args = ["--from", "s3://bucket", "data", "--as", "download"];
    let output = server.cp(temp.path(), &args);
    assert!(output.status.success(), "{}", output_text(&output));
    let downloaded = temp.path().join("download");
    assert_eq!(std::fs::read(&downloaded).unwrap(), vec![b'x'; SIZE]);
    std::fs::remove_file(downloaded).unwrap();
    assert_nothing_to_resume(temp.path());
}

/// The parts that the record of a download holds, if there is one.
fn recorded_parts(temp: &Path) -> Vec<String> {
    let read = || -> Option<Vec<String>> {
        let records = std::fs::read_dir(temp.join("cache/syq/s3")).ok()?;
        let mut records = records.map(|entry| entry.unwrap().path());
        let record = records.find(|path| path.extension().is_some_and(|e| e == "json"))?;
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(record).ok()?).ok()?;
        Some(record["parts"].as_object()?.keys().cloned().collect())
    };
    read().unwrap_or_default()
}

/// Whatever ends syq, other than a kill, first gives it the time to keep the
/// parts that are there: also a terminal that closes.
#[test]
fn s3_interrupted_multipart_download_keeps_its_finished_parts() {
    use std::os::unix::process::CommandExt;
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let server = Server::start("second-range-held-once");
        let temp = crate::test_support::tempdir().unwrap();
        let copy = || {
            let mut command = server.command(temp.path());
            command.args(["--s3-endpoint", &server.address]).args([
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
            ]);
            command
        };
        let mut interrupted = copy();
        // Whatever the test runner ignores.
        unsafe {
            interrupted.pre_exec(move || {
                libc::signal(signal, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut interrupted = interrupted
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn_guarded()
            .unwrap();
        let first_part_is_there = || {
            let mut entries = std::fs::read_dir(temp.path()).unwrap();
            let partial = entries.find_map(|entry| {
                let path = entry.unwrap().path();
                path.extension()
                    .is_some_and(|e| e == "partial")
                    .then_some(path)
            });
            let bytes = partial.and_then(|path| std::fs::read(path).ok());
            bytes.is_some_and(|bytes| {
                bytes.len() == SIZE && bytes[..5 << 20].iter().all(|&byte| byte == b'x')
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !first_part_is_there() || !server.gate.0.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "no part arrived");
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(300));
        assert!(!temp.path().join("cache/syq/s3").exists());
        assert_eq!(unsafe { libc::kill(interrupted.id() as i32, signal) }, 0);
        // It ends by itself, not by the signal.
        let status = interrupted.wait().unwrap();
        assert!(status.code().is_some_and(|code| code != 0), "{status}");
        assert_eq!(recorded_parts(temp.path()), ["0"], "{signal}");
        // From now on, the server refuses the part that is there.
        server.gate.1.store(true, Ordering::SeqCst);
        let rerun = copy().capture_output().unwrap();
        assert!(rerun.status.success(), "{}", output_text(&rerun));
        let downloaded = temp.path().join("download");
        assert_eq!(std::fs::read(&downloaded).unwrap(), vec![b'x'; SIZE]);
        assert!(!first_part_is_there());
    }
}

/// Once it has a record, a rerun goes on with the finished parts even if syq
/// was killed, and removes the partial file.
#[cfg(debug_assertions)]
#[test]
fn s3_killed_multipart_download_goes_on_with_its_recorded_parts() {
    // The first part arrives before the record is kept, or after.
    for keep_after in ["1000", "0"] {
        let server = Server::start("second-range-held-once");
        let temp = crate::test_support::tempdir().unwrap();
        let copy = || {
            let mut command = server.command(temp.path());
            command
                .env("SYQ_TEST_S3_KEEP_AFTER_MS", keep_after)
                .args(["--s3-endpoint", &server.address])
                .args(["--from", "s3://bucket", "data", "--as", "download"]);
            command
        };
        let mut killed = copy()
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn_guarded()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        // The server holds the first request for the other part. That must not be the
        // one of the rerun.
        let held = || server.gate.0.load(Ordering::SeqCst);
        while recorded_parts(temp.path()).is_empty() || !held() {
            let waited = std::time::Instant::now() >= deadline;
            assert!(!waited, "no part recorded, or the other not requested");
            thread::sleep(Duration::from_millis(5));
        }
        killed.kill().unwrap();
        killed.wait().unwrap();
        // From now on, the server refuses the part that is there.
        server.gate.1.store(true, Ordering::SeqCst);
        let rerun = copy().capture_output().unwrap();
        assert!(rerun.status.success(), "{}", output_text(&rerun));
        let names = std::fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        assert_eq!(names, ["cache", "download"]);
        assert_eq!(
            std::fs::read(temp.path().join("download")).unwrap(),
            vec![b'x'; SIZE]
        );
        assert!(recorded_parts(temp.path()).is_empty());
    }
}

/// So does one that has all parts, but is still flushed or checked. That can
/// take long.
#[cfg(debug_assertions)]
#[test]
fn s3_multipart_download_killed_before_its_publication_goes_on_there() {
    let server = Server::start("ok");
    let temp = crate::test_support::tempdir().unwrap();
    let copy = || {
        let mut command = server.command(temp.path());
        command.args(["--s3-endpoint", &server.address]).args([
            "--from",
            "s3://bucket",
            "data",
            "--as",
            "download",
        ]);
        command
    };
    let mut killed = copy()
        .env("SYQ_TEST_S3_KEEP_AFTER_MS", "1000")
        .env("SYQ_TEST_S3_PUBLISH_READY_FILE", temp.path().join("ready"))
        .env("SYQ_TEST_S3_PUBLISH_CONTINUE_FILE", temp.path().join("go"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn_guarded()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while recorded_parts(temp.path()) != ["0", "1"] || !temp.path().join("ready").exists() {
        assert!(std::time::Instant::now() < deadline, "not recorded");
        thread::sleep(Duration::from_millis(5));
    }
    killed.kill().unwrap();
    killed.wait().unwrap();
    std::fs::remove_file(temp.path().join("ready")).unwrap();
    server.requests.store(0, Ordering::Relaxed);
    let rerun = copy().capture_output().unwrap();
    assert!(rerun.status.success(), "{}", output_text(&rerun));
    // It only looks the object up, before and after.
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    let downloaded = temp.path().join("download");
    assert_eq!(std::fs::read(&downloaded).unwrap(), vec![b'x'; SIZE]);
    std::fs::remove_file(downloaded).unwrap();
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
}

/// Nor does one that the destination has no room for.
#[test]
fn s3_download_too_large_for_its_destination_leaves_nothing() {
    use std::os::unix::process::CommandExt;
    let server = Server::start("denied-get");
    let temp = crate::test_support::tempdir().unwrap();
    let mut command = server.command_with_part_size(temp.path(), 0, true);
    command.args(["--s3-endpoint", &server.address]).args([
        "--from",
        "s3://bucket",
        "data/file",
        "--as",
        "download",
    ]);
    // The 65 MiB object is larger than any file this process may make.
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 32 << 20,
                rlim_max: 32 << 20,
            };
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.capture_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    // Only the HEAD: there was no file to put a range in.
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    assert_nothing_to_resume(temp.path());
}

#[test]
fn s3_prefix_multipart_download_starts_ranges_without_an_object_head() {
    for existing in [false, true] {
        let server = Server::start("prefix-multipart");
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("download")).unwrap();
        if existing {
            std::fs::write(temp.path().join("download/file"), b"original").unwrap();
        }
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://bucket",
                "--srcs-in",
                "data",
                "--into",
                "download",
            ],
        );
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(
            std::fs::read(temp.path().join("download/file")).unwrap(),
            vec![b'x'; SIZE]
        );
        // Prefix validation HEAD + LIST and two concurrent range GETs.
        assert_eq!(server.requests.load(Ordering::Relaxed), 4);
    }
}

#[test]
fn s3_local_replacement_bytes_do_not_hide_resumed_ranges() {
    use std::os::unix::fs::PermissionsExt;
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("prefix-recovery-mixed");
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--copy-metadata=permissions",
        "--into",
        "download",
    ];
    let root = temp.path();
    std::fs::create_dir(root.join("download")).unwrap();
    // The failed transfer leaves all ranges of 'file' ready to reuse.
    let first = server.cp(root, &[&args[..], &["--ignore", "linked"]].concat());
    assert!(!first.status.success(), "{}", output_text(&first));
    let linked = root.join("download/linked");
    std::fs::write(&linked, vec![b'x'; SIZE]).unwrap();
    std::fs::set_permissions(&linked, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&linked, root.join("outside")).unwrap();
    let retry = server.cp(
        root,
        &[&args[..], &["--results", "results.jsonl", "--stats"]].concat(),
    );
    let text = output_text(&retry);
    assert!(retry.status.success(), "{text}");
    assert!(
        text.contains("6.00 MiB reused") && text.contains("1 file replacement"),
        "{text}"
    );
    assert!(!text.contains("B/s"), "{text}");
    assert_eq!(
        parsed_results(root).last().unwrap()["bytes_transferred"],
        SIZE
    );
}

#[test]
fn s3_multipart_download_reuses_completed_ranges_before_getting_more() {
    for existing in [false, true] {
        for (fault, recorded_by_0_12) in [
            ("prefix-recovery-all", false),
            ("prefix-recovery-all", true),
            ("prefix-recovery-first", false),
            ("prefix-recovery-first", true),
        ] {
            let server = Server::start(fault);
            let temp = crate::test_support::tempdir().unwrap();
            std::fs::create_dir(temp.path().join("download")).unwrap();
            let destination = temp.path().join("download/file");
            if existing {
                std::fs::write(&destination, b"original").unwrap();
            }
            let args = [
                "--from",
                "s3://bucket",
                "--srcs-in",
                "data",
                "--integrity-checking=transfer=blake3",
                "--into",
                "download",
            ];
            let first = server.cp(temp.path(), &args);
            assert!(!first.status.success(), "{}", output_text(&first));
            if existing {
                assert_eq!(std::fs::read(&destination).unwrap(), b"original");
            } else {
                assert!(
                    !destination.exists(),
                    "failed download must not publish a file"
                );
            }
            let record = std::fs::read_dir(temp.path().join("cache/syq/s3"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.extension()
                        .is_some_and(|extension| extension == "json")
                })
                .expect("failed publication keeps its completed ranges");
            let mut saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
            assert_eq!(saved["parts"].as_object().unwrap().len(), 2);
            if fault == "prefix-recovery-first" {
                saved["parts"].as_object_mut().unwrap().remove("1").unwrap();
                std::fs::write(&record, serde_json::to_vec(&saved).unwrap()).unwrap();
            }
            if recorded_by_0_12 {
                let key = saved.as_object_mut().unwrap().remove("part_key");
                #[cfg(target_arch = "x86_64")]
                assert_eq!(key.is_some(), std::is_x86_feature_detected!("pclmulqdq"));
                drop(key);
                let part_size = saved["part_size"].as_u64().unwrap() as usize;
                for (index, sum) in saved["parts"].as_object_mut().unwrap() {
                    let start = index.parse::<usize>().unwrap() * part_size;
                    let part = vec![b'x'; part_size.min(SIZE - start)];
                    *sum = blake3::hash(&part).to_hex().as_str().into();
                }
                std::fs::write(&record, serde_json::to_vec(&saved).unwrap()).unwrap();
            }
            server.requests.store(0, Ordering::Relaxed);
            let retry = server.cp(temp.path(), &args);
            assert!(retry.status.success(), "{fault}: {}", output_text(&retry));
            assert_eq!(std::fs::read(&destination).unwrap(), vec![b'x'; SIZE]);
            // Discovery HEAD + LIST, identity HEAD, final HEAD, and only unsaved GETs.
            assert_eq!(
                server.requests.load(Ordering::Relaxed),
                if fault == "prefix-recovery-all" { 4 } else { 5 }
            );
            assert!(
                !record.exists(),
                "successful publication removes the checkpoint"
            );
        }
    }
}

/// The first run gets all parts of `data/file`, but fails at the end.
fn first_run_fails(server: &Server, temp: &Path, args: &[&str]) {
    let first = server.cp(temp, args);
    assert!(!first.status.success(), "{}", output_text(&first));
    server.requests.store(0, Ordering::Relaxed);
}

/// The second run gets no part again, and leaves nothing but the `file`.
fn second_run_only_finishes(server: &Server, temp: &Path, args: &[&str], file: &Path) {
    let second = server.cp(temp, args);
    assert!(second.status.success(), "{}", output_text(&second));
    assert_eq!(server.requests.load(Ordering::Relaxed), 4);
    assert_eq!(std::fs::read(file).unwrap(), vec![b'x'; SIZE]);
    let beside = std::fs::read_dir(file.parent().unwrap()).unwrap();
    assert_eq!(beside.count(), 1);
    let cache = std::fs::read_dir(temp.join("cache/syq/s3")).unwrap();
    let mut left = cache.map(|entry| entry.unwrap().path());
    assert!(!left.any(|path| path.extension().is_some_and(|name| name == "json")));
}

/// The record of a download of `data/file` as `path` below `directory`.
fn record_name(server: &Server, directory: &Path, path: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    let directory = directory.metadata().unwrap();
    let identity = format!(
        "syq.s3.v1\n{}\nus-east-1\nbucket\ndata/file\n{}\ndownload:{}:{}:{path}",
        server.address,
        blake3::hash(b"x-tigris-consistent\0true\0"),
        directory.dev(),
        directory.ino(),
    );
    format!("{}.json", blake3::hash(identity.as_bytes()))
}

/// The first run creates the directories of the file, and the second finds
/// them. So they begin at different ones.
#[test]
fn s3_multipart_download_into_a_new_directory_goes_on_after_an_interruption() {
    for (target, source, file) in [
        ("new", &["--srcs-in", "data"][..], "new/file"),
        ("new/below", &["--srcs-in", "data"], "new/below/file"),
        ("new", &["data"], "new/data/file"),
    ] {
        let server = Server::start("prefix-recovery-all-in-turn");
        let temp = crate::test_support::tempdir().unwrap();
        let options = ["--integrity-checking=transfer=blake3", "--into", target];
        let args = [&["--from", "s3://bucket"], source, &options].concat();
        first_run_fails(&server, temp.path(), &args);
        second_run_only_finishes(&server, temp.path(), &args, &temp.path().join(file));
    }
}

/// 0.12 named a record by the directory where the copy begins, and the path of
/// the file and of its partial file below that.
#[test]
fn s3_multipart_download_goes_on_with_a_record_as_0_12_named_it() {
    let server = Server::start("prefix-recovery-all-in-turn");
    let temp = crate::test_support::tempdir().unwrap();
    let target = temp.path().join("download");
    std::fs::create_dir(&target).unwrap();
    let options = ["--integrity-checking=transfer=blake3", "--into", "download"];
    let args = [&["--from", "s3://bucket", "data"][..], &options].concat();
    first_run_fails(&server, temp.path(), &args);
    let (record, mut saved) = recovery_record(temp.path());
    let old = record.with_file_name(record_name(&server, &target, "data/file"));
    saved["partial"] = format!("data/{}", saved["partial"].as_str().unwrap()).into();
    std::fs::write(&record, saved.to_string()).unwrap();
    std::fs::rename(&record, old).unwrap();
    second_run_only_finishes(&server, temp.path(), &args, &target.join("data/file"));
}

/// Such a record says nothing if its partial file is gone.
#[test]
fn s3_multipart_download_does_not_go_by_an_old_record_without_its_partial_file() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let server = Server::start("prefix-recovery-all-in-turn");
    let temp = crate::test_support::tempdir().unwrap();
    let cache = temp.path().join("cache/syq/s3");
    let mut private = std::fs::DirBuilder::new();
    private.recursive(true).mode(0o700).create(&cache).unwrap();
    let old = cache.join(record_name(&server, temp.path(), "new/data/file"));
    let mut create = std::fs::OpenOptions::new();
    let mut file = create
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&old)
        .unwrap();
    let saved = serde_json::json!({
        "schema": 2, "etag": "etag", "version": null, "size": SIZE, "part_size": 5 << 20,
        "partial": "new/data/.syq-s3-0.partial", "dev": 1, "ino": 1, "parts": {},
    });
    file.write_all(saved.to_string().as_bytes()).unwrap();
    let options = ["--integrity-checking=transfer=blake3", "--into", "new"];
    let args = [&["--from", "s3://bucket", "data"][..], &options].concat();
    first_run_fails(&server, temp.path(), &args);
    let directory = temp.path().join("new/data");
    assert!(cache
        .join(record_name(&server, &directory, "file"))
        .exists());
    assert!(!old.exists());
    second_run_only_finishes(&server, temp.path(), &args, &directory.join("file"));
}

#[test]
fn s3_multipart_download_keeps_verified_balanced_ranges_on_an_unbalanced_retry() {
    use std::os::unix::fs::FileExt;
    let server = Server::start("prefix-recovery-balanced");
    let temp = crate::test_support::tempdir().unwrap();
    let dest = temp.path().join("download");
    std::fs::create_dir(&dest).unwrap();
    let copy = || {
        let mut cmd = server.command_with_part_size(temp.path(), 0, false);
        cmd.args([
            "--s3-endpoint",
            &server.address,
            "--from",
            "s3://bucket",
            "--srcs-in",
            "data",
            "--integrity-checking=transfer=blake3",
            "--into",
            "download",
            "--resource-limits=s3-requests=1",
        ]);
        cmd
    };
    // Produce the balanced layout deterministically, independent of LIST
    // latency. The fixture fails final verification on the first attempt.
    let first = copy()
        .arg("--performance-tuning=s3-part-size=17M")
        .capture_output()
        .unwrap();
    assert!(!first.status.success(), "{}", output_text(&first));
    let (path, mut saved) = recovery_record(temp.path());
    assert_eq!(saved["part_size"], 17 << 20);
    assert_eq!(saved["parts"].as_object().unwrap().len(), 4);
    saved["parts"].as_object_mut().unwrap().remove("1").unwrap();
    std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let partial = dest.join(
        Path::new(saved["partial"].as_str().unwrap())
            .file_name()
            .unwrap(),
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(partial)
        .unwrap()
        .write_all_at(b"damaged", 17 << 20)
        .unwrap();

    // One request slot disables balancing, so only checkpoint reuse can
    // give us the same boundaries and just the missing 17 MiB range.
    server.requests.store(0, Ordering::Relaxed);
    let retry = copy().capture_output().unwrap();
    assert!(retry.status.success(), "{}", output_text(&retry));
    let bytes = std::fs::read(dest.join("file")).unwrap();
    assert_eq!(bytes.len(), 65 << 20);
    assert!(bytes.iter().all(|&b| b == b'x'));
    // Discovery HEAD and LIST, identity HEAD, one GET, final HEAD.
    assert_eq!(server.requests.load(Ordering::Relaxed), 5);
    assert!(!path.exists());
}

/// A download writes only files it created: the partial an earlier run
/// recorded is only read, for the parts its record vouches for, into a new
/// partial. A reader that holds the old one open sees nothing written to it.
#[test]
fn s3_multipart_download_reads_a_recorded_partial_only_as_a_donor() {
    use std::os::unix::fs::FileExt;
    let server = Server::start("prefix-recovery-first");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("download")).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--into",
        "download",
    ];
    let first = server.cp(temp.path(), &args);
    assert!(!first.status.success(), "{}", output_text(&first));
    let record = std::fs::read_dir(temp.path().join("cache/syq/s3"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .expect("failed publication keeps its completed ranges");
    let mut saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    // The retry downloads this part again; the others come from the donor.
    saved["parts"].as_object_mut().unwrap().remove("1").unwrap();
    std::fs::write(&record, serde_json::to_vec(&saved).unwrap()).unwrap();
    let partial = temp.path().join("download").join(
        saved["partial"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap(),
    );
    // The part the record no longer vouches for holds other bytes, which
    // the retry would have to overwrite to use this file.
    let part_size = saved["part_size"].as_u64().unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&partial)
        .unwrap()
        .write_all_at(
            &vec![b'z'; part_size.min(SIZE as u64 - part_size) as usize],
            part_size,
        )
        .unwrap();
    let held = std::fs::File::open(&partial).unwrap();
    let mut before = vec![0; held.metadata().unwrap().len() as usize];
    held.read_exact_at(&mut before, 0).unwrap();
    let retry = server.cp(temp.path(), &args);
    assert!(retry.status.success(), "{}", output_text(&retry));
    assert_eq!(
        std::fs::read(temp.path().join("download/file")).unwrap(),
        vec![b'x'; SIZE]
    );
    let mut after = vec![0; before.len()];
    held.read_exact_at(&mut after, 0).unwrap();
    assert!(after == before, "the recorded partial was written");
    assert!(!partial.exists(), "the donor is removed once it is read");
}

/// The recovery record of a failed multipart download in `temp`, with its
/// path.
fn recovery_record(temp: &Path) -> (std::path::PathBuf, serde_json::Value) {
    let record = std::fs::read_dir(temp.join("cache/syq/s3"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .expect("failed publication keeps its completed ranges");
    let saved = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    (record, saved)
}

/// A stale record whose partial's name now holds another file does not
/// stop a retry: that file is left alone, and the download starts afresh.
#[test]
fn s3_stale_recovery_record_leaves_another_file_at_its_partial_name() {
    // The first attempt fails before publication; the retry may request
    // every range again.
    let server = Server::start("prefix-recovery-fresh");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("download")).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--into",
        "download",
    ];
    let first = server.cp(temp.path(), &args);
    assert!(!first.status.success(), "{}", output_text(&first));
    let (record, mut saved) = recovery_record(temp.path());
    saved["etag"] = serde_json::json!("\"an earlier version\"");
    std::fs::write(&record, serde_json::to_vec(&saved).unwrap()).unwrap();
    let partial = temp.path().join("download").join(
        saved["partial"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap(),
    );
    // Another file, created while the recorded one still exists so that it
    // cannot reuse its inode number, takes its name.
    let other = temp.path().join("other");
    std::fs::write(&other, b"someone else's").unwrap();
    std::fs::rename(&other, &partial).unwrap();
    let retry = server.cp(temp.path(), &args);
    assert!(retry.status.success(), "{}", output_text(&retry));
    assert_eq!(
        std::fs::read(temp.path().join("download/file")).unwrap(),
        vec![b'x'; SIZE]
    );
    assert_eq!(std::fs::read(&partial).unwrap(), b"someone else's");
}

/// A resumed download needs a record of its new partial. If that cannot be
/// saved, it goes on, and should it fail as well, it leaves what the first one
/// left.
#[test]
fn s3_resume_that_cannot_be_recorded_keeps_the_earlier_progress() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root writes to directories whatever their mode");
        return;
    }
    // The whole file never matches its hash.
    let server = Server::start("corrupt");
    let temp = crate::test_support::tempdir().unwrap();
    let left_behind = || {
        let output = server.cp(
            temp.path(),
            &[
                "--integrity-checking=transfer=blake3",
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
            ],
        );
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        let names = std::fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        (names, recovery_record(temp.path()).1)
    };
    let first = left_behind();
    let partial = &first.0[0];
    assert!(partial.ends_with(".partial"), "{first:?}");
    assert_eq!(first.0, [partial.as_str(), "cache"]);
    assert!(first.1["partial"].as_str().unwrap().ends_with(partial));
    let cache = temp.path().join("cache/syq/s3");
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o500)).unwrap();
    let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(left_behind));
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(second.unwrap(), first);
    // So the next one still has both parts.
    server.requests.store(0, Ordering::Relaxed);
    let third = left_behind();
    assert_ne!(third.0, first.0);
    assert_eq!(third.1["parts"], first.1["parts"]);
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
}

/// A recorded partial that cannot be read is reported and removed, and the
/// object is downloaded again.
#[test]
fn s3_unreadable_recorded_partial_is_reported_and_removed() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root reads files whatever their mode");
        return;
    }
    let server = Server::start("prefix-recovery-fresh");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("download")).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--into",
        "download",
    ];
    let first = server.cp(temp.path(), &args);
    assert!(!first.status.success(), "{}", output_text(&first));
    let (record, saved) = recovery_record(temp.path());
    let partial = temp.path().join("download").join(
        saved["partial"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap(),
    );
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o000)).unwrap();
    let retry = server.cp(temp.path(), &args);
    assert!(retry.status.success(), "{}", output_text(&retry));
    assert!(
        output_text(&retry).contains("cannot read the partial an earlier download left"),
        "{}",
        output_text(&retry)
    );
    assert_eq!(
        std::fs::read(temp.path().join("download/file")).unwrap(),
        vec![b'x'; SIZE]
    );
    assert!(!record.exists());
    assert!(!partial.exists(), "the unreadable partial was left behind");
}

/// Without room to copy the recorded partial's parts into a new one, the
/// file fails, saying how much room resuming needs and which file to remove
/// instead. The new partial is removed, and the recorded one and its record
/// are kept: a later run with room resumes from them.
#[cfg(debug_assertions)]
#[test]
fn s3_seeding_without_room_keeps_the_recorded_partial_for_a_later_run() {
    let server = Server::start("prefix-recovery-first");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("download")).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--into",
        "download",
    ];
    let first = server.cp(temp.path(), &args);
    assert!(!first.status.success(), "{}", output_text(&first));
    let (record, saved) = recovery_record(temp.path());
    let partial = saved["partial"].as_str().unwrap().to_owned();
    let names = || {
        let mut names: Vec<_> = std::fs::read_dir(temp.path().join("download"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = names();
    let full = server
        .command(temp.path())
        .args(["--s3-endpoint", &server.address])
        .args(args)
        .env("SYQ_TEST_FAIL_DOWNLOAD_SEED", "enospc")
        .capture_output()
        .unwrap();
    assert!(!full.status.success(), "{}", output_text(&full));
    let text = output_text(&full);
    assert!(
        text.contains(&format!(
            "resuming needs room for another copy of the 6.00 MiB already downloaded into {partial} \
             in the destination; free that much space, or remove that file to start over"
        )),
        "{text}"
    );
    let (_, kept) = recovery_record(temp.path());
    assert_eq!(kept, saved, "the record changed");
    assert_eq!(names(), before, "a partial was left behind or lost");
    server.requests.store(0, Ordering::Relaxed);
    let retry = server.cp(temp.path(), &args);
    assert!(retry.status.success(), "{}", output_text(&retry));
    assert_eq!(
        std::fs::read(temp.path().join("download/file")).unwrap(),
        vec![b'x'; SIZE]
    );
    // Discovery HEAD + LIST, identity HEAD, final HEAD: nothing downloaded.
    assert_eq!(server.requests.load(Ordering::Relaxed), 4);
    assert!(!record.exists());
}

/// When seeding a new partial from the recorded one fails for another reason
/// than a lack of room, that is reported, the recorded partial is removed,
/// and the object is downloaded afresh, so that no retry meets the same
/// failure.
#[cfg(debug_assertions)]
#[test]
fn s3_failed_seeding_gives_up_the_recorded_partial_and_downloads_afresh() {
    let server = Server::start("prefix-recovery-fresh");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("download")).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--into",
        "download",
    ];
    let first = server.cp(temp.path(), &args);
    assert!(!first.status.success(), "{}", output_text(&first));
    let (record, saved) = recovery_record(temp.path());
    let partial = temp.path().join("download").join(
        saved["partial"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap(),
    );
    assert!(partial.exists());
    server.requests.store(0, Ordering::Relaxed);
    let retry = server
        .command(temp.path())
        .args(["--s3-endpoint", &server.address])
        .args(args)
        .env("SYQ_TEST_FAIL_DOWNLOAD_SEED", "1")
        .capture_output()
        .unwrap();
    assert!(retry.status.success(), "{}", output_text(&retry));
    assert!(
        output_text(&retry).contains("cannot reuse what an earlier download left"),
        "{}",
        output_text(&retry)
    );
    assert_eq!(
        std::fs::read(temp.path().join("download/file")).unwrap(),
        vec![b'x'; SIZE]
    );
    // Discovery HEAD + LIST, identity HEAD, and two GETs.
    assert_eq!(server.requests.load(Ordering::Relaxed), 5);
    assert!(!record.exists());
    assert!(!partial.exists(), "the recorded partial was left behind");
    let names: Vec<_> = std::fs::read_dir(temp.path().join("download"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["file"]);
}

/// On macOS a new partial takes its directory's inheritable ACL entries
/// whatever its mode. The recorded partial's bytes are not seeded into one
/// that lets someone read them whom the recorded one does not: its parts are
/// downloaded again.
#[cfg(target_os = "macos")]
#[test]
fn s3_resume_seeds_no_partial_that_others_can_read() {
    let server = Server::start("prefix-recovery-fresh");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("download")).unwrap();
    let args = [
        "--from",
        "s3://bucket",
        "--srcs-in",
        "data",
        "--integrity-checking=transfer=blake3",
        "--into",
        "download",
    ];
    let first = server.cp(temp.path(), &args);
    assert!(!first.status.success(), "{}", output_text(&first));
    let (record, saved) = recovery_record(temp.path());
    let partial = temp.path().join("download").join(
        saved["partial"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap(),
    );
    let status = std::process::Command::new("chmod")
        .args(["+a", "user:nobody allow read,file_inherit"])
        .arg(temp.path().join("download"))
        .status()
        .unwrap();
    assert!(status.success());
    server.requests.store(0, Ordering::Relaxed);
    let retry = server.cp(temp.path(), &args);
    assert!(retry.status.success(), "{}", output_text(&retry));
    assert_eq!(
        std::fs::read(temp.path().join("download/file")).unwrap(),
        vec![b'x'; SIZE]
    );
    // Discovery HEAD + LIST, identity HEAD, and two GETs.
    assert!(
        server.requests.load(Ordering::Relaxed) > 4,
        "the recorded partial was seeded into one nobody may read"
    );
    assert!(!record.exists());
    assert!(!partial.exists(), "the recorded partial was left behind");
}

#[test]
fn s3_invalid_initial_ranges_never_publish_a_fresh_download() {
    for fault in ["ignore-range", "etag", "corrupt", "truncated"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let mut args = vec!["--from", "s3://bucket", "data", "--as", "download"];
        if fault == "corrupt" {
            args.push("--integrity-checking=transfer=blake3");
        }
        let output = server.cp(temp.path(), &args);
        assert!(
            !output.status.success(),
            "{fault}: {}",
            output_text(&output)
        );
        assert!(
            !temp.path().join("download").exists(),
            "{fault}: incomplete file was published"
        );
    }
}
#[test]
fn s3_fast_queued_ranges_preserve_bytes_and_fail_without_publication() {
    for fault in ["patterned", "ignore-range", "etag", "truncated"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("download"), b"original").unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--if-exists=update",
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
            ],
        );
        assert_eq!(
            output.status.success(),
            fault == "patterned",
            "{fault}: {}",
            output_text(&output)
        );
        let expected = if fault == "patterned" {
            (0..SIZE).map(|i| (i % 251) as u8).collect::<Vec<_>>()
        } else {
            b"original".to_vec()
        };
        assert_eq!(
            std::fs::read(temp.path().join("download")).unwrap(),
            expected
        );
    }
}

#[test]
fn s3_one_request_slot_supports_multipart_and_content_verification() {
    let server = Server::start("ok");
    for control in [
        "--performance-tuning=s3-requests=1",
        "--resource-limits=s3-requests=1,s3-objects=1",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        for extra in [false, true] {
            let mut args = vec!["--from", "s3://bucket", "data", "--as", "result", control];
            if extra {
                args.extend(["--dry-run", "--compare=hash", "--results", "results.jsonl"]);
            }
            let output = server.cp(temp.path(), &args);
            assert!(output.status.success(), "{}", output_text(&output));
            if extra {
                let records = parsed_results(temp.path());
                let terminal = records.last().unwrap();
                assert_eq!(terminal["status"], "success");
                assert_eq!(terminal["files_transferred"], 0);
                assert_eq!(terminal["files_unchanged"], 1);
                assert_eq!(terminal["bytes_unchanged"], SIZE);
                assert!(!records.iter().any(|r| r["type"] == "trace"), "{records:?}");
            }
        }
        assert_eq!(
            std::fs::metadata(temp.path().join("result")).unwrap().len(),
            SIZE as u64
        );
    }
}

#[test]
fn s3_bad_responses_preserve_existing_destination() {
    for fault in ["ignore-range", "etag", "corrupt", "truncated"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("download"), b"original").unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--integrity-checking=transfer=blake3",
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
                "--results",
                "results.jsonl",
            ],
        );
        assert!(
            !output.status.success(),
            "{fault}: {}",
            output_text(&output)
        );
        assert_eq!(
            std::fs::read(temp.path().join("download")).unwrap(),
            b"original"
        );
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        let records = std::fs::read_to_string(temp.path().join("results.jsonl")).unwrap();
        let terminal: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(terminal["status"], "partial");
        validate_results(temp.path());
    }
}
#[test]
fn s3_wrong_region_redirects_name_the_bucket_region() {
    let temp = crate::test_support::tempdir().unwrap();
    // A named object is found with a HEAD. A prefix is found with a HEAD and
    // a listing sent together, and either may be the first to fail.
    for (fault, selector) in [
        ("wrong-region", &["object"][..]),
        ("wrong-region-listing-last", &["--srcs-in", "prefix"][..]),
        ("wrong-region-head-last", &["--srcs-in", "prefix"][..]),
    ] {
        let server = Server::start(fault);
        let mut args = vec!["--from", "s3://bucket"];
        args.extend_from_slice(selector);
        args.extend_from_slice(&["--into", "output"]);
        let output = server.cp(temp.path(), &args);
        let text = output_text(&output);
        assert!(!output.status.success(), "{text}");
        assert!(
            text.contains("(HTTP 301): the bucket is in region eu-central-1")
                && text.contains("--s3-region eu-central-1"),
            "{fault}: {text}"
        );
    }
    let server = Server::start("wrong-region");
    for flags in [vec![], vec!["--s3-all-versions"]] {
        let output = server
            .command_for(temp.path(), "rm")
            .args([
                "--s3-endpoint",
                &server.address,
                "--on",
                "s3://bucket",
                "object",
            ])
            .args(flags)
            .capture_output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            output_text(&output).contains("--s3-region eu-central-1"),
            "{}",
            output_text(&output)
        );
    }
}

#[test]
fn s3_verbose_preview_keeps_copy_and_prune_names_on_one_line() {
    for (fault, selection, line, action, name) in [
        (
            "ok",
            vec!["data", "--as", "two\nlines"],
            r#"would copy s3://bucket/data → "two\nlines""#,
            "transfer_file",
            "two\nlines",
        ),
        (
            "prefix-ok",
            vec!["--srcs-in", "data", "--into", "download", "--prune"],
            r#"would delete "download/old\tfile""#,
            "delete",
            "old\tfile",
        ),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let destination = temp.path().join("download");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("old\tfile"), b"keep").unwrap();
        let mut args = vec![
            "--from",
            "s3://bucket",
            "--dry-run",
            "-v",
            "--results",
            "results.jsonl",
        ];
        args.extend(selection);
        let out = server.cp(temp.path(), &args);
        assert!(out.status.success(), "{}", output_text(&out));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.lines().any(|text| text == line), "{stdout:?}");
        let records = parsed_results(temp.path());
        let trace = records.iter().find(|r| r["action"] == action).unwrap();
        assert_eq!(trace["dst"]["value"], name);
    }
}

#[test]
fn s3_dry_run_never_creates_destination_or_recovery() {
    let server = Server::start("ok");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://bucket",
            "data",
            "--as",
            "nested/download",
            "--dry-run",
            "--results",
            "results.jsonl",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(!temp.path().join("nested").exists());
    assert!(!temp.path().join("cache").exists());
    validate_results(temp.path());
}
#[test]
fn s3_usage_errors_do_not_contact_storage() {
    let server = Server::start("ok");
    let temp = crate::test_support::tempdir().unwrap();
    for args in [
        vec!["--from", "s3://bucket", "data", "--as", "out", "--inplace"],
        vec![
            "--from",
            "s3://bucket",
            "data",
            "--as",
            "out",
            "--in-place=new",
        ],
        vec![
            "out",
            "--to",
            "s3://bucket",
            "--as",
            "data",
            "--in-place=new",
        ],
        vec![
            "--from",
            "s3://bucket",
            "data",
            "--as",
            "out",
            "--s3-header",
            "Authorization: secret",
        ],
        // A path after the bucket is a key prefix, but not an invalid one,
        // and not alongside another.
        vec!["--from", "s3://bucket/a//b", "data", "--as", "out"],
        vec![
            "--from",
            "s3://bucket/path",
            "-C",
            "base",
            "data",
            "--as",
            "out",
        ],
        vec!["data", "--into", "out"],
        vec![
            "--from",
            "s3://bucket",
            "data",
            "--as",
            "out",
            "--s3-write-header",
            "x-amz-storage-class: STANDARD_IA",
        ],
    ] {
        let output = server.cp(temp.path(), &args);
        assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
    }
    assert_eq!(server.requests.load(Ordering::Relaxed), 0);
}

#[test]
fn s3_single_get_validates_metadata_length_and_contents() {
    for fault in [
        "single-ok",
        "single-corrupt",
        "single-truncated",
        "single-length",
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--integrity-checking=transfer=blake3",
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "result",
                "--results",
                "results.jsonl",
            ],
        );
        assert_eq!(
            output.status.success(),
            fault == "single-ok",
            "{fault}: {}",
            output_text(&output)
        );
        validate_results(temp.path());
        if fault == "single-ok" {
            assert_eq!(
                std::fs::read(temp.path().join("result")).unwrap(),
                vec![b'x'; 65536]
            );
        } else {
            assert!(!temp.path().join("result").exists());
        }
        assert!(!std::fs::read_dir(temp.path()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
    }
}

#[test]
fn s3_temporary_name_replacement_cannot_redirect_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start("single-swap");
    let temp = crate::test_support::tempdir().unwrap();
    let victim = temp.path().join("victim");
    std::fs::write(&victim, b"keep this inode untouched").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    thread::scope(|scope| {
        let copy = scope.spawn(|| {
            server.cp(
                temp.path(),
                &[
                    "--from",
                    "s3://bucket",
                    "object",
                    "--as",
                    "result",
                    "--copy-metadata=permissions",
                ],
            )
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut replaced = false;
        while std::time::Instant::now() < deadline {
            if server.gate.0.load(Ordering::Acquire) {
                let partial = std::fs::read_dir(temp.path())
                    .unwrap()
                    .filter_map(Result::ok)
                    .find(|entry| entry.file_name().to_string_lossy().ends_with(".partial"));
                if let Some(partial) = partial {
                    std::fs::rename(partial.path(), temp.path().join("original-inode")).unwrap();
                    std::fs::hard_link(&victim, partial.path()).unwrap();
                    replaced = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        server.gate.1.store(true, Ordering::Release);
        let output = copy.join().unwrap();
        assert!(
            replaced,
            "temporary file did not appear before the fixture deadline"
        );
        assert!(!output.status.success(), "{}", output_text(&output));
    });
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"keep this inode untouched"
    );
    assert_eq!(
        std::fs::metadata(&victim).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(!temp.path().join("result").exists());
}

#[test]
fn s3_service_profile_endpoints_keep_recovery_separate() {
    let temp = crate::test_support::tempdir().unwrap();
    let config = temp.path().join("config");
    for server in [Server::start("corrupt"), Server::start("corrupt")] {
        std::fs::write(
            &config,
            format!(
                "[profile fixture]\nservices = fixture\nendpoint_url = http://127.0.0.1:9\n\n[services fixture]\ns3 =\n  endpoint_url = {}\n",
                server.address
            ),
        )
        .unwrap();
        let output = server
            .command(temp.path())
            .env("AWS_CONFIG_FILE", &config)
            .args([
                "--integrity-checking=transfer=blake3",
                "--s3-profile",
                "fixture",
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert!(server.requests.load(Ordering::Relaxed) >= 3);
    }
    let records = std::fs::read_dir(temp.path().join("cache/syq/s3"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .count();
    assert_eq!(
        records, 2,
        "different providers must not share recovery records"
    );
}

#[test]
fn s3_unreadable_recovery_record_is_named_and_stale_temporaries_are_removed() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("corrupt");
    let download = |server: &Server| {
        server.cp(
            temp.path(),
            &[
                "--integrity-checking=transfer=blake3",
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
            ],
        )
    };
    let output = download(&server);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    let cache = temp.path().join("cache/syq/s3");
    let record = std::fs::read_dir(&cache)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|e| e == "json"))
        .expect("failed multipart download keeps its recovery record");
    // A machine crash can persist the rename without the record's contents.
    std::fs::write(&record, b"").unwrap();
    let stale = record.with_extension("tmp");
    std::fs::write(&stale, b"{").unwrap();
    let unrelated = cache.join("unrelated.tmp");
    std::fs::write(&unrelated, b"{").unwrap();

    let output = download(&server);
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains(record.to_str().unwrap()),
        "{}",
        output_text(&output)
    );
    assert!(!stale.exists());
    assert!(unrelated.exists());
}

#[test]
fn s3_unaligned_multipart_download_checks_the_whole_digest() {
    for (fault, success) in [("ok", true), ("corrupt", false)] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--s3-endpoint", &server.address])
            .args([
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "result",
                "--performance-tuning=s3-part-size=5242881",
                "--integrity-checking=transfer=blake3",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{}", output_text(&output));
        assert_eq!(temp.path().join("result").exists(), success);
    }
}

#[test]
fn s3_expected_hash_checks_single_and_multipart_before_publication() {
    use sha2::Digest as _;
    for (fault, size) in [("single-ok", 65536), ("ok", SIZE)] {
        for correct in [true, false] {
            let server = Server::start(fault);
            let temp = crate::test_support::tempdir().unwrap();
            std::fs::write(temp.path().join("result"), b"original").unwrap();
            let bytes = vec![if correct { b'x' } else { b'y' }; size];
            let expected = format!(
                "md5:{}",
                md5::Md5::digest(&bytes)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            let output = server.cp(
                temp.path(),
                &[
                    "--mapping",
                    &expected_mapping(temp.path(), "object", "result", &expected),
                    "--if-exists=update",
                    "--from",
                    "s3://bucket",
                    "--into",
                    ".",
                ],
            );
            assert_eq!(
                output.status.success(),
                correct,
                "{fault}: {}",
                output_text(&output)
            );
            let actual = std::fs::read(temp.path().join("result")).unwrap();
            assert_eq!(actual, if correct { bytes } else { b"original".to_vec() });
        }
    }
}

#[test]
fn s3_expected_hash_checks_unchanged_destination_and_recovers_corruption() {
    use sha2::Digest as _;
    let server = Server::start("single-ok");
    let temp = crate::test_support::tempdir().unwrap();
    let expected = format!(
        "sha256:{}",
        sha2::Sha256::digest(vec![b'x'; 65536])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let args = [
        "--mapping",
        &expected_mapping(temp.path(), "object", "result", &expected),
        "--if-exists=update",
        "--from",
        "s3://bucket",
        "--into",
        ".",
    ];
    let output = server.cp(temp.path(), &args);
    assert!(output.status.success(), "{}", output_text(&output));
    let destination = temp.path().join("result");
    let time = std::fs::metadata(&destination).unwrap().modified().unwrap();
    std::fs::write(&destination, vec![b'y'; 65536]).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&destination)
        .unwrap()
        .set_modified(time)
        .unwrap();
    let output = server.cp(temp.path(), &args);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(std::fs::read(destination).unwrap(), vec![b'x'; 65536]);
}

#[test]
fn s3_transfer_integrity_is_opt_in_but_framing_stays_mandatory() {
    for fault in ["single-corrupt", "single-truncated"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server.cp(
            temp.path(),
            &["--from", "s3://bucket", "object", "--as", "result"],
        );
        assert_eq!(
            output.status.success(),
            fault == "single-corrupt",
            "{}",
            output_text(&output)
        );
    }
}

#[test]
fn s3_write_headers_reach_only_object_writes() {
    let server = Server::start("upload-default");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("source"), b"payload").unwrap();
    let probe = format!("{WRITE_PROBE}: yes");
    let output = server.cp(
        temp.path(),
        &[
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--s3-write-header",
            &probe,
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Acquire));
    assert_eq!(server.probes.load(Ordering::Relaxed), 1, "one PutObject");
    assert!(server.requests.load(Ordering::Relaxed) > 1);
}

#[test]
fn s3_upload_native_checksum_and_whole_file_hash() {
    for (fault, options) in [
        ("upload-default", Vec::new()),
        (
            "upload-sha256",
            vec!["--integrity-checking=transfer=sha256".to_owned()],
        ),
        (
            "upload-md5",
            vec!["--integrity-checking=transfer=md5".to_owned()],
        ),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("source"), b"payload").unwrap();
        let output = server
            .command(temp.path())
            .args(["--s3-endpoint", &server.address])
            .args(options)
            .args(["source", "--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(server.gate.0.load(Ordering::Acquire));
    }
    let server = Server::start("upload-default");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("source"), b"payload").unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--mapping",
            &expected_mapping(
                temp.path(),
                "source",
                "object",
                "md5:00000000000000000000000000000000",
            ),
            "--to",
            "s3://bucket",
            "--into",
            ".",
        ],
    );
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        !server.gate.0.load(Ordering::Acquire),
        "mismatching source was uploaded"
    );
}

#[test]
fn uploads_add_content_md5_when_the_destination_requires_a_checksum() {
    let server = Server::start("object-lock-upload");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("source")).unwrap();
    for name in ["first", "second", "third"] {
        std::fs::write(temp.path().join("source").join(name), name.repeat(1000)).unwrap();
    }
    let output = server.cp(
        temp.path(),
        &[
            "--performance-tuning",
            "s3-objects=1",
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "prefix",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Acquire));
    // Only the first upload is rejected; later uploads send Content-MD5 at once.
    assert_eq!(server.probes.load(Ordering::Relaxed), 1);
}

#[test]
fn plain_http_uploads_send_content_md5_from_the_start() {
    let server = Server::start("object-lock-upload");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("source")).unwrap();
    for name in ["first", "second", "third"] {
        std::fs::write(temp.path().join("source").join(name), name.repeat(1000)).unwrap();
    }
    let output = server
        .command(temp.path())
        .env_remove(TREAT_HTTP_AS_HTTPS)
        .args(["--s3-endpoint", &server.address])
        .args([
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "prefix",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Acquire));
    // The server accepted only uploads with a correct Content-MD5 and never
    // had to reject one first.
    assert_eq!(server.probes.load(Ordering::Relaxed), 0);
}

#[test]
fn s3_mapping_preserves_expected_hashes_in_failed_results() {
    use sha2::Digest as _;
    let server = Server::start("single-ok");
    let temp = crate::test_support::tempdir().unwrap();
    let digest = md5::Md5::digest(vec![b'x'; 65536])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let entries = [
        ("good", digest.as_str()),
        ("bad", "00000000000000000000000000000000"),
    ]
    .map(|(name, value)| {
        serde_json::json!({
        "src": {"encoding": "utf-8", "value": name}, "dst": {"encoding": "utf-8", "value": name},
        "kind": "file", "expected_hash": {"algorithm": "md5", "value": value},
    }).to_string()
    })
    .join("\n");
    std::fs::write(temp.path().join("mapping"), entries).unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--mapping",
            "mapping",
            "--from",
            "s3://bucket",
            "--into",
            "output",
            "--results",
            "results.jsonl",
        ],
    );
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert_eq!(
        std::fs::read(temp.path().join("output/good")).unwrap(),
        vec![b'x'; 65536]
    );
    assert!(!temp.path().join("output/bad").exists());
    let records = std::fs::read_to_string(temp.path().join("results.jsonl")).unwrap();
    let failed = records
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|record| record["disposition"] == "failed")
        .unwrap();
    assert_eq!(failed["expected_hash"]["algorithm"], "md5");
    assert_eq!(
        failed["expected_hash"]["value"],
        "00000000000000000000000000000000"
    );
}

#[test]
fn s3_hash_comparison_reuses_only_the_selected_algorithm() {
    let server = Server::start("single-ok");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("result"), vec![b'x'; 65536]).unwrap();
    let mut counts = Vec::new();
    for algorithm in ["blake3", "sha256"] {
        let before = server.requests.load(Ordering::Relaxed);
        let output = server.cp(
            temp.path(),
            &[
                "--compare",
                algorithm,
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "result",
            ],
        );
        assert!(output.status.success(), "{}", output_text(&output));
        counts.push(server.requests.load(Ordering::Relaxed) - before);
    }
    // The fixture publishes only BLAKE3 metadata. SHA256 comparison must
    // obtain object bytes instead of silently comparing using BLAKE3.
    assert_eq!(counts[1], counts[0] + 1);
}

#[test]
fn s3_dry_run_does_not_validate_expected_hash() {
    let expected = "md5:00000000000000000000000000000000";
    let server = Server::start("upload-default");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("source"), b"payload").unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--dry-run",
            "--mapping",
            &expected_mapping(temp.path(), "source", "object", expected),
            "--to",
            "s3://bucket",
            "--into",
            ".",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        !server.gate.0.load(Ordering::Acquire),
        "dry run uploaded bytes"
    );

    let server = Server::start("single-ok");
    let destination = temp.path().join("result");
    std::fs::write(&destination, vec![b'x'; 65536]).unwrap();
    let remote_time = std::time::UNIX_EPOCH + Duration::from_secs(1700000000);
    std::fs::File::options()
        .write(true)
        .open(&destination)
        .unwrap()
        .set_modified(remote_time)
        .unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--dry-run",
            "-v",
            "--mapping",
            &expected_mapping(temp.path(), "object", "result", expected),
            "--from",
            "s3://bucket",
            "--into",
            ".",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        !output_text(&output).contains("would copy"),
        "dry run compared an expected digest instead of keeping the metadata quick check: {}",
        output_text(&output)
    );
    assert_eq!(std::fs::read(destination).unwrap(), vec![b'x'; 65536]);
}

#[test]
fn s3_review_upload_hash_compares_objects_without_matching_stored_digest() {
    for (fault, algorithm, changed) in [
        ("single-upload-nohash", "blake3", false),
        ("single-upload-otherhash", "sha256", false),
        ("single-upload-nohash", "blake3", true),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::write(&source, vec![if changed { b'y' } else { b'x' }; 65536]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1700000000))
            .unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--if-exists=update",
                "--compare",
                algorithm,
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(
            server.gate.1.load(Ordering::Acquire),
            "{fault}: --compare hash did not compare object contents"
        );
        assert_eq!(
            server.gate.0.load(Ordering::Acquire),
            changed,
            "{fault}: unchanged object was uploaded again"
        );
    }
}

#[test]
fn s3_transfer_timing_excludes_delayed_pruning() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("source")).unwrap();
    std::fs::write(temp.path().join("source/data"), b"payload").unwrap();
    let server = Server::start("prune-timing");
    let output = server.cp(
        temp.path(),
        &[
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "mirror",
            "--prune",
            "--results",
            "results.ndjson",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    let records: Vec<serde_json::Value> =
        std::fs::read_to_string(temp.path().join("results.ndjson"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    let terminal = records.last().unwrap();
    assert_eq!(terminal["status"], "success");
    assert_eq!(terminal["bytes_transferred"], 7);
    assert_eq!(terminal["deletions_completed"], 1);
    let total = terminal["timings"]["total_ms"].as_u64().unwrap();
    let transfer = terminal["timings"]["transfer_ms"].as_u64().unwrap();
    assert!(total >= transfer + 2000, "{terminal}");
    let progress: Vec<_> = records.iter().filter(|r| r["type"] == "progress").collect();
    let (final_progress, live_progress) = progress.split_last().unwrap();
    // Only the final record tells for how long the copy was stalled, also if it was not.
    let mut timings = terminal["timings"].clone();
    let stalled = timings.as_object_mut().unwrap().remove("stalled_ms");
    assert_eq!(stalled, Some(0.into()));
    assert_eq!(final_progress["timings"], timings);
    let during_prune: Vec<_> = live_progress
        .iter()
        .filter(|r| {
            r["files_done"] == 1 && r["timings"]["total_ms"].as_u64().unwrap() + 500 <= total
        })
        .collect();
    assert!(!during_prune.is_empty(), "no live progress during pruning");
    for record in during_prune {
        assert_eq!(record["timings"]["transfer_ms"], transfer, "{record}");
        assert_eq!(
            record["rate_bytes_per_second"], final_progress["rate_bytes_per_second"],
            "{record}"
        );
    }
}

#[test]
fn s3_download_prune_orders_parallel_children_and_preserves_ignored_entries() {
    for pruning in ["--prune", "--prune-before"] {
        let temp = crate::test_support::tempdir().unwrap();
        let destination = temp.path().join("destination");
        for directory in 0..32 {
            let path = destination.join(format!("old/{directory}"));
            std::fs::create_dir_all(&path).unwrap();
            for file in 0..64 {
                std::fs::write(path.join(file.to_string()), b"extra").unwrap();
            }
        }
        std::fs::write(temp.path().join("outside"), b"keep outside").unwrap();
        std::os::unix::fs::symlink(temp.path().join("outside"), destination.join("old/link"))
            .unwrap();
        std::fs::create_dir(destination.join("ignored")).unwrap();
        std::fs::write(destination.join("ignored/keep"), b"keep ignored").unwrap();
        let server = Server::start("prefix-ok");
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://bucket",
                "--srcs-in",
                "data",
                "--into",
                "destination",
                pruning,
                "--ignore",
                "ignored/",
                "--results",
                "results.ndjson",
            ],
        );
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(!destination.join("old").exists());
        assert_eq!(
            std::fs::read(destination.join("file")).unwrap(),
            vec![b'x'; 65536]
        );
        assert_eq!(
            std::fs::read(destination.join("ignored/keep")).unwrap(),
            b"keep ignored"
        );
        assert_eq!(
            std::fs::read(temp.path().join("outside")).unwrap(),
            b"keep outside"
        );
        let records: Vec<serde_json::Value> =
            std::fs::read_to_string(temp.path().join("results.ndjson"))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        assert_eq!(records.last().unwrap()["deletions_completed"], 2082);
        assert_eq!(
            records.iter().filter(|r| r["action"] == "delete").count(),
            2082
        );
    }
}

#[test]
fn s3_prune_reports_delete_failure_and_rejects_outside_listing() {
    for (fault, code, requests, planned) in [
        ("prune-denied", 23, 2, 1),
        ("prune-outside", 23, 1, 0),
        ("prune-invalid", 23, 1, 0),
        ("prune-folder-content", 23, 1, 0),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("empty")).unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--srcs-in",
                "empty",
                "--to",
                "s3://bucket",
                "--into",
                "mirror",
                "--prune",
                "--results",
                "results.ndjson",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), requests);
        let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        let result: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(result["deletions_planned"], planned);
        assert_eq!(result["deletions_completed"], 0);
        if fault == "prune-denied" {
            let records: Vec<serde_json::Value> = records
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let error = records.iter().find(|r| r["type"] == "error").unwrap();
            let failed = records.iter().find(|r| r["action"] == "delete").unwrap();
            for record in [error, failed] {
                assert_eq!(record["class"], "io");
                assert_eq!(record["os_kind"], "permission_denied");
            }
            assert_eq!(failed["disposition"], "failed");
            assert_eq!(failed["retryable"], "no");
            assert_eq!(failed["dst"]["value"], "mirror/extra");
        }
    }
}

#[test]
fn s3_preview_names_blocked_keys_without_sending_delete() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("empty")).unwrap();
    let server = Server::start("prune-denied");
    let output = server.cp(
        temp.path(),
        &[
            "--srcs-in",
            "empty",
            "--to",
            "s3://bucket",
            "--into",
            "mirror",
            "--prune",
            "--max-delete",
            "0",
            "-nq",
            "--results-fd",
            "1",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(25),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    let records: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records[0]["prune_before"], false);
    assert_eq!(records[0]["max_delete"], 0);
    let blocked: Vec<_> = records
        .iter()
        .filter(|r| r["type"] == "blocked_deletion")
        .collect();
    assert_eq!(blocked.len(), 1);
    assert!(blocked[0]["dst"]["value"]
        .as_str()
        .unwrap()
        .starts_with("mirror/"));
    assert_eq!(blocked[0]["class"], "safety_limit");
    assert!(!records.iter().any(|r| r["action"] == "delete"));
    assert_eq!(records.last().unwrap()["deletions_blocked"], 1);
}

#[test]
fn s3_prune_limit_refuses_without_sending_delete() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("empty")).unwrap();
    let server = Server::start("prune-denied");
    let output = server.cp(
        temp.path(),
        &[
            "--srcs-in",
            "empty",
            "--to",
            "s3://bucket",
            "--into",
            "mirror",
            "--prune",
            "--max-delete",
            "0",
            "--results",
            "results.ndjson",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(25),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
    let result: serde_json::Value = serde_json::from_str(records.lines().last().unwrap()).unwrap();
    assert_eq!(result["status"], "refused");
    assert_eq!(result["errors"], 0);
    assert_eq!(result["deletions_planned"], 1);
    assert_eq!(result["deletions_blocked"], 1);
    assert_eq!(result["deletions_completed"], 0);
    let blocked = records
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|r| r["action"] == "delete")
        .unwrap();
    assert_eq!(blocked["disposition"], "blocked");
    assert_eq!(blocked["class"], "safety_limit");
    assert_eq!(blocked["retryable"], "no");
    assert!(blocked["message"]
        .as_str()
        .unwrap()
        .contains("--max-delete 0"));
}

#[test]
fn s3_prune_batches_account_for_every_key_and_continue_after_errors() {
    for (fault, code, planned, completed, requests) in [
        ("prune-batch", 0, 1001, 1001, 4),
        ("prune-concurrent", 0, 1001, 1001, 4),
        ("prune-mixed", 23, 2, 1, 2),
        ("prune-request-failure", 23, 1001, 1, 4),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("empty")).unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--srcs-in",
                "empty",
                "--to",
                "s3://bucket",
                "--into",
                "mirror",
                "--prune",
                "--results",
                "results.ndjson",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // A listing that goes on also looks a few keys ahead.
        let ahead = if planned > 1000 { 8 } else { 0 };
        let sent = server.requests.load(Ordering::Relaxed);
        assert!((requests..=requests + ahead).contains(&sent), "{sent}");
        let text = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(records.last().unwrap()["deletions_planned"], planned);
        assert_eq!(records.last().unwrap()["deletions_completed"], completed);
        assert_eq!(
            records.iter().filter(|r| r["action"] == "delete").count(),
            planned as usize
        );
    }
}

#[test]
fn s3_prune_can_ignore_unrepresentable_destination_keys() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("empty")).unwrap();
    let server = Server::start("prune-invalid");
    let output = server.cp(
        temp.path(),
        &[
            "--srcs-in",
            "empty",
            "--to",
            "s3://bucket",
            "--into",
            "mirror",
            "--prune",
            "--ignore",
            "bad/",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    let output = server.cp(
        temp.path(),
        &[
            "--srcs-in",
            "empty",
            "--to",
            "s3://bucket",
            "--into",
            "mirror",
            "--prune",
            "--delete-excluded",
        ],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unexpected argument '--delete-excluded'")
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn s3_unchanged_upload_does_not_read_body_unless_content_check_requested() {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("source");
    std::fs::write(&path, vec![b'x'; 65536]).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1700000000))
        .unwrap();
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0);
    let mut watch = unsafe { std::fs::File::from_raw_fd(fd) };
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert!(
        unsafe { libc::inotify_add_watch(watch.as_raw_fd(), name.as_ptr(), libc::IN_ACCESS) } >= 0
    );
    for flag in [None, Some("--compare=hash")] {
        let server = Server::start("single-upload-nohash");
        let mut args = vec!["source", "--to", "s3://bucket", "--as", "object"];
        if let Some(flag) = flag {
            args.push(flag);
        }
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(
            !server.gate.0.load(Ordering::Acquire),
            "unchanged body uploaded"
        );
        let mut events = [0; 4096];
        match flag {
            None => assert_eq!(
                watch.read(&mut events).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            ),
            Some(_) => assert!(
                watch.read(&mut events).unwrap() > 0,
                "checksum did not read source"
            ),
        }
    }
}

#[test]
fn s3_head_failure_reports_http_status_without_a_response_body() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("source"), b"source").unwrap();
    let server = Server::start("head-denied");
    let output = server.cp(
        temp.path(),
        &["source", "--to", "s3://bucket", "--as", "object"],
    );
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("S3 HEAD failed (HTTP 403)"),
        "{}",
        output_text(&output)
    );
}

#[test]
fn s3_mapping_get_failures_have_matching_retry_details() {
    for (fault, class, os, retry, count) in [
        ("single-get-throttle-once", "transport", None, "yes", 1),
        ("single-get-timeout", "transport", None, "yes", 2),
        ("single-get-missing", "io", Some("not_found"), "unknown", 2),
        ("single-get-conflict", "conflict", None, "unknown", 2),
        (
            "single-get-denied",
            "io",
            Some("permission_denied"),
            "no",
            2,
        ),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let mapping = ["first", "second"]
            .map(|name| {
                let path = serde_json::json!({"encoding": "utf-8", "value": name});
                serde_json::json!({"src": path, "dst": path}).to_string()
            })
            .join("\n");
        std::fs::write(temp.path().join("mapping"), mapping).unwrap();
        let output = server
            .command_with_retries(temp.path(), 0)
            .args([
                "--s3-endpoint",
                &server.address,
                "--mapping",
                "mapping",
                "--from",
                "s3://bucket",
                "--into",
                ".",
                "--results",
                "results.jsonl",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        let records = parsed_results(temp.path());
        let last = records.last().unwrap();
        assert_eq!(last["errors"], count, "{records:?}");
        assert_eq!(last["files_transferred"], 2 - count);
        let error = records.iter().find(|r| r["type"] == "error").unwrap();
        let failure = records
            .iter()
            .find(|r| r["disposition"] == "failed")
            .unwrap();
        assert_eq!(error["class"], class, "{records:?}");
        assert_eq!(failure["class"], error["class"]);
        assert_eq!(failure["os_kind"], error["os_kind"]);
        assert_eq!(failure["os_kind"].as_str(), os);
        assert_eq!(failure["retryable"], retry);
        assert_eq!(failure["src"], failure["dst"]);
    }
}

#[test]
fn interrupted_and_changed_s3_downloads_allow_a_fresh_attempt() {
    for (fault, retry) in [
        ("single-truncated", "yes"),
        ("etag", "unknown"),
        ("later-etag", "unknown"),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server
            .command_with_retries(temp.path(), 0)
            .args([
                "--s3-endpoint",
                &server.address,
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
                "--results",
                "results.jsonl",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(23),
            "{fault}: {}",
            output_text(&output)
        );
        let records = parsed_results(temp.path());
        let failed = records
            .iter()
            .find(|r| r["disposition"] == "failed")
            .unwrap();
        assert_eq!(failed["class"], "transport", "{fault}: {records:?}");
        assert_eq!(failed["retryable"], retry, "{fault}: {records:?}");
        assert_eq!(failed["os_kind"], serde_json::Value::Null);
        assert!(!temp.path().join("download").exists());
    }
}

/// Nothing but a fault of the service can bring other bytes of the same object. The user
/// is asked to tell of it, once, with the numbers and without a name. It may bring fewer.
#[test]
fn a_service_that_sends_other_bytes_is_told_of() {
    for fault in ["other-range", "part-of-range"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server
            .command_with_retries(temp.path(), 0)
            .args(["--s3-endpoint", &server.address, "--from", "s3://bucket"])
            .args(["data", "--as", "download"])
            .capture_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert!(!temp.path().join("download").exists());
        let said = String::from_utf8_lossy(&output.stderr);
        let links: Vec<_> = said
            .split_whitespace()
            .filter(|word| word.starts_with("https://report.syq.christmas/"))
            .collect();
        if fault == "part-of-range" {
            assert!(links.is_empty(), "{said}");
            continue;
        }
        let [link] = links[..] else {
            panic!("{said}");
        };
        assert!(link.contains("#event=s3-wrong-range&at=src/s3/"), "{link}");
        let number = |name: &str| -> u64 {
            let (_, value) = link.split_once(&format!("&{name}=")).expect(link);
            value.split('&').next().unwrap().parse().expect(link)
        };
        assert_eq!(number("got-from") + 1, number("asked-from"), "{link}");
        assert_eq!(number("got-to") + 1, number("asked-to"), "{link}");
        assert!(link.contains("&service=other&"), "{link}");
        assert!(!link.contains("bucket") && !link.contains("data"), "{link}");
    }
}

#[test]
fn s3_get_throttling_without_a_body_is_retried() {
    for (retries, expected_exit, requests) in [(2, 0, 3), (0, 23, 2)] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("single-get-throttle-once");
        let output = server
            .command_with_retries(temp.path(), retries)
            .args([
                "--s3-endpoint",
                &server.address,
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "result",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "retries {retries}: {}",
            output_text(&output)
        );
        // One HEAD, then the throttled GET and its retry.
        assert_eq!(server.requests.load(Ordering::Relaxed), requests);
        assert_eq!(
            temp.path().join("result").exists(),
            expected_exit == 0,
            "retries {retries}"
        );
    }
}

#[test]
fn s3_download_retries_share_one_budget_across_statuses_and_error_codes() {
    for fault in [
        "single-get-throttle-always",
        "single-get-transient-always",
        "single-get-timeout-code-always",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        // An existing, different file takes the HEAD-then-download-loop path;
        // a fresh file would fetch its metadata with an SDK-only initial GET.
        std::fs::write(temp.path().join("result"), b"stale").unwrap();
        let server = Server::start(fault);
        let output = server
            .command_with_retries(temp.path(), 1)
            .args([
                "--s3-endpoint",
                &server.address,
                "--if-exists=update",
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "result",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(23),
            "{fault}: {}",
            output_text(&output)
        );
        // Reuse the discovery HEAD to compare the existing file, then issue
        // the GET and exactly one retry from the download loop. The SDK must
        // not retry inside it (five requests when it does).
        assert_eq!(server.requests.load(Ordering::Relaxed), 3, "{fault}");
        assert_eq!(
            std::fs::read(temp.path().join("result")).unwrap(),
            b"stale",
            "{fault}"
        );
    }
}

#[test]
fn s3_upload_retries_share_one_budget_for_throttling_and_transient_errors() {
    for fault in ["upload-throttle-always", "upload-transient-always"] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("source"), b"small body").unwrap();
        let server = Server::start(fault);
        let output = server
            .command_with_retries(temp.path(), 1)
            .args([
                "--s3-endpoint",
                &server.address,
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(23),
            "{fault}: {}",
            output_text(&output)
        );
        // One HEAD, then the PUT and exactly one retry: the in-memory body
        // must not also be retried inside the SDK.
        assert_eq!(server.requests.load(Ordering::Relaxed), 3, "{fault}");
    }
}

#[test]
fn s3_upload_retries_request_timeout_error_codes_within_the_budget() {
    for (retries, expected_exit, requests) in [(1, 0, 3), (0, 23, 2)] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("source"), b"small body").unwrap();
        let server = Server::start("upload-timeout-code-once");
        let output = server
            .command_with_retries(temp.path(), retries)
            .args([
                "--s3-endpoint",
                &server.address,
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "retries {retries}: {}",
            output_text(&output)
        );
        // One HEAD, the PUT answered with HTTP 400 RequestTimeout, and one retry.
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            requests,
            "retries {retries}"
        );
    }
}

#[test]
fn s3_upload_retries_corrupted_data_with_a_warning_within_the_budget() {
    for (retries, expected_exit, requests) in [(1, 0, 3), (0, 23, 2)] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("source"), b"small body").unwrap();
        let server = Server::start("upload-corrupt-once");
        let output = server
            .command_with_retries(temp.path(), retries)
            .args(["--s3-endpoint", &server.address])
            .args(["source", "--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "retries {retries}: {}",
            output_text(&output)
        );
        // One HEAD, the PUT answered with BadDigest, and at most one resend.
        assert_eq!(server.requests.load(Ordering::Relaxed), requests);
        assert_eq!(
            String::from_utf8_lossy(&output.stderr)
                .contains("syq: warning: object: the destination received corrupted data (BadDigest); retrying"),
            retries > 0,
            "{}",
            output_text(&output)
        );
    }
}

/// Every range of an object that the service cannot read fails. By itself that
/// is no outage: the objects after it are still copied.
#[test]
fn one_object_that_cannot_be_read_does_not_stop_the_others() {
    let server = Server::start("unreadable-object");
    let temp = crate::test_support::tempdir().unwrap();
    let names = ["good0", "good1", "good2"];
    let output = server
        .command_with_eight_parts_at_once(temp.path())
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-objects=1"])
        .args(["--performance-tuning", "s3-requests=64"])
        .args(["--from", "s3://bucket", "bad"])
        .args(names)
        .args(["--into", "copies"])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    for name in names {
        let copy = temp.path().join("copies").join(name);
        assert_eq!(std::fs::read(copy).unwrap(), b"good");
    }
    // Its eight ranges in flight fail; the five others send nothing.
    assert_eq!(server.probes.load(Ordering::Relaxed), 8);
}

/// Upload PUTs and download GETs are retried by syq; the HEADs that start
/// server-side copies by the SDK, including with SDK retries disabled. A
/// service-side timeout counts like a 503. Either way, eight requests in a
/// row that exhaust their retries without an answer stop the copy before the
/// remaining objects are tried, and each request counts once however many
/// attempts it made.
fn assert_copy_stops_after_repeated_failures(fault: &'static str, retries: u32) {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("source")).unwrap();
    for n in 0..40 {
        std::fs::write(temp.path().join("source").join(format!("f{n}")), b"x").unwrap();
    }
    let server = Server::start(fault);
    let mut command = server.command_with_retries(temp.path(), retries);
    command
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-objects=1"]);
    let output = match fault {
        "unavailable-copy" => command.args([
            "--from",
            "s3://source",
            "--srcs-in",
            "data",
            "--to",
            "s3://bucket",
            "--into",
            "prefix",
        ]),
        "timeout-get" => command.args([
            "--from",
            "s3://bucket",
            "--srcs-in",
            "data",
            "--into",
            "copy",
        ]),
        _ => command.args([
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "prefix",
        ]),
    }
    .capture_output()
    .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{fault}: {}",
        output_text(&output)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("8 S3 requests in a row failed after all their retries"),
        "{fault}: {}",
        output_text(&output)
    );
    // One object at a time: the copy stops at the eighth failed request,
    // give or take the next object already started.
    let failing = server.probes.load(Ordering::Relaxed) as u32;
    let per_request = retries + 1;
    assert!(
        (8 * per_request..=9 * per_request).contains(&failing),
        "{fault} with {retries} retries: {failing} failing attempts"
    );
}

#[test]
fn copies_stop_when_requests_keep_failing_after_their_retries_unavailable_put() {
    assert_copy_stops_after_repeated_failures("unavailable-put", 1);
}

#[test]
fn copies_stop_when_requests_keep_failing_after_their_retries_unavailable_copy() {
    assert_copy_stops_after_repeated_failures("unavailable-copy", 1);
}

#[test]
fn copies_stop_when_requests_keep_failing_after_their_retries_unavailable_copy_no_retries() {
    assert_copy_stops_after_repeated_failures("unavailable-copy", 0);
}

#[test]
fn copies_stop_when_requests_keep_failing_after_their_retries_timeout_get() {
    assert_copy_stops_after_repeated_failures("timeout-get", 1);
}

#[test]
fn copies_stop_when_requests_keep_failing_after_their_retries_concurrent_objects() {
    // Objects still in flight when the copy stops share its one message.
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("source")).unwrap();
    for n in 0..40 {
        std::fs::write(temp.path().join("source").join(format!("f{n}")), b"x").unwrap();
    }
    let server = Server::start("unavailable-put");
    let output = server
        .command_with_retries(temp.path(), 2)
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-objects=16"])
        .args([
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "prefix",
        ])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("cancelled"), "{}", output_text(&output));
}

#[test]
fn s3_head_throttling_uses_the_retry_budget_and_keeps_permanent_errors_final() {
    for (fault, retries, expected_exit, requests) in [
        ("single-throttle-once", 2, 0, 2),
        ("single-transient-once", 2, 0, 2),
        ("single-throttle-once", 0, 23, 1),
        ("single-throttle-always", 2, 23, 3),
        // Both the checksum-mode probe and its plain HEAD fallback are denied.
        ("head-denied", 2, 23, 2),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::write(&path, vec![b'x'; 65536]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1700000000))
            .unwrap();
        let server = Server::start(fault);
        let output = server
            .command_with_retries(temp.path(), retries)
            .args([
                "--s3-endpoint",
                &server.address,
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{fault}: {}",
            output_text(&output)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{fault}");
    }
}

#[test]
fn s3_remove_versions_validates_listing_before_deleting_and_reports_failures() {
    for (fault, exit, requests) in [
        ("remove-outside", 1, 1),
        ("remove-no-id", 1, 1),
        ("remove-no-cursor", 1, 1),
        ("remove-unexpected-key-marker", 1, 1),
        ("remove-unexpected-version-marker", 1, 1),
        ("remove-undecided", 1, 1),
        ("remove-denied", 23, 3),
        ("remove-ok", 0, 4),
        ("remove-null", 0, 4),
        ("remove-null-marker-created", 23, 3),
        ("remove-null-marker-ambiguous", 23, 3),
        ("remove-marker-created", 23, 3),
        ("remove-mixed", 23, 3),
        ("remove-omitted", 23, 3),
        ("remove-refused-batches", 23, 4),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server
            .command_for(temp.path(), "rm")
            .args([
                "--s3-endpoint",
                &server.address,
                "--on",
                "s3://bucket",
                "--src-dir",
                "tree",
                "--s3-all-versions",
                "--results",
                "results.ndjson",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{fault}");
        if fault == "remove-undecided" {
            let text = output_text(&output);
            assert!(
                text.contains("nothing was deleted: incomplete S3 version listing"),
                "{text}"
            );
        }
        if fault == "remove-outside" {
            assert!(output_text(&output).contains("Removed 0 entries, 0 paths missing, 1 error\n"));
        }
        if fault == "remove-mixed" {
            assert!(output_text(&output).contains("Removed 1 entry, 0 paths missing, 2 errors\n"));
        }
        let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schemas/automation.schema.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for line in records.lines() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(validator.is_valid(&value), "{value}");
            if fault == "remove-denied"
                && value["type"] == "removal_result"
                && value["s3_delete_marker"] == false
            {
                assert_eq!(value["class"], "io");
                assert_eq!(value["os_kind"], "permission_denied");
                assert_eq!(value["retryable"], "no");
            }
        }
        let outcomes: Vec<serde_json::Value> = records
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|r: &serde_json::Value| r["type"] == "removal_result")
            .collect();
        if exit == 23 || exit == 0 {
            assert_eq!(outcomes.len(), 3);
        }
        if exit == 23 {
            let marker = outcomes
                .iter()
                .find(|r| r["s3_delete_marker"] == true)
                .unwrap();
            assert_eq!(marker["attempts"], 0);
            assert_eq!(marker["retryable"], "unknown");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("S3 removal preserved 1 delete marker because"));
            assert!(!stderr.contains("delete marker preserved because"));
            assert_eq!(marker["disposition"], "failed");
            assert!(marker["message"].as_str().unwrap().contains("preserved"));
        }
        let result: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(
            result["entries_removed"],
            match fault {
                "remove-ok" | "remove-null" => 3,
                "remove-mixed"
                | "remove-omitted"
                | "remove-refused-batches"
                | "remove-null-marker-created"
                | "remove-null-marker-ambiguous"
                | "remove-marker-created" => 1,
                _ => 0,
            }
        );
        assert_eq!(
            result["entries_failed"],
            match fault {
                "remove-denied" => 3,
                "remove-mixed"
                | "remove-omitted"
                | "remove-refused-batches"
                | "remove-null-marker-created"
                | "remove-null-marker-ambiguous"
                | "remove-marker-created" => 2,
                _ => 0,
            }
        );
    }
}

#[test]
fn s3_remove_dry_run_and_usage_errors_do_not_delete() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-ok");
    let output = server
        .command_for(temp.path(), "rm")
        .args([
            "--s3-endpoint",
            &server.address,
            "--on",
            "s3://bucket",
            "--src-dir",
            "tree",
            "--s3-all-versions",
            "--dry-run",
            "-v",
        ])
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    for options in [
        vec![
            "--on",
            "s3://bucket",
            "--s3-all-versions",
            "--s3-version-id",
            "v",
            "key",
        ],
        vec![
            "--on",
            "s3://bucket",
            "--s3-version-id",
            "v",
            "--src-dir",
            "tree",
        ],
        vec!["--s3-all-versions", "local"],
        vec!["--on", "s3://bucket", "--s3-version-id", "v", "a", "b"],
        vec!["--on", "s3://bucket", "--pscope", "/missing", "key"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .arg("rm")
            .args(options)
            .capture_output()
            .unwrap();
        assert!(!output.status.success());
    }
}

#[test]
fn s3_remove_retries_bodyless_head_throttling_without_decoding_copy_metadata() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-head-throttle");
    let output = server
        .command_for(temp.path(), "rm")
        .args(["--s3-endpoint", &server.address])
        .args(["--on", "s3://bucket", "key", "--dry-run"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
}

/// Lookups side by side heed a service that refuses them, as copies do.
#[test]
fn s3_remove_lookups_slow_down_when_the_service_refuses_them() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-head-limit");
    let output = server
        .command_for(temp.path(), "rm")
        .args(["--s3-endpoint", &server.address])
        .args(["--on", "s3://bucket", "--dry-run"])
        .args((0..100).map(|i| format!("k{i:02}")))
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("100 entries"), "{text}");
    let report = text
        .lines()
        .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
        .unwrap();
    let report: serde_json::Value = serde_json::from_str(report).unwrap();
    let slowed =
        report["events"].as_array().unwrap().iter().any(|event| {
            event["phase"] == "request_pressure" && event["limit"].as_u64().unwrap() < 32
        });
    assert!(slowed, "{report}");
}

/// Keys are looked up side by side, and one that fails late is still the
/// error if it comes first on the command line, even once so many others
/// have failed that a copy would stop.
#[test]
fn s3_remove_reports_the_first_selector_that_fails_and_deletes_nothing() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-late-refusal");
    let output = server
        .command_for(temp.path(), "rm")
        .args(["--s3-endpoint", &server.address, "--s3-retries", "0"])
        .args(["--on", "s3://bucket", "--results", "results.ndjson"])
        .args((0..40).map(|i| format!("k{i:02}")))
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(text.contains("resolve S3 removal key"), "{text}");
    assert!(text.contains("403") && !text.contains("503"), "{text}");
    assert!(server.requests.load(Ordering::SeqCst) >= 20);
    let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
    assert!(!records.contains("selection_result"), "{records}");
    assert!(!records.contains("removal_result"), "{records}");
}

#[test]
fn s3_listing_costs_are_bounded_without_changing_selection() {
    for (fault, rules, expected_requests) in [
        ("listing-adaptive", vec!["--ignore", "archive/"], 4),
        ("listing-all-ignored", vec!["--ignore", "archive/"], 3),
        ("listing-flat", vec!["--ignore", "*.tmp"], 3),
        ("listing-wide", vec!["--ignore", "archive/"], 4),
        ("listing-nested", vec!["--ignore", "archive/"], 4),
        ("listing-deep", vec!["--ignore", "archive/"], 3),
        ("listing-nested-wide", vec!["--ignore", "archive/"], 5),
        (
            "listing-mixed",
            vec!["--ignore", "archive/", "--ignore", "*.tmp"],
            3,
        ),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let mut args = vec![
            "--from",
            "s3://bucket",
            "--srcs-in",
            "data",
            "--into",
            "out",
            "--dry-run",
            "--results",
            "results.jsonl",
        ];
        args.extend(rules);
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            expected_requests,
            "{fault}"
        );
        validate_results(temp.path());
        let records: Vec<serde_json::Value> =
            std::fs::read_to_string(temp.path().join("results.jsonl"))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        let terminal = records
            .iter()
            .find(|record| record["type"] == "result")
            .unwrap();
        assert_eq!(
            terminal["files_transferred"],
            if fault == "listing-adaptive" { 1 } else { 0 },
            "{records:?}"
        );
        assert_eq!(
            terminal["files_excluded"],
            if fault == "listing-mixed" {
                3
            } else if fault == "listing-flat" {
                2
            } else {
                1
            }
        );
        if fault == "listing-adaptive" {
            let trace = records
                .iter()
                .find(|record| record["type"] == "trace")
                .unwrap();
            assert_eq!(trace["dst"]["value"], "out/file");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn s3_upload_destination_discovery_is_bounded() {
    for (fault, placement, success, expected_requests) in [
        ("listing-exists", "--into-new", false, 2),
        // One page shows `one` absent and ends before the other keys. Too
        // few remain to be worth another page, so each gets a HEAD.
        ("listing-budget", "--into", true, 2),
        ("listing-budget-many", "--into", true, 3),
        // Only the listed key gets a HEAD.
        ("listing-present", "--into", true, 2),
        ("listing-complete", "--into", true, 1),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("one"), b"one").unwrap();
        std::fs::write(temp.path().join("two"), b"two").unwrap();
        let mut args = vec![
            "one",
            "two",
            "--to",
            "s3://bucket",
            placement,
            "data",
            "--dry-run",
        ];
        if fault == "listing-budget-many" {
            std::fs::write(temp.path().join("three"), b"three").unwrap();
            args.insert(0, "three");
        }
        let output = server.cp_in_byte_order(temp.path(), &args);
        assert_eq!(
            output.status.success(),
            success,
            "{fault}: {}",
            output_text(&output)
        );
        let requests = server.requests.load(Ordering::Relaxed);
        if fault == "listing-exists" {
            // The listing proves the directory exists. Its answer can cancel
            // the concurrent HEAD before the server sees that request.
            let text = output_text(&output);
            assert!(text.contains("existence condition failed"), "{text}");
            assert!(
                (1..=expected_requests).contains(&requests),
                "{fault}: {requests}"
            );
        } else {
            assert_eq!(requests, expected_requests, "{fault}");
        }
    }
}

#[test]
fn s3_ignore_anchoring_restarts_at_each_selected_source() {
    for (fault, sources, rule, success, excluded, transferred, requests) in [
        (
            "listing-ignored-root",
            vec!["--srcs-in", "data", "--srcs-in", "data"],
            "/archive/",
            true,
            2,
            0,
            4,
        ),
        (
            "listing-exact",
            vec!["data/archive/a", "data/archive/b"],
            "archive/",
            true,
            0,
            2,
            2,
        ),
        (
            "listing-exact",
            vec!["data/archive/a", "data/archive/b"],
            "/a",
            true,
            1,
            1,
            2,
        ),
        (
            "listing-exact",
            vec!["data/archive/a", "data/archive/b"],
            "*",
            true,
            2,
            0,
            2,
        ),
        (
            "listing-empty",
            vec!["--srcs-in", "data"],
            "data/",
            false,
            0,
            0,
            2,
        ),
        (
            "listing-ignored-root",
            vec!["--srcs-in", "data"],
            "data/",
            true,
            0,
            1,
            3, // selector HEAD, LIST, and the included object's HEAD
        ),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let mut args = vec![
            "--from",
            "s3://bucket",
            "--ignore",
            rule,
            "--dry-run",
            "--results",
            "results.jsonl",
        ];
        args.extend(sources);
        args.extend(["--into", "out"]);
        let output = server.cp(temp.path(), &args);
        assert_eq!(
            output.status.success(),
            success,
            "{fault}: {}",
            output_text(&output)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{fault}");
        let records = std::fs::read_to_string(temp.path().join("results.jsonl")).unwrap();
        let terminal: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(terminal["files_excluded"], excluded, "{fault}: {terminal}");
        assert_eq!(
            terminal["files_transferred"], transferred,
            "{fault}: {terminal}"
        );
    }
}

#[test]
fn s3_remove_prefix_existence_is_bounded_and_usage_mentions_removal() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-prefix-check");
    let output = server
        .command_for(temp.path(), "rm")
        .args([
            "--s3-endpoint",
            &server.address,
            "--on",
            "s3://bucket",
            "--src-non-dir",
            "tree",
        ])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("non-directory selector names a prefix"));
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    for (args, message) in [
        (
            vec!["--s3-region", "us-east-1", "key"],
            "S3 options require --on s3://BUCKET",
        ),
        (
            vec!["--on", "s3://bucket", "--pscope", "/missing", "key"],
            "not supported for S3 removal",
        ),
        (
            vec!["--on", "s3://bucket", "--follow-src", "key"],
            "--follow-src is not supported for S3 removal",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .arg("rm")
            .args(args)
            .capture_output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            output_text(&output).contains(message),
            "{}",
            output_text(&output)
        );
    }
}

#[test]
fn s3_remove_follow_still_allows_local_results_symlinks() {
    let temp = crate::test_support::tempdir().unwrap();
    let results = temp.path().join("results");
    std::os::unix::fs::symlink("actual-results", &results).unwrap();
    let server = Server::start("remove-head-throttle");
    let output = server
        .command_for(temp.path(), "rm")
        .args([
            "--s3-endpoint",
            &server.address,
            "--on",
            "s3://bucket",
            "key",
            "--dry-run",
            "--follow",
            "--results",
        ])
        .arg(&results)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(std::fs::symlink_metadata(&results)
        .unwrap()
        .file_type()
        .is_symlink());
    let records = std::fs::read_to_string(temp.path().join("actual-results")).unwrap();
    assert!(records.contains("removal_trace"));
}

#[test]
fn s3_remove_exact_history_and_tree_are_selected_explicitly() {
    for (selector, expected) in [
        (vec!["ghost"], vec!["old", "hidden"]),
        (vec!["--src-dir", "ghost"], vec!["child"]),
        (vec!["--srcs-in", "ghost"], vec!["child"]),
        (vec!["--src-non-dir", "ghost"], vec!["old", "hidden"]),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("remove-ghost");
        let output = server
            .command_for(temp.path(), "rm")
            .args([
                "--s3-endpoint",
                &server.address,
                "--on",
                "s3://bucket",
                "--s3-all-versions",
                "--dry-run",
                "--results",
                "results.ndjson",
            ])
            .args(selector)
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        let versions: Vec<String> = records
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|r| r["type"] == "removal_trace")
            .map(|r| r["s3_version_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(versions, expected);
        assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn s3_remove_exact_versions_stops_before_unrelated_prefixes() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-exact-bounded");
    let output = server
        .command_for(temp.path(), "rm")
        .args([
            "--s3-endpoint",
            &server.address,
            "--on",
            "s3://bucket",
            "--src-non-dir",
            "ghost",
            "--s3-all-versions",
            "--dry-run",
            "-v",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(output_text(&output).contains("old"));
    assert!(output_text(&output).contains("hidden"));
    assert!(output_text(&output).contains("2 entries"));
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
}

#[test]
fn s3_remove_batches_are_concurrent_and_preserve_markers_after_late_failure() {
    for (fault, exit, requests, removed, failed) in [
        ("remove-bulk", 0, 5, 1002, 0),
        ("remove-bulk-failure", 23, 4, 1, 1001),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server
            .command_for(temp.path(), "rm")
            .args([
                "--s3-endpoint",
                &server.address,
                "--on",
                "s3://bucket",
                "--src-dir",
                "tree",
                "--s3-all-versions",
                "--results",
                "results.ndjson",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{}", output_text(&output));
        assert_eq!(server.requests.load(Ordering::Relaxed), requests);
        let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        let records: Vec<serde_json::Value> = records
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let summary = records.last().unwrap();
        assert_eq!(summary["entries_removed"], removed);
        assert_eq!(summary["entries_failed"], failed);
        let outcomes: Vec<_> = records
            .iter()
            .filter(|r| r["type"] == "removal_result")
            .collect();
        assert_eq!(outcomes.len(), 1002);
        let ids: std::collections::HashSet<_> = outcomes
            .iter()
            .map(|r| r["s3_version_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 1002);
        let marker = outcomes
            .iter()
            .find(|r| r["s3_delete_marker"] == true)
            .unwrap();
        if failed != 0 {
            assert_eq!(marker["attempts"], 0);
            assert_eq!(marker["retryable"], "unknown");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("S3 removal preserved 1 delete marker because"));
            assert!(!stderr.contains("delete marker preserved because"));
        }
    }
}

#[test]
fn s3_remove_interrupt_cancels_stalled_planning_without_deleting() {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("remove-planning-interrupt");
        let mut child = server
            .command_for(temp.path(), "rm")
            .args([
                "--s3-endpoint",
                &server.address,
                "--on",
                "s3://bucket",
                "--src-dir",
                "tree",
                "--s3-all-versions",
                "--results",
                "results.ndjson",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn_guarded()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !server.gate.0.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            assert!(
                child.try_wait().unwrap().is_none(),
                "rm exited before listing"
            );
            thread::sleep(Duration::from_millis(5));
        }
        if !server.gate.0.load(Ordering::SeqCst) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("planning request was not received before deadline");
        }
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            thread::sleep(Duration::from_millis(5));
        };
        server.gate.1.store(true, Ordering::SeqCst);
        if status.is_none() {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert_eq!(
            status
                .expect("rm waited for read-only planning after interruption")
                .code(),
            Some(1)
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);
        let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        let records: Vec<serde_json::Value> = records
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(!records.iter().any(|r| r["type"] == "removal_result"));
        assert_eq!(records.last().unwrap()["entries_removed"], 0);
        assert_eq!(records.last().unwrap()["exit_code"], 1);
    }
}

#[test]
fn s3_remove_interrupt_drains_in_flight_results_before_exiting() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("remove-bulk-interrupt");
    let mut child = server
        .command_for(temp.path(), "rm")
        .args([
            "--s3-endpoint",
            &server.address,
            "--on",
            "s3://bucket",
            "--src-dir",
            "tree",
            "--s3-all-versions",
            "--results",
            "results.ndjson",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn_guarded()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while server.requests.load(Ordering::SeqCst) < 4 && std::time::Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "rm exited before sending batches"
        );
        thread::sleep(Duration::from_millis(5));
    }
    if server.requests.load(Ordering::SeqCst) < 4 {
        child.kill().unwrap();
        child.wait().unwrap();
        panic!(
            "timed out waiting for removal requests: {}",
            server.requests.load(Ordering::SeqCst)
        );
    }
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    thread::sleep(Duration::from_millis(100));
    let premature = child.try_wait().unwrap();
    server.gate.1.store(true, Ordering::SeqCst);
    let status = child.wait().unwrap();
    assert!(premature.is_none(), "rm discarded its in-flight requests");
    assert_eq!(status.code(), Some(1));
    assert_eq!(server.requests.load(Ordering::SeqCst), 4);
    let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
    let records: Vec<serde_json::Value> = records
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        records
            .iter()
            .filter(|r| r["type"] == "removal_result")
            .count(),
        1001
    );
    assert_eq!(records.last().unwrap()["entries_removed"], 1001);
}

// Keep real HTTP pagination and production interceptor wiring covered here.
// Timing policy is tested separately with a virtual clock.
fn serve_latency_pages(socket: &mut TcpStream, first: &str) {
    let target = first.split_whitespace().nth(1).unwrap();
    if first.starts_with("HEAD ") {
        reply(socket, 404, &[], b"", true);
        return;
    }
    if target.contains("list-type=2") {
        let page = target
            .split(['?', '&'])
            .find_map(|field| field.strip_prefix("continuation-token=page"))
            .map_or(0, |page| page.parse::<usize>().unwrap());
        let next = if page < 7 {
            format!(
                "<IsTruncated>true</IsTruncated><NextContinuationToken>page{}</NextContinuationToken>",
                page + 1
            )
        } else {
            "<IsTruncated>false</IsTruncated>".into()
        };
        let xml = format!(
            "<ListBucketResult>{next}<Contents><Key>data/{page:05}</Key><Size>4</Size></Contents></ListBucketResult>"
        );
        reply(socket, 200, &[], xml.as_bytes(), false);
        return;
    }
    let fields = vec![
        ("ETag".into(), "\"fixture-v1\"".into()),
        (
            "Last-Modified".into(),
            "Tue, 14 Nov 2023 22:13:20 GMT".into(),
        ),
    ];
    reply(socket, 200, &fields, b"data", false);
}

/// A destination of 3,000 keys, `data/f0000` to `data/f2999`, listed in key
/// order a thousand at a time. `probes` counts the LIST requests; with
/// `fail`, the third is refused.
fn serve_upload_pages(socket: &mut TcpStream, first: &str, probes: &AtomicUsize, fail: bool) {
    if first.starts_with("HEAD ") {
        reply(socket, 404, &[], b"", true);
        return;
    }
    let target = first.split_whitespace().nth(1).unwrap();
    let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert!(first.starts_with("GET ") && query.contains_key("list-type"));
    assert_eq!(query["prefix"], "data/");
    if probes.fetch_add(1, Ordering::Relaxed) == 2 && fail {
        reply(
            socket,
            500,
            &[],
            b"<Error><Code>InternalError</Code></Error>",
            false,
        );
        return;
    }
    if query.get("max-keys").map(|n| n.as_ref()) == Some("2") {
        // The one request a copy sends when it will not rely on a listing.
        reply(
            socket,
            200,
            &[],
            b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>data/f0000</NextContinuationToken><Contents><Key>data/f0000</Key><Size>1</Size></Contents></ListBucketResult>",
            false,
        );
        return;
    }
    let after = match query.get("continuation-token") {
        Some(token) => token.to_string(),
        None => {
            // Only the first request starts a listing, just below the
            // first planned key.
            assert_eq!(query["start-after"], "data/f000/");
            query["start-after"].to_string()
        }
    };
    let keys: Vec<_> = (0..3000)
        .map(|n| format!("data/f{n:04}"))
        .filter(|key| *key > after)
        .collect();
    let page = &keys[..keys.len().min(1000)];
    let next = if keys.len() > page.len() {
        format!(
            "<IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken>",
            page.last().unwrap()
        )
    } else {
        "<IsTruncated>false</IsTruncated>".into()
    };
    let objects: String = page
        .iter()
        .map(|key| format!("<Contents><Key>{key}</Key><Size>1</Size></Contents>"))
        .collect();
    let xml = format!("<ListBucketResult>{next}{objects}</ListBucketResult>");
    reply(socket, 200, &[], xml.as_bytes(), false);
}

/// Bucket to bucket: the source holds `data/k00` to `data/k19` and the
/// directory marker `data/sub/`; the destination holds the even ones under
/// `out/`. `probes` counts the destination's HEADs.
fn serve_copy_pages(socket: &mut TcpStream, first: &str, probes: &AtomicUsize) {
    let method = first.split_whitespace().next().unwrap();
    let target = first.split_whitespace().nth(1).unwrap();
    let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let object = |key: &str, size: usize| {
        format!("<Contents><Key>{key}</Key><Size>{size}</Size></Contents>")
    };
    let page = |objects: String| {
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{objects}</ListBucketResult>")
    };
    match (method, url.path()) {
        ("GET", "/source/") => {
            assert_eq!(query["prefix"], "data/");
            let mut objects: String = (0..20)
                .map(|n| object(&format!("data/k{n:02}"), 4))
                .collect();
            objects.push_str(&object("data/sub/", 0));
            reply(socket, 200, &[], page(objects).as_bytes(), false);
        }
        ("GET", "/destination/") => {
            // The listing starts just below the first destination key.
            assert_eq!(query["prefix"], "out/");
            assert_eq!(query["start-after"], "out/k0/");
            let objects = (0..20)
                .step_by(2)
                .map(|n| object(&format!("out/k{n:02}"), 4))
                .collect();
            reply(socket, 200, &[], page(objects).as_bytes(), false);
        }
        ("HEAD", "/source/data") => reply(socket, 404, &[], b"", true),
        ("HEAD", path) if path.starts_with("/source/data/") => {
            let length = if path.ends_with('/') { "0" } else { "4" };
            reply(
                socket,
                200,
                &[
                    ("Content-Length".into(), length.into()),
                    ("ETag".into(), "\"source\"".into()),
                    (
                        "Last-Modified".into(),
                        "Wed, 01 Jan 2020 00:00:00 GMT".into(),
                    ),
                ],
                b"",
                true,
            );
        }
        ("HEAD", path) if path.starts_with("/destination/out/k") => {
            // Only keys the listing showed present are asked about.
            let number: usize = path["/destination/out/k".len()..].parse().unwrap();
            assert_eq!(number % 2, 0, "HEAD for a key the listing showed absent");
            probes.fetch_add(1, Ordering::Relaxed);
            reply(socket, 404, &[], b"", true);
        }
        _ => panic!("unexpected copy-pages request: {first}"),
    }
}

/// Bucket to bucket into `out/`, which holds nothing, from `data/k00` to
/// `data/k63`. `probes` counts the destination's HEADs and `gate.0` records
/// its listing.
fn serve_copy_empty(
    socket: &mut TcpStream,
    first: &str,
    probes: &AtomicUsize,
    gate: &(AtomicBool, AtomicBool),
) {
    let method = first.split_whitespace().next().unwrap();
    let target = first.split_whitespace().nth(1).unwrap();
    let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let page = |objects: String| {
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{objects}</ListBucketResult>")
    };
    match (method, url.path()) {
        ("GET", "/source/") => {
            assert_eq!(query["prefix"], "data/");
            let objects: String = (0..64)
                .map(|n| format!("<Contents><Key>data/k{n:02}</Key><Size>4</Size></Contents>"))
                .collect();
            reply(socket, 200, &[], page(objects).as_bytes(), false);
        }
        ("GET", "/destination/") => {
            assert_eq!(query["prefix"], "out/");
            gate.0.store(true, Ordering::Relaxed);
            reply(socket, 200, &[], page(String::new()).as_bytes(), false);
        }
        ("HEAD", "/source/data") => reply(socket, 404, &[], b"", true),
        ("HEAD", path) if path.starts_with("/source/data/k") => reply(
            socket,
            200,
            &[
                ("Content-Length".into(), "4".into()),
                ("ETag".into(), "\"source\"".into()),
                (
                    "Last-Modified".into(),
                    "Wed, 01 Jan 2020 00:00:00 GMT".into(),
                ),
            ],
            b"",
            true,
        ),
        ("HEAD", path) if path.starts_with("/destination/out/k") => {
            probes.fetch_add(1, Ordering::Relaxed);
            reply(socket, 404, &[], b"", true);
        }
        ("PUT", path) if path.starts_with("/destination/out/k") => reply(
            socket,
            200,
            &[],
            b"<CopyObjectResult><ETag>&quot;source&quot;</ETag></CopyObjectResult>",
            false,
        ),
        _ => panic!("unexpected copy-empty request: {first}"),
    }
}

#[test]
fn s3_bucket_copy_into_an_empty_prefix_checks_keys_it_must_not_replace() {
    // A store need not enforce If-None-Match on CopyObject, so a copy that
    // protects existing objects asks about each key, however empty the
    // destination looked; one that writes nothing over a key it finds absent
    // does not.
    for (flags, heads) in [
        (&["--if-exists=keep"][..], 64),
        (&["--if-exists=update-if-older"], 64),
        (&["--copy-if", "not dst.exists"], 64),
        (&["--if-exists=error-if-different"], 64),
        (&["--only-existing"], 0),
        (&["--if-exists=error", "--dry-run"], 0),
    ] {
        let server = Server::start("copy-empty");
        let temp = test_support::tempdir().unwrap();
        let mut args = vec![
            "--from",
            "s3://source",
            "--srcs-in",
            "data",
            "--to",
            "s3://destination",
            "--into",
            "out",
        ];
        args.extend(flags);
        let output = server.cp(temp.path(), &args);
        assert!(
            output.status.success(),
            "{flags:?}: {}",
            output_text(&output)
        );
        assert_eq!(server.probes.load(Ordering::Relaxed), heads, "{flags:?}");
        assert!(server.gate.0.load(Ordering::Relaxed), "{flags:?}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn s3_bucket_copy_asks_only_about_destination_keys_its_listing_shows() {
    let server = Server::start("copy-pages");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp_in_byte_order(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "--srcs-in",
            "data",
            "--to",
            "s3://destination",
            "--into",
            "out",
            "--dry-run",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    // Ten destination keys exist. The other ten and the directory marker
    // `out/sub/` are absent from the listing and get no HEAD.
    assert_eq!(server.probes.load(Ordering::Relaxed), 10);
}

#[cfg(debug_assertions)]
#[test]
fn s3_upload_pages_through_a_large_destination_while_copying() {
    let server = Server::start("upload-pages");
    let temp = crate::test_support::tempdir().unwrap();
    let data = temp.path().join("data");
    std::fs::create_dir(&data).unwrap();
    // Every tenth destination key, and five keys the destination lacks.
    for n in (0..3000).step_by(10) {
        std::fs::write(data.join(format!("f{n:04}")), b"x").unwrap();
    }
    for n in 0..5 {
        std::fs::write(data.join(format!("zz{n}")), b"x").unwrap();
    }
    let args = [
        "--srcs-in",
        "data",
        "--to",
        "s3://bucket",
        "--into",
        "data",
        "--dry-run",
    ];
    let output = server.cp_in_byte_order(temp.path(), &args);
    assert!(output.status.success(), "{}", output_text(&output));
    // The copy starts after two pages; the third arrives while it runs and
    // shows the five new keys absent. Listed keys get a HEAD, new ones none.
    assert_eq!(server.probes.load(Ordering::Relaxed), 3);
    assert_eq!(server.requests.load(Ordering::Relaxed), 3 + 300);
}

#[cfg(debug_assertions)]
#[test]
fn s3_upload_existence_policies_skip_heads_for_keys_the_listing_rules_out() {
    for (fault, flag, heads, lists) in [
        ("upload-selection-ignore", "--if-exists=keep", 64, 2),
        ("upload-selection-only", "--only-existing", 64, 1),
        ("upload-selection-denied", "--if-exists=keep", 128, 2),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let data = temp.path().join("data");
        std::fs::create_dir(&data).unwrap();
        for n in 0..128 {
            std::fs::write(data.join(format!("f{n:03}")), b"x").unwrap();
        }
        let output = server.cp_in_byte_order(
            temp.path(),
            &[
                "--srcs-in",
                "data",
                "--to",
                "s3://bucket",
                "--into",
                "data",
                flag,
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        // Under --if-exists=keep, a request beside the listing asks whether
        // the prefix is empty; a key the listing shows absent still gets its
        // HEAD.
        assert_eq!(server.probes.load(Ordering::Relaxed), lists, "{fault}");
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            lists + heads + 64,
            "{fault}"
        );
    }
}

#[test]
fn s3_upload_existence_policies_do_not_page_through_sparse_directory_buckets() {
    for (fault, flag) in [
        ("upload-selection-sparse-keep", "--if-exists=keep"),
        ("upload-selection-sparse-only", "--only-existing"),
    ] {
        let server = Server::start(fault);
        let temp = test_support::tempdir().unwrap();
        let data = temp.path().join("data");
        std::fs::create_dir(&data).unwrap();
        for n in 0..64 {
            std::fs::write(data.join(format!("f{n:03}")), b"x").unwrap();
        }
        let output = server
            .command(temp.path())
            .env("AWS_S3_DISABLE_EXPRESS_SESSION_AUTH", "true")
            .args(["--s3-endpoint", &server.address])
            .args([
                "--srcs-in",
                "data",
                "--to",
                "s3://bucket--use1-az1--x-s3",
                "--into",
                "data",
                flag,
                "--dry-run",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        // One request asks whether the prefix is empty. It is not, and the
        // listing goes no further.
        assert_eq!(server.probes.load(Ordering::Relaxed), 1, "{fault}");
        assert_eq!(server.requests.load(Ordering::Relaxed), 1 + 64, "{fault}");
    }
}

/// Upload `files` one-byte files to `bucket`'s prefix `data/` from fixture
/// `fault`, with `flags`, and return the server's LIST and HEAD counts.
fn upload_to_empty_destination(
    fault: &'static str,
    bucket: &str,
    files: usize,
    flags: &[&str],
) -> (usize, usize) {
    let server = Server::start(fault);
    let temp = test_support::tempdir().unwrap();
    let data = temp.path().join("data");
    std::fs::create_dir(&data).unwrap();
    for n in 0..files {
        std::fs::write(data.join(format!("f{n:03}")), b"x").unwrap();
    }
    let destination = format!("s3://{bucket}");
    let output = server
        .command(temp.path())
        .env("AWS_S3_DISABLE_EXPRESS_SESSION_AUTH", "true")
        .args(["--s3-endpoint", &server.address])
        .args(["--srcs-in", "data", "--to", &destination, "--into", "data"])
        .args(flags)
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{fault} {bucket} {flags:?}: {}",
        output_text(&output)
    );
    let writes = flags
        .iter()
        .all(|flag| !["--dry-run", "--only-existing"].contains(flag));
    assert_eq!(
        server.gate.0.load(Ordering::Relaxed),
        writes && files > 0,
        "{fault} {bucket} {flags:?}"
    );
    let lists = server.probes.load(Ordering::Relaxed);
    let puts = if writes { files } else { 0 };
    let heads = server.requests.load(Ordering::Relaxed) - lists - puts;
    (lists, heads)
}

#[test]
fn s3_upload_keeps_head_checks_when_the_last_page_is_undecided() {
    // Exercise both the single-key probe and a plan large enough to list
    // the whole destination before relying on its absence.
    for files in [64, 1000] {
        let (lists, heads) = upload_to_empty_destination(
            "empty-destination-undecided",
            "bucket",
            files,
            &["--if-exists=error", "--dry-run"],
        );
        assert!(lists > 0);
        assert_eq!(heads, files);
    }
}

#[test]
fn s3_upload_into_an_empty_prefix_needs_no_heads_where_no_object_could_be_replaced_unseen() {
    for bucket in ["bucket", "bucket--use1-az1--x-s3"] {
        for (fault, flags, lists) in [
            // A request beside the listing that follows the plan.
            ("empty-destination-new", &["--if-exists=keep"][..], 2),
            ("empty-destination", &["--only-existing"], 1),
            (
                "empty-destination-new",
                &["--if-exists=error-if-different"],
                1,
            ),
            ("empty-destination", &["--if-exists=error", "--dry-run"], 1),
        ] {
            // A directory bucket's listing does not follow the plan.
            let lists = if bucket == "bucket" { lists } else { 1 };
            assert_eq!(
                upload_to_empty_destination(fault, bucket, 64, flags),
                (lists, 0),
                "{bucket} {flags:?}"
            );
        }
    }
}

#[test]
fn s3_upload_into_an_empty_prefix_checks_each_key_it_would_judge() {
    // An object another writer creates after the request that showed the
    // prefix empty would be replaced without being judged, so each key still
    // gets its HEAD, and the writes stay unconditional. (A directory bucket's
    // complete listing, which this request already is there, decides keys
    // for these policies as it did before.)
    for flags in [
        &["--if-exists=update-if-older"][..],
        &["--copy-if", "not dst.exists or src.size != dst.size"],
    ] {
        assert_eq!(
            upload_to_empty_destination("empty-destination", "bucket", 64, flags),
            (1, 64),
            "{flags:?}"
        );
    }
}

#[test]
fn s3_upload_into_a_prefix_with_any_object_checks_each_key() {
    // One object no planned key names: the request that shows it ends the
    // listing, and each planned key gets its HEAD.
    for (flags, lists) in [
        (&["--if-exists=keep"][..], 2),
        (&["--if-exists=update-if-older"], 1),
        (&["--copy-if", "not dst.exists or src.size != dst.size"], 1),
        (&["--if-exists=error-if-different"], 1),
        (&["--if-exists=error"], 1),
    ] {
        let mut flags = flags.to_vec();
        flags.push("--dry-run");
        assert_eq!(
            upload_to_empty_destination("empty-destination-one", "bucket", 64, &flags),
            (lists, 64),
            "{flags:?}"
        );
    }
}

#[test]
fn s3_upload_of_a_small_plan_lists_an_empty_prefix_only_when_it_lists_anyway() {
    // Existence-only policies send no listing for a plan this small.
    for (fault, flags) in [
        ("empty-destination-new", &["--if-exists=keep"][..]),
        ("empty-destination", &["--only-existing"]),
    ] {
        assert_eq!(
            upload_to_empty_destination(fault, "bucket", 20, flags),
            (0, 20),
            "{flags:?}"
        );
    }
    // The others send their one request anyway, and it shows the prefix
    // empty.
    assert_eq!(
        upload_to_empty_destination(
            "empty-destination-new",
            "bucket",
            20,
            &["--if-exists=error-if-different"]
        ),
        (1, 0)
    );
    // Under update-if-older it still does, but each key keeps its HEAD.
    assert_eq!(
        upload_to_empty_destination(
            "empty-destination",
            "bucket",
            20,
            &["--if-exists=update-if-older"]
        ),
        (1, 20)
    );
}

#[test]
fn s3_upload_asks_about_every_key_where_a_wrong_absence_would_change_the_result() {
    for flags in [
        &["--if-exists=update-if-older"][..],
        &["--if-exists=error-if-different"][..],
        // This fixture's copies are dry runs, which send no conditional write.
        &["--if-exists=error"][..],
        &["--copy-if", "not dst.exists or src.size != dst.size"][..],
    ] {
        let server = Server::start("upload-pages");
        let temp = crate::test_support::tempdir().unwrap();
        let data = temp.path().join("data");
        std::fs::create_dir(&data).unwrap();
        for n in (0..3000).step_by(10) {
            std::fs::write(data.join(format!("f{n:04}")), b"x").unwrap();
        }
        for n in 0..5 {
            std::fs::write(data.join(format!("zz{n}")), b"x").unwrap();
        }
        let mut args = vec![
            "--srcs-in",
            "data",
            "--to",
            "s3://bucket",
            "--into",
            "data",
            "--dry-run",
        ];
        args.extend(flags);
        let output = server.cp(temp.path(), &args);
        assert!(
            output.status.success(),
            "{flags:?}: {}",
            output_text(&output)
        );
        // No listing decides that a key is absent: all 305 keys get a HEAD,
        // including the five new ones the default policy leaves to the
        // listing. The one LIST asks for a single key.
        assert_eq!(server.probes.load(Ordering::Relaxed), 1, "{flags:?}");
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            1 + 305,
            "{flags:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn s3_upload_continues_with_head_when_a_later_listing_page_fails() {
    let server = Server::start("upload-pages-fail");
    let temp = crate::test_support::tempdir().unwrap();
    let data = temp.path().join("data");
    std::fs::create_dir(&data).unwrap();
    for n in (0..3000).step_by(10) {
        std::fs::write(data.join(format!("f{n:04}")), b"x").unwrap();
    }
    for n in 0..5 {
        std::fs::write(data.join(format!("zz{n}")), b"x").unwrap();
    }
    let output = server.cp_in_byte_order(
        temp.path(),
        &[
            "--srcs-in",
            "data",
            "--to",
            "s3://bucket",
            "--into",
            "data",
            "--dry-run",
        ],
    );
    // The copy is complete without the listing, so it succeeds and says once
    // what happened.
    assert!(output.status.success(), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("warning: S3 destination listing stopped")
            .count(),
        1,
        "{stderr}"
    );
    // Two pages show 200 planned keys present. The 105 keys the failed page
    // would have covered get a HEAD as well.
    assert_eq!(server.probes.load(Ordering::Relaxed), 3);
    assert_eq!(server.requests.load(Ordering::Relaxed), 3 + 200 + 105);
}

#[test]
fn s3_paginated_download_records_control_latency() {
    let server = Server::start("latency-pages");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server
        .command(temp.path())
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .args(["--s3-endpoint", &server.address])
        .args([
            "--from",
            "s3://bucket",
            "--srcs-in",
            "data",
            "--into",
            "download",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    for page in 0..8 {
        assert_eq!(
            std::fs::read(temp.path().join(format!("download/{page:05}"))).unwrap(),
            b"data"
        );
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let trace = stderr
        .lines()
        .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
        .expect("diagnostics record");
    let trace: serde_json::Value = serde_json::from_str(trace).unwrap();
    let plan = trace["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["phase"] == "plan")
        .expect("plan record");
    let control = plan["control_s"].as_f64().expect("observed latency");
    assert!(control.is_finite() && control >= 0.0, "{plan}");
    // Check the measured latency reaches planning without requiring a loaded
    // runner to finish real HTTP requests within a wall-clock deadline: small
    // objects from a far endpoint start with more requests.
    let expected_limit = if control >= 0.020 { 256 } else { 64 };
    assert_eq!(plan["request_limit"], expected_limit, "{plan}");
    assert!(
        plan["object_workers"].as_u64().unwrap() <= 2 * expected_limit,
        "{plan}"
    );
}

#[test]
fn s3_remove_explicit_types_disambiguate_live_object_and_tree_without_extra_probes() {
    for all_versions in [false, true] {
        for (selector, paths) in [
            (vec!["foo"], vec!["foo"]),
            (vec!["--src-dir", "foo"], vec!["foo/", "foo/nested/child"]),
            (vec!["--srcs-in", "foo"], vec!["foo/nested/child"]),
        ] {
            let temp = crate::test_support::tempdir().unwrap();
            let server = Server::start("rm-explicit-collision");
            let mut command = server.command_for(temp.path(), "rm");
            command
                .args([
                    "--s3-endpoint",
                    &server.address,
                    "--on",
                    "s3://bucket",
                    "--dry-run",
                    "--results",
                    "results.ndjson",
                ])
                .args(selector);
            if all_versions {
                command.arg("--s3-all-versions");
            }
            let output = command.capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            let records = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
            let selected: Vec<String> = records
                .lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .filter(|r| r["type"] == "removal_trace")
                .map(|r| r["path"]["value"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(selected, paths);
            assert_eq!(server.requests.load(Ordering::Relaxed), 1);
        }
    }
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("rm-explicit-collision");
    let output = server
        .command_for(temp.path(), "rm")
        .args([
            "--s3-endpoint",
            &server.address,
            "--on",
            "s3://bucket",
            "foo/",
        ])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("--src-dir"));
    assert_eq!(server.requests.load(Ordering::Relaxed), 0);
}

#[test]
fn server_copy_rejects_metadata_headers_before_requests() {
    let server = Server::start("ok");
    let temp = crate::test_support::tempdir().unwrap();
    for name in [
        "X-Amz-Meta-Project",
        "Content-Type",
        "Content-Encoding",
        "Content-Language",
        "Content-Disposition",
        "Cache-Control",
        "Expires",
        "X-Amz-Tagging",
        "X-Amz-Website-Redirect-Location",
    ] {
        let header = format!("{name}: private-value");
        for dry_run in [false, true] {
            let mut args = vec![
                "--from",
                "s3://source",
                "data",
                "--to",
                "s3://bucket",
                "--as",
                "out",
                "--s3-header",
                &header,
            ];
            if dry_run {
                args.push("--dry-run");
            }
            let output = server.cp(temp.path(), &args);
            let text = output_text(&output);
            assert_eq!(output.status.code(), Some(2), "{text}");
            assert!(text.contains("single-request and multipart"), "{text}");
            assert!(text.contains(&name.to_ascii_lowercase()), "{text}");
            assert!(!text.contains("private-value"), "{text}");
        }
    }
    assert_eq!(server.requests.load(Ordering::Relaxed), 0);
}

#[test]
fn server_copy_rejects_content_hash_options_before_requests() {
    let server = Server::start("ok");
    let temp = crate::test_support::tempdir().unwrap();
    // S3 treats --hash-or-copy as --compare hash, which would read object contents.
    for option in ["--integrity-checking=transfer=sha256", "--hash-or-copy"] {
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://source",
                "data",
                "--to",
                "s3://bucket",
                "--as",
                "out",
                option,
            ],
        );
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(2), "{option}: {text}");
        assert!(text.contains("stay server-side"), "{option}: {text}");
    }
    assert_eq!(server.requests.load(Ordering::Relaxed), 0);
}

#[test]
fn server_copy_source_preconditions_allow_fresh_inspection() {
    for fault in ["server-copy-fails", "server-copy-multipart-fails"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
                "--results",
                "results.jsonl",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(23),
            "{fault}: {}",
            output_text(&output)
        );
        let records = parsed_results(temp.path());
        let failed = records
            .iter()
            .find(|r| r["disposition"] == "failed")
            .unwrap();
        assert_eq!(failed["class"], "conflict", "{fault}: {records:?}");
        assert_eq!(failed["retryable"], "unknown", "{fault}: {records:?}");
    }
}

#[test]
fn server_copy_never_reads_or_relays_object_contents() {
    for fault in [
        "server-copy",
        "server-copy-fails",
        "server-copy-multipart-fails",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let mut command = server.command(temp.path());
        command.args(["--s3-endpoint", &server.address]);
        // Server copies need sockets, but no per-object source file handles or
        // upload buffers. A large configured maximum must still work here.
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                let mut limit = std::mem::zeroed::<libc::rlimit>();
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.rlim_cur = limit.rlim_cur.min(128);
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command
            .args([
                "--from",
                "s3://source",
                "original",
                "--performance-tuning=s3-objects=4096,s3-requests=1",
                "--to",
                "s3://destination",
                "--as",
                "copied",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            fault == "server-copy",
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            if fault == "server-copy-multipart-fails" {
                6
            } else {
                3
            }
        );
    }
}

#[test]
fn server_copy_compares_hashes_checksums_etags_and_metadata_without_body_reads() {
    // The source is looked up while planning, then the destination with its
    // checksums. Syq's hashes decide when both objects have one. Otherwise,
    // when the destination has a full-object SHA-256, the source is looked up
    // again for its own, and SHA-256 on both decides before ETags. CRC and
    // SHA-1 never decide. A copy follows only when the contents are not known
    // to match.
    for (fault, requests) in [
        ("server-copy-compare-etag", 2),
        ("server-copy-compare-checksum", 3),
        ("server-copy-compare-composite", 3),
        ("server-copy-compare-conflict", 4),
        ("server-copy-compare-crc32", 3),
        // A multipart source copied in one request: the ETags differ, but the
        // source is looked up again, and its CRC64NVME matches.
        ("server-copy-compare-crc64", 3),
        // Equal ETags, but different CRC64NVME: the destination is replaced.
        ("server-copy-compare-crc64-differs", 4),
        ("server-copy-compare-hash", 2),
        ("server-copy-compare-hash-differs", 3),
        ("server-copy-compare-metadata", 2),
        // Checksum reads the service refuses fall back to plain HEADs.
        ("server-copy-compare-unavailable", 3),
        ("server-copy-compare-bad-request", 3),
        ("server-copy-compare-unsupported", 3),
        // A failed second lookup decides nothing; the ETags still match.
        ("server-copy-compare-recheck-down", 3),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--if-exists=update",
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{fault}");
    }
    // A destination kept regardless needs no checksums, and its skip cannot
    // fail on looking up the source again.
    for fault in [
        "server-copy-compare-checksum",
        "server-copy-compare-recheck-down",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--if-exists=keep",
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{fault}: {}",
            output_text(&output)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), 2, "{fault}");
    }
}

#[test]
fn server_copy_uses_the_selected_comparison_without_reading_bodies() {
    for (fault, mode, requests) in [
        ("server-copy-compare-hash-differs", "size", 2),
        ("server-copy-compare-hash", "blake3", 2),
        ("server-copy-compare-hash-differs", "md5", 3),
        ("server-copy-compare-checksum", "sha256", 3),
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--compare",
                mode,
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
            ],
        );
        assert!(output.status.success(), "{mode}: {}", output_text(&output));
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{mode}");
    }
}

#[test]
fn server_copy_update_if_older_copies_different_sizes_on_a_tie() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("server-copy-compare-time-tie");
    let output = server.cp(
        temp.path(),
        &[
            "--if-exists=update-if-older",
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        server.requests.load(Ordering::Relaxed),
        3,
        "two HEADs and one copy"
    );
}

#[test]
fn server_copy_parts_overlap_and_respect_one_request_limit() {
    for (fault, limit, success) in [
        ("server-copy-multipart-parallel", "2", true),
        ("server-copy-multipart-serial", "1", true),
        ("server-copy-multipart-drain-fails", "2", false),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
                "--performance-tuning",
                &format!("s3-requests={limit}"),
            ],
        );
        assert_eq!(
            output.status.success(),
            success,
            "{fault}: {}",
            output_text(&output)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), 7, "{fault}");
    }
}

/// Tigris copies a part from whatever is there, whatever ETag the request names.
#[cfg(debug_assertions)]
#[test]
fn server_copy_in_parts_notices_a_replaced_source_where_the_service_does_not() {
    for (fault, requests) in [
        // The source once more after the parts.
        ("server-copy-multipart", 8),
        ("server-copy-multipart-replaced", 8),
        ("server-copy-multipart-replaced-and-restored", 8),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let known = format!("{}=t3.storage.dev", server.address);
        let mut command = server.command(temp.path());
        command.env("SYQ_TEST_S3_KNOWN_AS", known);
        command.args(["--s3-endpoint", &server.address, "--from", "s3://source"]);
        command.args(["original", "--to", "s3://destination", "--as", "copied"]);
        command.arg("--performance-tuning=s3-requests=1");
        let output = command.capture_output().unwrap();
        let replaced = fault.contains("replaced");
        let text = output_text(&output);
        assert_eq!(output.status.success(), !replaced, "{fault}: {text}");
        assert_eq!(
            text.contains("the object changed meanwhile"),
            replaced,
            "{text}"
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{text}");
    }
}

/// Nobody has seen yet whether Tigris copies parts of the version that a request names.
#[cfg(debug_assertions)]
#[test]
fn server_copy_in_parts_refuses_a_version_where_the_service_may_copy_another() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("server-copy-multipart");
    let known = format!("{}=t3.storage.dev", server.address);
    let mut command = server.command(temp.path());
    command.env("SYQ_TEST_S3_KNOWN_AS", known);
    command.args(["--s3-endpoint", &server.address, "--from", "s3://source"]);
    command.args(["original", "--to", "s3://destination", "--as", "copied"]);
    command.args(["--performance-tuning=s3-requests=1", "--s3-version-id=old"]);
    let output = command.capture_output().unwrap();
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("can't be sure that Tigris copies"), "{text}");
    // Both ends were looked at, and no upload was begun.
    assert_eq!(server.requests.load(Ordering::Relaxed), 2, "{text}");
}

/// Tigris reports success for an upload with a customer's key, and stores what anyone can
/// read without that.
#[cfg(debug_assertions)]
#[test]
fn a_customer_key_is_refused_where_the_service_ignores_it() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), b"secret").unwrap();
    let server = Server::start("server-copy");
    for option in ["--s3-header", "--s3-write-header"] {
        let mut command = server.command(temp.path());
        command.env(
            "SYQ_TEST_S3_KNOWN_AS",
            format!("{}=t3.storage.dev", server.address),
        );
        command.args([
            "--s3-endpoint",
            &server.address,
            "file",
            "--to",
            "s3://bucket",
        ]);
        command.args([
            option,
            "x-amz-server-side-encryption-customer-key: c2VjcmV0",
        ]);
        let output = command.capture_output().unwrap();
        assert!(!output.status.success());
        let text = output_text(&output);
        assert!(text.contains("Tigris ignores customer-provided"), "{text}");
        assert!(!text.contains("c2VjcmV0"), "{text}");
    }
    assert_eq!(server.requests.load(Ordering::Relaxed), 0);
}

#[test]
fn server_copy_only_new_uses_a_conditional_write() {
    let server = Server::start("server-copy-only-new");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
            "--if-exists=keep",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
}

#[cfg(debug_assertions)]
#[test]
fn server_copy_reuses_destination_discovery_and_prunes_beneath_file_keys() {
    for (fault, extra, requests) in [
        ("server-tree-fresh", "--dry-run", 5),
        ("server-tree-prune", "--prune", 8),
        ("server-tree-prune", "--prune-before", 8),
        // Both listings, the HEAD of the selector, and per object the source
        // and destination HEADs. The first object's refused checksum read
        // falls back to a plain HEAD.
        ("server-tree-unsupported", "--if-exists=update", 8),
        ("server-tree-denied", "--if-exists=update", 8),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server.cp_in_byte_order(
            temp.path(),
            &[
                "--from",
                "s3://source",
                "--srcs-in",
                "data",
                "--to",
                "s3://destination",
                "--into",
                "out",
                extra,
                "--performance-tuning",
                "s3-objects=1",
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{fault}");
    }
}

#[test]
fn server_copy_heads_overlap_and_storage_class_is_explicit() {
    for fault in [
        "server-copy-heads-overlap",
        "server-copy-storage-class",
        "server-copy-multipart-storage-class",
        "server-copy-override-storage-class",
        "server-copy-multipart-override-storage-class",
        // The command's header also replaces a copied source class.
        "server-copy-copied-override-storage-class",
        "server-copy-multipart-copied-override-storage-class",
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let mut args = vec![
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
            "--performance-tuning",
            "s3-requests=2",
        ];
        if fault == "server-copy-heads-overlap" {
            args = vec![
                "--from",
                "s3://source",
                "original",
                "other",
                "--to",
                "s3://destination",
                "--into",
                "copied",
                "--dry-run",
                "--if-exists=keep",
            ];
        }
        if fault.contains("override-storage-class") {
            // On object writes, the write header replaces the every-request value.
            args.extend(["--s3-header", "x-amz-storage-class: STANDARD"]);
            args.extend([
                "--s3-write-header",
                "x-amz-storage-class: INTELLIGENT_TIERING",
            ]);
        } else if fault.contains("storage-class") {
            args.extend(["--s3-header", "x-amz-storage-class: INTELLIGENT_TIERING"]);
        }
        if fault.contains("copied") {
            args.push("--copy-metadata=storage-class");
        }
        let probe = format!("{WRITE_PROBE}: yes");
        args.extend(["--s3-write-header", &probe]);
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        // One CopyObject or CreateMultipartUpload; the dry run writes nothing.
        assert_eq!(
            server.probes.load(Ordering::Relaxed),
            usize::from(fault != "server-copy-heads-overlap"),
            "{fault}"
        );
    }
}

#[test]
fn server_copy_automatic_sizing_uses_one_copy_request() {
    let server = Server::start("server-copy-automatic");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server
        .command_with_part_size(temp.path(), 0, false)
        .args([
            "--s3-endpoint",
            &server.address,
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
}

#[test]
fn server_copy_prune_protects_keys_under_skip_options() {
    for (fault, option, requests) in [
        // The name of the source, its listing, and two of the destination. They
        // leave out two objects. Before it writes one, a copy that must keep
        // what is there asks, and finds them.
        ("server-tree-skipped", "--if-exists=keep", 8),
        ("server-tree-missing", "--only-existing", 4),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://source",
                "--srcs-in",
                "data",
                "--to",
                "s3://destination",
                "--into",
                "out",
                "--prune",
                option,
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert_eq!(server.requests.load(Ordering::Relaxed), requests);
    }
}

#[test]
fn server_copy_tag_reads_handle_zero_denied_and_unsupported() {
    for (fault, success, requests) in [
        ("server-copy-multipart-zero-tags", true, 6),
        ("server-copy-multipart-tags-denied", false, 3),
        ("server-copy-multipart-unknown-denied", false, 3),
        ("server-copy-multipart-unknown-unsupported", true, 7),
        ("server-copy-multipart-known-unsupported", false, 3),
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
            ],
        );
        assert_eq!(
            output.status.success(),
            success,
            "{fault}: {}",
            output_text(&output)
        );
        if !success {
            let diagnostic = output_text(&output);
            assert!(
                diagnostic.contains("S3 GetObjectTagging for multipart copy"),
                "{diagnostic}"
            );
            assert!(diagnostic.contains("s3:GetObjectTagging"), "{diagnostic}");
            let status = if fault.ends_with("unsupported") {
                "HTTP 501"
            } else {
                "HTTP 403"
            };
            assert!(diagnostic.contains(status), "{diagnostic}");
        }
        let diagnostic = output_text(&output);
        assert_eq!(
            diagnostic.contains("Tags may be omitted"),
            success && fault.ends_with("unsupported"),
            "{diagnostic}"
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), requests, "{fault}");
    }
}

#[test]
fn server_copy_caches_unsupported_tag_reads() {
    let server = Server::start("server-copy-multipart-cached-unsupported");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "original",
            "other",
            "--to",
            "s3://destination",
            "--into",
            "copied",
            "--performance-tuning",
            "s3-objects=1",
        ],
    );
    let diagnostic = output_text(&output);
    assert!(output.status.success(), "{diagnostic}");
    assert_eq!(
        diagnostic.matches("Tags may be omitted").count(),
        1,
        "{diagnostic}"
    );
    assert!(server.gate.0.load(Ordering::Relaxed));
}

#[test]
fn server_copy_region_error_explains_both_endpoints() {
    let server = Server::start("wrong-region");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
        ],
    );
    let text = output_text(&output);
    assert!(!output.status.success());
    assert!(
        text.contains("source")
            && text.contains("destination")
            && text.contains("--s3-region applies to both endpoints")
            && text.contains("eu-central-1"),
        "{text}"
    );
    assert!(text.contains("pass --s3-region eu-central-1"), "{text}");
    assert_eq!(server.requests.load(Ordering::Relaxed), 1);
}

#[test]
fn server_copy_discovery_region_failure_stops_before_copying() {
    let server = Server::start("server-tree-region");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "--srcs-in",
            "data",
            "--to",
            "s3://destination",
            "--into",
            "out",
            "--prune",
        ],
    );
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("--s3-region applies to both endpoints"),
        "{text}"
    );
    assert!(text.contains("pass --s3-region eu-central-1"), "{text}");
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
}

#[test]
fn server_copy_changed_source_prevents_pruning() {
    let server = Server::start("server-tree-changed");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "--srcs-in",
            "data",
            "--to",
            "s3://destination",
            "--into",
            "out",
            "--prune",
        ],
    );
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("skipping deletions"), "{text}");
    assert_eq!(server.requests.load(Ordering::Relaxed), 7);
}

#[test]
fn server_copy_reuses_versioned_source_snapshot() {
    let server = Server::start("server-copy-versioned");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
}

#[test]
fn server_copy_multipart_preserves_tag_characters() {
    let server = Server::start("server-copy-multipart-tag-encoding");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "original",
            "--to",
            "s3://destination",
            "--as",
            "copied",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
}

#[test]
fn server_copy_ignore_filters_exact_sources_and_rejects_mappings() {
    for mapping in [false, true] {
        for filter in [None, Some(("--ignore", "original"))] {
            let server = Server::start("server-copy");
            let temp = crate::test_support::tempdir().unwrap();
            std::fs::write(
                temp.path().join("mapping"),
                serde_json::json!({
                    "src": {"encoding": "utf-8", "value": "original"},
                    "dst": {"encoding": "utf-8", "value": "original"}, "kind": "file"
                })
                .to_string(),
            )
            .unwrap();
            let mut args = vec!["--from", "s3://source"];
            if mapping {
                args.extend(["--mapping", "mapping"]);
            } else {
                args.push("original");
            }
            args.extend(["--to", "s3://source", "--dry-run"]);
            if mapping {
                args.extend(["--into", "."]);
            } else {
                args.extend(["--as", "original"]);
            }
            if let Some((name, value)) = filter {
                args.extend([name, value]);
            }
            let output = server.cp(temp.path(), &args);
            let diagnostic = output_text(&output);
            assert_eq!(
                output.status.success(),
                !mapping && filter.is_some(),
                "mapping={mapping}, filter={filter:?}: {diagnostic}"
            );
            if mapping && filter.is_some() {
                assert!(diagnostic.contains("cannot be used with"), "{diagnostic}");
                assert_eq!(server.requests.load(Ordering::Relaxed), 0);
            } else if filter.is_none() {
                assert!(diagnostic.contains("overlap"), "{diagnostic}");
            }
        }
    }
}

#[test]
fn upload_region_discovery_failure_stops_with_and_without_prune() {
    for prune in [false, true] {
        let server = Server::start("wrong-region");
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("source")).unwrap();
        for name in ["a", "b"] {
            std::fs::write(temp.path().join("source").join(name), b"data").unwrap();
        }
        let mut args = vec![
            "--srcs-in",
            "source",
            "--to",
            "s3://destination",
            "--into",
            "out",
        ];
        if prune {
            args.push("--prune");
        }
        let output = server.cp(temp.path(), &args);
        assert!(!output.status.success());
        assert!(
            output_text(&output).contains("pass --s3-region eu-central-1"),
            "{}",
            output_text(&output)
        );
        assert_eq!(server.requests.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn failed_marker_reports_directory_action_on_both_routes() {
    for server_copy in [false, true] {
        let server = Server::start("marker-head-failure");
        let temp = crate::test_support::tempdir().unwrap();
        let mut args = vec!["--from", "s3://source", "--srcs-in", "data"];
        if server_copy {
            args.extend(["--to", "s3://destination"]);
        }
        args.extend(["--into", "out", "--results", "results.jsonl"]);
        let output = server.cp(temp.path(), &args);
        assert!(!output.status.success(), "{}", output_text(&output));
        let records = parsed_results(temp.path());
        let results = serde_json::to_string(&records).unwrap();
        assert!(
            records
                .iter()
                .any(|record| record["action"] == "create_directory"
                    && record["disposition"] == "failed"),
            "{results}"
        );
        assert!(
            !records
                .iter()
                .any(|record| record["action"] == "transfer_file"),
            "{results}"
        );
    }
}

#[test]
fn failed_transfers_report_known_symlink_action_on_both_routes() {
    for server_copy in [false, true] {
        for mapping in [false, true] {
            let server = Server::start("symlink-transfer-denied");
            let temp = crate::test_support::tempdir().unwrap();
            let mut args = vec!["--from", "s3://source"];
            if mapping {
                let entry = serde_json::json!({
                    "src": {"encoding": "utf-8", "value": "original"},
                    "dst": {"encoding": "utf-8", "value": "copied"},
                    "kind": "symlink"
                });
                std::fs::write(temp.path().join("mapping.jsonl"), format!("{entry}\n")).unwrap();
                args.extend(["--mapping", "mapping.jsonl", "--into", "."]);
            } else {
                args.extend(["original", "--as", "copied"]);
            }
            if server_copy {
                args.extend(["--to", "s3://destination"]);
            }
            args.extend(["--results", "results.jsonl"]);
            let output = server.cp(temp.path(), &args);
            assert!(!output.status.success(), "{}", output_text(&output));
            let records = parsed_results(temp.path());
            let results = serde_json::to_string(&records).unwrap();
            assert!(
                records
                    .iter()
                    .any(|record| record["action"] == "create_symlink"
                        && record["disposition"] == "failed"),
                "{results}"
            );
            assert!(
                !records
                    .iter()
                    .any(|record| record["action"] == "transfer_file"),
                "{results}"
            );
        }
    }
}

#[test]
fn skipped_download_markers_do_not_count_as_unchanged_files() {
    let flag = "--only-existing";
    let server = Server::start("marker-head-failure");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "--srcs-in",
            "data",
            "--into",
            "out",
            flag,
            "--results",
            "results.jsonl",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    let records = parsed_results(temp.path());
    let results = serde_json::to_string(&records).unwrap();
    assert!(
        records
            .iter()
            .any(|r| r["type"] == "progress" && r["files_total"] == 1 && r["scan_done"] == true),
        "{results}"
    );
    assert_eq!(records.last().unwrap()["files_unchanged"], 0, "{results}");
}

#[test]
fn skipped_download_symlinks_use_the_kind_known_from_selection() {
    for (selection, flag) in [
        ("exact", "--if-exists=keep"),
        ("mapping", "--only-existing"),
        ("prefix", "--only-existing"),
    ] {
        let server = Server::start("symlink-transfer-denied");
        let temp = crate::test_support::tempdir().unwrap();
        if flag == "--if-exists=keep" {
            std::fs::create_dir(temp.path().join("out")).unwrap();
            std::os::unix::fs::symlink("target", temp.path().join("out/original")).unwrap();
        }
        let mut args = vec!["--from", "s3://source"];
        match selection {
            "exact" => args.extend(["data/original", "--as", "out/original"]),
            "mapping" => {
                let entry = serde_json::json!({
                    "src": {"encoding": "utf-8", "value": "data/original"},
                    "dst": {"encoding": "utf-8", "value": "original"},
                    "kind": "symlink"
                });
                std::fs::write(temp.path().join("mapping.jsonl"), format!("{entry}\n")).unwrap();
                args.extend(["--mapping", "mapping.jsonl", "--into", "out"]);
            }
            "prefix" => args.extend(["--srcs-in", "data", "--into", "out"]),
            _ => unreachable!(),
        }
        args.extend([flag, "--results", "results.jsonl"]);
        let output = server.cp(temp.path(), &args);
        assert!(
            output.status.success(),
            "{selection} {flag}: {}",
            output_text(&output)
        );
        let records = parsed_results(temp.path());
        let results = serde_json::to_string(&records).unwrap();
        assert!(
            records.iter().any(|r| r["type"] == "progress"
                && r["files_total"] == 1
                && r["scan_done"] == true),
            "{results}"
        );
        let expected = u64::from(selection == "prefix");
        assert_eq!(
            records.last().unwrap()["files_unchanged"],
            expected,
            "{selection} {flag}: {results}"
        );
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            if selection == "prefix" { 2 } else { 1 },
            "skipped objects must not trigger transfer-time metadata requests"
        );
    }
}

#[test]
fn server_copy_directory_to_bucket_root_skips_root_marker() {
    let server = Server::start("copy-root-marker");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://source",
            "--src-dir",
            "data",
            "--to",
            "s3://destination",
            "--as",
            ".",
            "--results",
            "results.jsonl",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(server.requests.load(Ordering::Relaxed), 5);
    let records = parsed_results(temp.path());
    assert!(records
        .iter()
        .any(|r| r["type"] == "progress" && r["scan_done"] == true && r["files_total"] == 1));
    assert_eq!(records.last().unwrap()["files_transferred"], 1);
}

/// A download gives an existing directory its marker's owner and group
/// through a handle of the directory.
#[test]
fn download_directory_to_root_sets_its_owner_through_a_handle() {
    use std::os::unix::fs::MetadataExt;
    let server = Server::start("copy-root-marker-owned");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--copy-metadata=ownership,mtime",
            "--from",
            "s3://source",
            "--src-dir",
            "data",
            "--as",
            ".",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(std::fs::read(temp.path().join("child")).unwrap(), b"data");
    let metadata = std::fs::metadata(temp.path()).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mtime()),
        (
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
            1577836800
        )
    );
}

/// A user and a group the unprivileged test account may not give a file:
/// another uid, and a gid that is none of its groups.
fn foreign_owner() -> (u32, u32) {
    let uid = unsafe { libc::geteuid() };
    let mut groups = vec![0; 1024];
    let count = unsafe { libc::getgroups(groups.len() as _, groups.as_mut_ptr()) };
    assert!(count >= 0, "{}", std::io::Error::last_os_error());
    groups.truncate(count as usize);
    groups.push(unsafe { libc::getegid() });
    let gid = (1..u32::MAX - 1).find(|gid| !groups.contains(gid)).unwrap();
    (uid.wrapping_add(1), gid)
}

/// As an unprivileged user, a download that keeps ownership leaves a
/// directory's owner as it is when its marker names another account, and
/// its group when the user cannot give it the marker's group, as it does
/// for a file and as a local copy does; the rest of its metadata still
/// applies.
#[test]
fn download_directory_skips_an_owner_the_user_cannot_set() {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let server = Server::start("copy-root-marker-foreign");
    let temp = crate::test_support::tempdir().unwrap();
    let before = std::fs::metadata(temp.path()).unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--copy-metadata=ownership,mtime",
            "--from",
            "s3://source",
            "--src-dir",
            "data",
            "--as",
            ".",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(std::fs::read(temp.path().join("child")).unwrap(), b"data");
    let metadata = std::fs::metadata(temp.path()).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mtime()),
        (before.uid(), before.gid(), 1577836800)
    );
}

#[test]
fn s3_a_retained_owner_and_group_are_not_metadata_updates() {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let server = Server::start("copy-root-marker-foreign");
    let temp = crate::test_support::tempdir().unwrap();
    let dir = temp.path().join("output");
    std::fs::create_dir(&dir).unwrap();
    let before = std::fs::metadata(&dir).unwrap();
    for verbose in ["-nv", "-v", "-v"] {
        let out = server.cp(
            temp.path(),
            &[
                "--copy-metadata=ownership",
                "--from",
                "s3://source",
                "--src-dir",
                "data",
                "--as",
                "output",
                verbose,
            ],
        );
        let text = output_text(&out);
        assert!(out.status.success(), "{text}");
        let after = std::fs::metadata(&dir).unwrap();
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        let action = if verbose == "-nv" {
            "ownership depends on permissions for 1 object"
        } else {
            "kept existing ownership on 1 object"
        };
        assert!(text.contains(action), "{text}");
        assert!(
            !text.contains("update metadata")
                && !text.contains("updated metadata")
                && !text.contains("metadata update"),
            "{text}"
        );
    }
}

#[test]
fn s3_a_temporarily_widened_directory_reports_only_permanent_mode_changes() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let server = Server::start("copy-root-marker-owned");
    let temp = crate::test_support::tempdir().unwrap();
    let dir = temp.path().join("output");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    for (verbose, expected_mode, changed) in [
        ("-nv", 0o555, true),
        ("-v", 0o755, true),
        ("-v", 0o755, false),
    ] {
        let out = server.cp(
            temp.path(),
            &[
                "--copy-metadata=permissions",
                "--widen-dirs=all",
                "--from",
                "s3://source",
                "--src-dir",
                "data",
                "--as",
                "output",
                verbose,
            ],
        );
        let text = output_text(&out);
        assert!(out.status.success(), "{text}");
        assert_eq!(
            std::fs::metadata(&dir).unwrap().mode() & 0o777,
            expected_mode,
            "{text}"
        );
        let action = if verbose == "-nv" {
            "would update metadata"
        } else {
            "updated metadata"
        };
        assert_eq!(text.contains(action), changed, "{text}");
    }

    // Restoring the original read-only mode after granting temporary
    // write access must not be reported as a permanent change either.
    let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"data"},
        "dst":{"encoding":"utf-8","value":"output"}, "kind":"dir",
        "metadata":{"mode":0o555}});
    std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = server.cp(
        temp.path(),
        &[
            "--mapping",
            "mapping",
            "--widen-dirs=all",
            "--from",
            "s3://source",
            "--into",
            ".",
            "-v",
        ],
    );
    let mode = std::fs::metadata(&dir).unwrap().mode() & 0o777;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let text = output_text(&out);
    assert!(out.status.success(), "{text}");
    assert_eq!(mode, 0o555, "{text}");
    assert!(
        text.contains("directory exists") && !text.contains("updated metadata"),
        "{text}"
    );
}

#[test]
fn s3_quiet_results_distinguish_a_real_marker_repair_from_child_writes() {
    let server = Server::start("copy-root-marker-owned");
    let temp = crate::test_support::tempdir().unwrap();
    let dir = temp.path().join("output");
    std::fs::create_dir(&dir).unwrap();
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1577836800);
    for changed in [false, true] {
        let start = if changed {
            time + std::time::Duration::from_secs(60)
        } else {
            time
        };
        for flag in ["-nq", "-q"] {
            std::fs::write(dir.join("extra"), b"remove").unwrap();
            std::fs::File::open(&dir)
                .unwrap()
                .set_modified(start)
                .unwrap();
            let out = server.cp(
                temp.path(),
                &[
                    "--copy-metadata=mtime",
                    "--from",
                    "s3://source",
                    "--src-dir",
                    "data",
                    "--as",
                    "output",
                    "--prune-before",
                    "--results-fd",
                    "1",
                    flag,
                ],
            );
            assert!(out.status.success(), "{}", output_text(&out));
            let result: serde_json::Value = serde_json::from_str(
                std::str::from_utf8(&out.stdout)
                    .unwrap()
                    .lines()
                    .last()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(result["metadata_updates"], u64::from(changed), "{result}");
            assert_eq!(dir.join("extra").exists(), flag == "-nq");
            assert_eq!(
                std::fs::metadata(&dir).unwrap().modified().unwrap(),
                if flag == "-nq" { start } else { time }
            );
        }
    }
}

#[test]
fn restoring_a_marker_time_after_writing_a_child_is_not_a_permanent_change() {
    let server = Server::start("copy-root-marker-owned");
    for order in ["", "--prune", "--prune-before", "child-first"] {
        let temp = crate::test_support::tempdir().unwrap();
        let dir = temp.path().join("output");
        std::fs::create_dir(&dir).unwrap();
        if order.starts_with("--prune") {
            std::fs::write(dir.join("extra"), b"remove").unwrap();
        }
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1577836800);
        std::fs::File::open(&dir)
            .unwrap()
            .set_modified(time)
            .unwrap();
        for verbose in ["-nv", "-v"] {
            let mut args = vec!["--copy-metadata=mtime", "--from", "s3://source", verbose];
            if order == "child-first" {
                let entries = [
                    ("data/child", "output/child", "file"),
                    ("data", "output", "dir"),
                ]
                .map(|(src, dst, kind)| {
                    serde_json::json!({
                        "src":{"encoding":"utf-8","value":src},
                        "dst":{"encoding":"utf-8","value":dst},
                        "kind":kind
                    })
                    .to_string()
                });
                std::fs::write(temp.path().join("mapping"), entries.join("\n")).unwrap();
                args.extend([
                    "--mapping",
                    "mapping",
                    "--into",
                    ".",
                    "--resource-limits=s3-objects=1",
                ]);
            } else {
                args.extend(["--src-dir", "data", "--as", "output"]);
                if !order.is_empty() {
                    args.push(order);
                }
            }
            let out = server.cp(temp.path(), &args);
            let text = output_text(&out);
            assert!(out.status.success(), "{text}");
            assert_eq!(std::fs::metadata(&dir).unwrap().modified().unwrap(), time);
            assert_eq!(dir.join("child").exists(), verbose == "-v");
            assert_eq!(
                dir.join("extra").exists(),
                verbose == "-nv" && order.starts_with("--prune")
            );
            let target = if order == "child-first" {
                "./output"
            } else {
                "output"
            };
            assert!(
                text.contains(&format!("skip {target} · directory exists")),
                "{order}: {text}"
            );
            assert!(text.contains("1 matched · directory exists"), "{text}");
            assert!(!text.contains("metadata update"), "{text}");
        }
        assert_eq!(std::fs::read(dir.join("child")).unwrap(), b"data");
    }
}

#[test]
fn s3_directory_updates_are_reported_only_after_application() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let server = Server::start("copy-root-marker-owned");
    for (field, value) in [("mtime", 123), ("uid", foreign_owner().0)] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("output")).unwrap();
        let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"data"},
            "dst":{"encoding":"utf-8","value":"output"}, "kind":"dir",
            "metadata":{field:value}});
        std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
        let out = server.cp(
            temp.path(),
            &[
                "--mapping",
                "mapping",
                "--from",
                "s3://source",
                "--into",
                ".",
                "-v",
                "--results",
                "results.jsonl",
            ],
        );
        let text = output_text(&out);
        let applied = field == "mtime";
        assert_eq!(out.status.success(), applied, "{text}");
        assert_eq!(text.contains("updated metadata"), applied, "{text}");
        assert_eq!(
            text.contains("Updated metadata on 1 object"),
            applied,
            "{text}"
        );
        assert_eq!(text.contains("Copy incomplete"), !applied, "{text}");
        // The v0.12.0 operation record precedes finalization even on failure.
        let records = parsed_results(temp.path());
        assert!(
            records
                .iter()
                .any(|r| r["action"] == "create_directory" && r["disposition"] == "succeeded"),
            "{records:?}"
        );
    }
}

/// An owner or group a mapping names for a downloaded directory must be
/// applied: when the user may not give it, the copy fails, as it does for
/// a file.
#[test]
fn s3_mapping_metadata_rejects_unapplied_ownership_on_a_directory() {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("ownership denial requires a non-root test process");
        return;
    }
    let (uid, gid) = foreign_owner();
    for (field, value) in [("mtime", 123), ("uid", uid), ("gid", gid)] {
        let server = Server::start("copy-root-marker-owned");
        let temp = crate::test_support::tempdir().unwrap();
        let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"data"},
            "dst":{"encoding":"utf-8","value":"output"}, "kind":"dir",
            "metadata":{field:value}});
        std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
        let out = server.cp(
            temp.path(),
            &[
                "--mapping",
                "mapping",
                "--from",
                "s3://source",
                "--into",
                ".",
            ],
        );
        if field == "mtime" {
            // The mapping reaches the directory.
            assert!(out.status.success(), "{}", output_text(&out));
            let metadata = std::fs::metadata(temp.path().join("output")).unwrap();
            assert_eq!(metadata.mtime(), 123);
        } else {
            assert!(
                !out.status.success(),
                "unapplied {field} reported success: {}",
                output_text(&out)
            );
            assert!(
                output_text(&out)
                    .contains("set metadata of directory output: Operation not permitted"),
                "{}",
                output_text(&out)
            );
        }
    }
}

#[test]
fn download_directory_to_root_keeps_root_metadata() {
    use std::os::unix::fs::MetadataExt;
    let server = Server::start("copy-root-marker");
    let temp = crate::test_support::tempdir().unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--copy-metadata=mtime",
            "--from",
            "s3://source",
            "--src-dir",
            "data",
            "--as",
            ".",
            "--results",
            "results.jsonl",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(std::fs::read(temp.path().join("child")).unwrap(), b"data");
    assert_eq!(std::fs::metadata(temp.path()).unwrap().mtime(), 1577836800);
    assert_eq!(server.requests.load(Ordering::Relaxed), 4);
    let records = parsed_results(temp.path());
    assert!(records.iter().any(|r| r["action"] == "create_directory"));
}

#[test]
fn s3_mapping_metadata_uses_existing_requests_for_upload_and_download() {
    use std::os::unix::fs::MetadataExt;
    for fault in ["upload-metadata", "single-ok"] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("file"), b"payload").unwrap();
        let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"file"},
            "dst":{"encoding":"utf-8","value":"file"}, "metadata":{"mode":0o640,"mtime":123,"mtime_nsec":456}});
        std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
        if fault == "single-ok" {
            // The destination time might have been explicitly assigned by an
            // earlier mapping. Even a match to the source is not content proof.
            std::fs::create_dir(temp.path().join("output")).unwrap();
            let path = temp.path().join("output/file");
            std::fs::write(&path, vec![b'y'; 65536]).unwrap();
            std::fs::File::open(path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1700000000))
                .unwrap();
        }
        let endpoint = if fault == "upload-metadata" {
            "--to"
        } else {
            "--from"
        };
        let output = server.cp(
            temp.path(),
            &[
                "--if-exists=update",
                "--mapping",
                "mapping",
                endpoint,
                "s3://bucket",
                "--into",
                "output",
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        // Upload: HEAD + PUT. Download: reuse the discovery HEAD, then GET.
        assert_eq!(server.requests.load(Ordering::Relaxed), 2, "{fault}");
        if fault == "single-ok" {
            let meta = std::fs::metadata(temp.path().join("output/file")).unwrap();
            assert_eq!(
                (meta.mode() & 0o7777, meta.mtime(), meta.mtime_nsec()),
                (0o640, 123, 456)
            );
            assert!(
                std::fs::read(temp.path().join("output/file")).unwrap() == vec![b'x'; 65536],
                "download retained stale content"
            );
        }
    }
}

#[test]
fn s3_mapping_metadata_rejects_unapplied_ownership_on_download() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("ownership denial requires a non-root test process");
        return;
    }
    let server = Server::start("single-ok");
    let temp = crate::test_support::tempdir().unwrap();
    for field in ["uid", "gid"] {
        let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"file"},
            "dst":{"encoding":"utf-8","value":"file"}, "metadata":{field:4294967294u32}});
        std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
        let out = server.cp(
            temp.path(),
            &[
                "--mapping",
                "mapping",
                "--from",
                "s3://bucket",
                "--into",
                "output",
            ],
        );
        assert!(
            !out.status.success(),
            "unapplied {field} reported success: {}",
            output_text(&out)
        );
        assert!(!temp.path().join("output/file").exists());
    }
}

#[test]
fn server_copy_mapping_metadata_preserves_other_headers_without_reading_bodies() {
    for fault in [
        "server-copy-mapping-metadata",
        "server-copy-multipart-mapping-metadata",
    ] {
        let server = Server::start(fault);
        let temp = crate::test_support::tempdir().unwrap();
        let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"original"},
            "dst":{"encoding":"utf-8","value":"copied"}, "metadata":{"mode":0o640,"mtime":123,"mtime_nsec":456}});
        std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "--mapping",
                "mapping",
                "--from",
                "s3://source",
                "--to",
                "s3://destination",
                "--into",
                ".",
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            if fault.contains("multipart") { 7 } else { 3 }
        );
    }
}

#[test]
fn s3_mapping_metadata_hash_rerun_avoids_upload_despite_overridden_time() {
    let server = Server::start("mapping-metadata-rerun");
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), vec![b'x'; 65536]).unwrap();
    let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"file"},
        "dst":{"encoding":"utf-8","value":"file"}, "metadata":{"mode":0o640,"mtime":123,"mtime_nsec":456}});
    std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
    for round in 0..3 {
        let mut args = vec![
            "--mapping",
            "mapping",
            "--to",
            "s3://bucket",
            "--into",
            "output",
            "--results",
            "results.jsonl",
        ];
        if round > 0 {
            args.push("--compare=hash");
        }
        let before = server.requests.load(Ordering::Relaxed);
        let out = server.cp(temp.path(), &args);
        assert!(out.status.success(), "{}", output_text(&out));
        // First HEAD + PUT; reruns HEAD + checksum GET, with no re-upload.
        assert_eq!(
            server.requests.load(Ordering::Relaxed) - before,
            2,
            "round {round}: {}",
            output_text(&out)
        );
        let results = parsed_results(temp.path());
        let summary = results.last().unwrap();
        assert_eq!(
            summary["bytes_transferred"],
            if round == 0 { 65536 } else { 0 }
        );
        assert_eq!(summary["files_unchanged"], if round == 0 { 0 } else { 1 });
        std::fs::remove_file(temp.path().join("results.jsonl")).unwrap();
    }
}

fn expected_mapping(root: &Path, source: &str, destination: &str, expected: &str) -> String {
    let (algorithm, value) = expected.split_once(':').unwrap();
    let record = serde_json::json!({
        "src": {"encoding": "utf-8", "value": source},
        "dst": {"encoding": "utf-8", "value": destination}, "kind": "file",
        "expected_hash": {"algorithm": algorithm, "value": value}
    });
    let path = root.join("expected.mapping");
    std::fs::write(&path, record.to_string()).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn s3_mapping_metadata_dry_run_reports_repairs_on_unchanged_download() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let server = Server::start("single-ok");
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("renamed");
    std::fs::write(&path, vec![b'x'; 65536]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1700000000))
        .unwrap();
    let entry = serde_json::json!({"src":{"encoding":"utf-8","value":"file"},
        "dst":{"encoding":"utf-8","value":"renamed"}, "metadata":{"mode":0o640}});
    std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
    for (dry_run, expect_trace) in [(true, true), (false, false), (true, false)] {
        let mut args = vec![
            "--mapping",
            "mapping",
            "--from",
            "s3://bucket",
            "--into",
            ".",
            "--compare=hash",
            "--results",
            "results.jsonl",
            "-v",
        ];
        if dry_run {
            args.push("--dry-run");
        }
        let before = server.requests.load(Ordering::Relaxed);
        let out = server.cp(temp.path(), &args);
        assert!(out.status.success(), "{}", output_text(&out));
        let records = parsed_results(temp.path());
        let traces: Vec<_> = records.iter().filter(|r| r["type"] == "trace").collect();
        assert_eq!(traces.len(), usize::from(expect_trace), "{records:?}");
        let summary = match (dry_run, expect_trace) {
            (true, true) => "Would update metadata on 1 object",
            (false, _) => "Updated metadata on 1 object",
            (true, false) => "Up to date",
        };
        assert!(output_text(&out).contains(summary), "{}", output_text(&out));
        if expect_trace {
            assert_eq!(traces[0]["reason"], "metadata_differs");
            assert_eq!(traces[0]["src"], entry["src"]);
            assert_eq!(traces[0]["dst"], entry["dst"]);
            assert_eq!(traces[0]["action"], "transfer_file");
            assert!(output_text(&out).contains("update metadata"));
        }
        assert_eq!(records.last().unwrap()["files_unchanged"], 1);
        assert_eq!(records.last().unwrap()["bytes_transferred"], 0);
        // The discovery HEAD supplies the metadata and stored content hash.
        assert_eq!(server.requests.load(Ordering::Relaxed) - before, 1);
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(
            meta.mode() & 0o7777,
            if expect_trace { 0o600 } else { 0o640 }
        );
        assert_eq!((meta.mtime(), meta.mtime_nsec()), (1700000000, 0));
        std::fs::remove_file(temp.path().join("results.jsonl")).unwrap();
    }
}

#[test]
fn parallel_listing_failure_stops_copy_and_removal_before_mutation() {
    for command in ["cp", "rm"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("parallel-listing-failure");
        let mut process = server.command_for(temp.path(), command);
        process.args(["--s3-endpoint", &server.address]);
        if command == "cp" {
            // A download to a new directory begins before everything is listed.
            std::fs::create_dir(temp.path().join("out")).unwrap();
            process.args([
                "--from",
                "s3://bucket",
                "--srcs-in",
                "tree",
                "--into",
                "out",
            ]);
        } else {
            process.args(["--on", "s3://bucket", "--srcs-in", "tree"]);
        }
        let output = process.capture_output().unwrap();
        assert!(!output.status.success(), "{}", output_text(&output));
        assert!(
            output_text(&output).contains("403"),
            "{}",
            output_text(&output)
        );
        assert!(!temp.path().join("out/a/file").exists());
    }
}

/// Lists `tree/` in order, but other prefixes and what comes after a key in
/// reverse: once a divided listing has handed keys over, it must list the prefix
/// again one request at a time. `starts` counts the listings of `tree/` begun. With
/// `parts-prefix-policy`, a policy refuses every prefix but `tree/` instead.
fn serve_unordered_parts(
    socket: &mut TcpStream,
    method: &str,
    first: &str,
    starts: &AtomicUsize,
    fault: &str,
) {
    if method == "HEAD" {
        if first.starts_with("HEAD /bucket/tree ") {
            reply_and_stay(socket, 404, &[], b"", true);
        } else {
            let fields = [
                ("Content-Length".into(), "1".into()),
                ("ETag".into(), "\"source\"".into()),
            ];
            reply_and_stay(socket, 200, &fields, b"", true);
        }
        return;
    }
    assert!(first.contains("list-type=2"), "{first}");
    let target = first.split_whitespace().nth(1).unwrap();
    let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let prefix = query["prefix"].as_ref();
    let delimiter = query.contains_key("delimiter");
    if fault == "parts-prefix-policy" && prefix != "tree/" {
        reply_and_stay(
            socket,
            403,
            &[],
            b"<Error><Code>AccessDenied</Code></Error>",
            false,
        );
        return;
    }
    let mut items: Vec<String> = (0..40)
        .flat_map(|d| (0..300).map(move |i| format!("tree/d{d:02}/{i:04}")))
        .filter(|key| key.starts_with(prefix))
        .map(|key| match key[prefix.len()..].find('/') {
            Some(slash) if delimiter => key[..prefix.len() + slash + 1].to_owned(),
            _ => key,
        })
        .collect();
    items.dedup();
    // A token counts the items of the listing before the page.
    let start: usize = match (query.get("continuation-token"), query.get("start-after")) {
        (Some(token), _) => token.parse().unwrap(),
        (_, Some(after)) => items.partition_point(|item| **item <= **after),
        _ => 0,
    };
    let next = (items.len() > start + 1000).then_some(start + 1000);
    let mut page: Vec<_> = items.iter().skip(start).take(1000).collect();
    let part = prefix != "tree/" || query.contains_key("start-after");
    if !part && !delimiter && start == 0 {
        starts.fetch_add(1, Ordering::Relaxed);
    }
    if part && !delimiter && fault == "parts-unordered" {
        page.reverse();
    }
    if !part && start == 1000 {
        // The parts are there first.
        thread::sleep(Duration::from_millis(200));
    }
    let body = page
        .iter()
        .map(|item| {
            if item.ends_with('/') {
                format!("<CommonPrefixes><Prefix>{item}</Prefix></CommonPrefixes>")
            } else {
                format!("<Contents><Key>{item}</Key><Size>1</Size></Contents>")
            }
        })
        .collect::<String>();
    let body = format!(
        "<ListBucketResult><IsTruncated>{}</IsTruncated>{}{body}</ListBucketResult>",
        next.is_some(),
        next.map(|token| format!("<NextContinuationToken>{token}</NextContinuationToken>"))
            .unwrap_or_default()
    );
    reply_and_stay(socket, 200, &[], body.as_bytes(), false);
}

// Release builds cannot divide a listing at a loopback endpoint.
#[cfg(debug_assertions)]
#[test]
fn find_lists_a_prefix_only_its_own_listing_may_list() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("parts-prefix-policy");
    let find = |divide: bool, more: &[&str]| {
        let process = server.command_for(temp.path(), "cp");
        let mut command = Command::new(process.get_program());
        for (name, value) in process.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command.current_dir(temp.path());
        command.env("SYQ_TEST_S3_ORDERED_LISTINGS", "1");
        if divide {
            command.env("SYQ_TEST_S3_DIVIDE_LISTINGS", "1");
        } else {
            command.env_remove("SYQ_TEST_S3_DIVIDE_LISTINGS");
        }
        command.args([
            "find",
            "--on",
            "s3://bucket",
            "tree/",
            "--s3-region",
            "us-east-1",
            "--s3-header",
            "X-Tigris-Consistent: true",
            "--s3-endpoint",
            &server.address,
        ]);
        command.args(more).capture_output().unwrap()
    };
    // 12,000 keys in 40 directories.
    let complete = 12_000 + 40;
    // Ranges only need the prefix itself. But with directories to ignore, divided
    // into parts, or listed by directory where the store's order is
    // unknown, a narrower listing is refused. With nothing printed, the
    // listing starts over one page at a time; otherwise the error says what
    // to do.
    for divide in [true, false] {
        let output = find(divide, &[]);
        assert!(output.status.success(), "{}", output_text(&output));
        let found = String::from_utf8_lossy(&output.stdout);
        let names: std::collections::BTreeSet<_> = found.lines().collect();
        let counts = (found.lines().count(), names.len());
        assert_eq!(counts, (complete, complete));
        let output = find(divide, &["--ignore", "none/"]);
        if output.status.success() {
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).lines().count(),
                complete
            );
        } else {
            assert!(
                output_text(&output).contains("--performance-tuning s3-requests=1"),
                "{}",
                output_text(&output)
            );
        }
        let whole = ["--ignore", "none/", "--performance-tuning", "s3-requests=1"];
        let output = find(divide, &whole);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).lines().count(),
            complete
        );
    }
}

// Release builds cannot divide a listing at a loopback endpoint.
#[cfg(debug_assertions)]
#[test]
fn a_divided_listing_out_of_order_is_listed_again_whole() {
    for command in ["cp", "rm"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("parts-unordered");
        let mut process = server.command_for(temp.path(), command);
        // The test server is not AWS; debug builds let it divide.
        process.env("SYQ_TEST_S3_DIVIDE_LISTINGS", "1");
        process.args([
            "--s3-endpoint",
            &server.address,
            "--dry-run",
            "--results",
            "results.ndjson",
        ]);
        if command == "cp" {
            process.args([
                "--from",
                "s3://bucket",
                "--srcs-in",
                "tree",
                "--into",
                "out",
            ]);
        } else {
            process.args(["--on", "s3://bucket", "--srcs-in", "tree"]);
        }
        let output = process.capture_output().unwrap();
        assert!(
            output.status.success(),
            "{command}: {}",
            output_text(&output)
        );
        // In ranges, in parts, and then whole.
        let listings = server.probes.load(Ordering::Relaxed);
        assert_eq!(listings, 3, "{command}");
        let (key, kind) = if command == "cp" {
            ("src", "trace")
        } else {
            ("path", "removal_trace")
        };
        let actual: std::collections::BTreeSet<String> =
            std::fs::read_to_string(temp.path().join("results.ndjson"))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|record| record["type"] == kind)
                .map(|record| record[key]["value"].as_str().unwrap().to_owned())
                .collect();
        let expected: std::collections::BTreeSet<_> = (0..40)
            .flat_map(|d| (0..300).map(move |i| format!("tree/d{d:02}/{i:04}")))
            .collect();
        assert!(
            actual == expected,
            "{command}: {} of {} objects",
            actual.len(),
            expected.len()
        );
    }
}

/// An ignored first directory makes a filtered copy probe with a
/// delimiter (denied by one policy) and then list its other child
/// (denied by the other). S3 removal has no discovery-concurrency override,
/// and one request slot still lets a filtered copy probe past ignored
/// directories.
fn assert_parallel_listing_policy(command: &str, ignore: bool, fault: &'static str) {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start(fault);
    let template = server.command_for(temp.path(), command);
    let mut process = Command::new(template.get_program());
    process.current_dir(temp.path());
    for (name, value) in template.get_envs() {
        if let Some(value) = value {
            process.env(name, value);
        } else {
            process.env_remove(name);
        }
    }
    process.args(template.get_args().map(|arg| {
        if fault == "parallel-serial" && arg == "s3-parts-per-object=3" {
            std::ffi::OsStr::new("s3-parts-per-object=1")
        } else {
            arg
        }
    }));
    process.args([
        "--s3-endpoint",
        &server.address,
        "--dry-run",
        "--results",
        "results.ndjson",
    ]);
    if command == "cp" {
        process.args([
            "--from",
            "s3://bucket",
            "--srcs-in",
            "tree",
            "--into",
            "out",
        ]);
        if ignore {
            process.args(["--ignore", "a/"]);
        }
    } else {
        process.args(["--on", "s3://bucket", "--srcs-in", "tree"]);
    }
    let output = process.capture_output().unwrap();
    assert!(
        output.status.success(),
        "{command}/{fault}: {}",
        output_text(&output)
    );
    let records: Vec<serde_json::Value> =
        std::fs::read_to_string(temp.path().join("results.ndjson"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    let key = if command == "cp" { "src" } else { "path" };
    let kind = if command == "cp" {
        "trace"
    } else {
        "removal_trace"
    };
    let actual: Vec<_> = records
        .iter()
        .filter(|record| record["type"] == kind)
        .map(|record| record[key]["value"].as_str().unwrap())
        .collect();
    let expected: std::collections::BTreeSet<_> = (if ignore { 2000 } else { 0 }..4000)
        .map(|i| format!("tree/{}/{i:04}", if i < 2000 { "a" } else { "b" }))
        .collect();
    assert_eq!(actual.len(), expected.len());
    if ignore {
        let terminal = records.last().unwrap();
        assert_eq!(terminal["files_excluded"], 1, "{fault}: {terminal}");
    }
    assert_eq!(
        actual
            .into_iter()
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>(),
        expected
    );
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_cp_prefix() {
    assert_parallel_listing_policy("cp", false, "parallel-prefix-policy");
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_cp_delimiter() {
    assert_parallel_listing_policy("cp", false, "parallel-delimiter-policy");
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_cp_serial() {
    assert_parallel_listing_policy("cp", false, "parallel-serial");
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_cp_ignore_prefix() {
    assert_parallel_listing_policy("cp", true, "parallel-prefix-policy");
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_cp_ignore_delimiter(
) {
    assert_parallel_listing_policy("cp", true, "parallel-delimiter-policy");
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_rm_prefix() {
    assert_parallel_listing_policy("rm", false, "parallel-prefix-policy");
}

#[test]
fn parallel_listing_preserves_exact_prefix_permissions_and_explicit_concurrency_rm_delimiter() {
    assert_parallel_listing_policy("rm", false, "parallel-delimiter-policy");
}

#[test]
fn s3_prune_before_finishes_deleting_before_uploading() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("source")).unwrap();
    std::fs::write(temp.path().join("source/file"), b"payload").unwrap();
    let server = Server::start("prune-timing-before");
    let output = server.cp(
        temp.path(),
        &[
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "mirror",
            "--prune-before",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
}
