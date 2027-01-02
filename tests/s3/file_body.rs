//! Ordinary file uploads through the SDK body that reads the file in pooled
//! chunks. syq uses it unless a control request answered in under 3 ms, so
//! these servers answer control requests slowly.
use super::*;

const CONTROL_DELAY: Duration = Duration::from_millis(10);

/// `fault` is `file-body-<case>:<source directory>`; an object's file is the
/// last segment of its key in that directory.
pub(super) fn serve(
    socket: &mut TcpStream,
    fault: &str,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    gate: &(AtomicBool, AtomicBool),
) {
    let (case, directory) = fault.split_once(':').unwrap();
    let path = target.split('?').next().unwrap();
    match method {
        "HEAD" => {
            thread::sleep(CONTROL_DELAY);
            reply(socket, 404, &[], b"", true);
            return;
        }
        "GET" => {
            assert!(target.contains("list-type="), "{target}");
            thread::sleep(CONTROL_DELAY);
            let listing = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
            reply(socket, 200, &[], listing, false);
            return;
        }
        _ => assert_eq!(method, "PUT", "{target}"),
    }
    let length: usize = headers["content-length"].parse().unwrap();
    let source = Path::new(directory).join(path.rsplit('/').next().unwrap());
    if matches!(case, "file-body-shrink" | "file-body-change") {
        // At once, since the connection may take in the whole body.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .unwrap();
        if case == "file-body-shrink" {
            file.set_len(1024 * 1024).unwrap();
        } else {
            use std::os::unix::fs::FileExt;
            file.write_all_at(&[CHANGED], length as u64 - 1).unwrap();
        }
        // Record whether a whole body still arrived, unless syq was faster and
        // had read all of it before.
        let mut body = Vec::new();
        let _ = (&mut *socket).take(length as u64).read_to_end(&mut body);
        if body.len() == length {
            gate.1.store(body != patterned(length), Ordering::Release);
            reply(socket, 200, &[("ETag".into(), "\"x\"".into())], b"", false);
        }
        return;
    }
    if case == "file-body-mapped-once" && source.ends_with("mapped") {
        let mut body = vec![0; length];
        socket.read_exact(&mut body).unwrap();
        if gate.0.swap(true, Ordering::AcqRel) {
            // What it was when it was hashed.
            assert!(body[1] != CHANGED);
            reply(socket, 200, &[("ETag".into(), "\"x\"".into())], b"", false);
            return;
        }
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while std::fs::read(&source).unwrap() == body {
            assert!(std::time::Instant::now() < until, "nobody changed it");
            thread::sleep(Duration::from_millis(1));
        }
        let error = b"<Error><Code>SlowDown</Code></Error>";
        reply(socket, 500, &[], error, false);
        return;
    }
    let expected = std::fs::read(&source).unwrap();
    match case {
        "file-body-cut-once" if !gate.0.swap(true, Ordering::AcqRel) => {
            // Drop the connection part-way through the first body.
            let mut start = vec![0; 1024 * 1024];
            socket.read_exact(&mut start).unwrap();
            assert_eq!(start, expected[..start.len()]);
            let _ = socket.shutdown(std::net::Shutdown::Both);
            return;
        }
        _ => {}
    }
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    assert!(body == expected, "{target}: the body differs from the file");
    match case {
        "file-body-busy-once" if !gate.0.swap(true, Ordering::AcqRel) => {
            let error = b"<Error><Code>SlowDown</Code></Error>";
            reply(socket, 503, &[], error, false);
            return;
        }
        "file-body-each-once" if std::fs::File::create_new(seen(&source)).is_ok() => {
            reply(socket, 500, &[], b"", false);
            return;
        }
        "file-body-checksum" => {
            if let Some(md5) = headers.get("content-md5") {
                assert_eq!(*md5, content_md5(&body));
            } else {
                assert!(
                    !gate.0.swap(true, Ordering::AcqRel),
                    "uploaded again without Content-MD5"
                );
                reply_checksum_required(socket);
                return;
            }
        }
        _ => {}
    }
    gate.1.store(true, Ordering::Release);
    reply(socket, 200, &[("ETag".into(), "\"x\"".into())], b"", false);
}

/// Is there once the server has had this file.
fn seen(source: &Path) -> std::path::PathBuf {
    let name = source.file_name().unwrap().to_str().unwrap();
    source
        .parent()
        .unwrap()
        .with_file_name(format!("{name}-seen"))
}

/// Larger than the single-request files syq keeps in memory between hashing
/// and sending them, so the body reads the file.
const STREAMED: usize = 9 << 20;

fn patterned(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A byte that `patterned` never has.
const CHANGED: u8 = 255;

fn start(case: &str, temp: &Path) -> Server {
    let fault = format!("file-body-{case}:{}", temp.join("source").display());
    std::fs::create_dir(temp.join("source")).unwrap();
    Server::start(Box::leak(fault.into_boxed_str()))
}

/// Uploads `source/object`, larger than a pooled chunk and than the bodies
/// syq reads into memory, as one PutObject.
fn upload_command(server: &Server, temp: &Path, retries: u32) -> Command {
    let mut command = server.command_with_part_size(temp, retries, false);
    command
        .env("SYQ_S3_DIAGNOSTICS", "1")
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=64M"])
        .args(["source/object", "--to", "s3://bucket", "--as", "object"]);
    command
}

fn upload(server: &Server, temp: &Path, retries: u32) -> Output {
    upload_command(server, temp, retries)
        .capture_output()
        .unwrap()
}

/// A failed attempt, whether cut off mid-body or refused after it, resends
/// the whole file from its first byte.
#[test]
fn s3_file_body_retries_resend_the_file_from_the_start() {
    for case in ["cut-once", "busy-once"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = start(case, temp.path());
        std::fs::write(temp.path().join("source/object"), patterned(STREAMED | 5)).unwrap();
        let output = upload(&server, temp.path(), 1);
        assert!(output.status.success(), "{case}: {}", output_text(&output));
        assert!(server.gate.1.load(Ordering::Acquire), "{case}");
        // HEAD, then the failed and the resent PUT.
        assert_eq!(server.requests.load(Ordering::Relaxed), 3, "{case}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        // The HEAD is the only control request.
        let control = stderr
            .lines()
            .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
            .map(|trace| serde_json::from_str::<serde_json::Value>(trace).unwrap())
            .and_then(|trace| {
                trace["events"]
                    .as_array()?
                    .iter()
                    .find(|event| event["operation"] == "HeadObject")?["headers_s"]
                    .as_f64()
            })
            .unwrap_or_else(|| panic!("{case}: no control latency: {stderr}"));
        assert!(control >= 0.003, "{case}: took the synchronous path");
    }
}

/// Uploads `files` of a megabyte each. From 64 on, they do not stay in memory once they are
/// sent, where syq can tell that.
fn upload_many(server: &Server, temp: &Path, files: &[String]) -> Output {
    for file in files {
        std::fs::write(temp.join("source").join(file), patterned(1 << 20)).unwrap();
    }
    server
        .command_with_part_size(temp, 3, false)
        .args(["--s3-endpoint", &server.address])
        .args([
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "new",
        ])
        .capture_output()
        .unwrap()
}
fn names(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("file-{i}")).collect()
}

/// Another attempt reads a file again that has left memory. If there is no room for all of them
/// at once, some wait.
#[test]
fn another_attempt_reads_a_file_that_has_left_memory() {
    for (case, files, again) in [
        ("cut-once", 80, 1),
        ("busy-once", 80, 1),
        ("busy-once", 20, 1),
        ("each-once", 100, 100),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = start(case, temp.path());
        let output = upload_many(&server, temp.path(), &names(files));
        let case = format!("{case} {files}");
        assert!(output.status.success(), "{case}: {}", output_text(&output));
        // A listing, and one file or all of them twice.
        let requests = server.requests.load(Ordering::Relaxed);
        assert_eq!(requests, 1 + files + again, "{case}");
    }
}

/// A program can change a file that it has mapped, and its times don't tell. Another attempt
/// would store that with the hash of what was there before.
#[cfg(target_os = "linux")]
#[test]
fn another_attempt_sends_only_what_was_hashed() {
    use std::os::fd::AsRawFd as _;
    for (files, fails) in [(80, true), (20, false)] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = start("mapped-once", temp.path());
        let length = 1 << 20;
        let path = temp.path().join("source/mapped");
        std::fs::write(&path, patterned(length)).unwrap();
        let file = std::fs::File::options().read(true).write(true).open(&path);
        let file = file.unwrap();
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
        // From here on, this page can be written without a word to the filesystem.
        mapped[0] = CHANGED;
        let output = thread::scope(|scope| {
            let names = names(files);
            let (server, temp) = (&server, temp.path());
            let upload = scope.spawn(move || upload_many(server, temp, &names));
            while !server.gate.0.load(Ordering::Acquire) && !upload.is_finished() {
                thread::sleep(Duration::from_millis(1));
            }
            mapped[1] = CHANGED;
            upload.join().unwrap()
        });
        // SAFETY: nothing uses the mapping any more.
        unsafe { libc::munmap(mapped.as_mut_ptr().cast(), length) };
        let text = output_text(&output);
        // In a small batch, what was hashed has stayed in memory.
        assert_eq!(!output.status.success(), fails, "{files}: {text}");
        let says = text.contains("source changed during S3 copy");
        assert_eq!(says, fails, "{files}: {text}");
        let sent = files + 2 + usize::from(!fails);
        assert_eq!(server.requests.load(Ordering::Relaxed), sent, "{files}");
    }
}

/// The diagnostics also have the attempts that get no answer.
#[test]
fn s3_diagnostics_tell_of_an_attempt_without_an_answer() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = start("cut-once", temp.path());
    std::fs::write(temp.path().join("source/object"), patterned(STREAMED)).unwrap();
    let output = upload(&server, temp.path(), 1);
    assert!(output.status.success(), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let trace = stderr
        .lines()
        .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
        .unwrap();
    let trace: serde_json::Value = serde_json::from_str(trace).unwrap();
    let events = trace["events"].as_array().unwrap().iter();
    let puts: Vec<_> = events.filter(|e| e["operation"] == "PutObject").collect();
    let [cut, whole] = puts[..] else {
        panic!("two attempts: {trace}")
    };
    assert_eq!(cut["error"], "connection_lost", "{trace}");
    assert_eq!(cut["request_bytes"], STREAMED, "{trace}");
    assert!(cut["elapsed_s"].is_f64() && cut["status"].is_null());
    assert_eq!(whole["status"], 200, "{trace}");
    assert_eq!(trace["events_left_out"], serde_json::json!({}));
}

/// The body agrees with the Content-MD5 syq sends: added after a rejection
/// over HTTPS, and from the first request over plain HTTP.
#[test]
fn s3_file_body_matches_its_content_md5() {
    for plain_http in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = start("checksum", temp.path());
        std::fs::write(temp.path().join("source/object"), patterned(STREAMED | 3)).unwrap();
        let mut command = upload_command(&server, temp.path(), 0);
        if plain_http {
            command.env_remove(TREAT_HTTP_AS_HTTPS);
        }
        let output = command.capture_output().unwrap();
        assert!(
            output.status.success(),
            "{plain_http}: {}",
            output_text(&output)
        );
        assert!(server.gate.1.load(Ordering::Acquire), "{plain_http}");
        // Release builds ignore the HTTPS override and send it at once.
        let rejected = !plain_http && cfg!(debug_assertions);
        assert_eq!(
            server.gate.0.load(Ordering::Acquire),
            rejected,
            "{plain_http}"
        );
    }
}

/// A source that shrinks or changes while its body is read fails the upload
/// before the destination receives the whole body.
#[test]
fn s3_file_body_fails_when_the_source_changes() {
    for case in ["shrink", "change"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = start(case, temp.path());
        let source = temp.path().join("source/object");
        std::fs::write(&source, patterned(32 << 20)).unwrap();
        // Writing within the clock tick of creation could leave the
        // timestamps unchanged; start from an old modification time.
        std::fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1 << 30))
            .unwrap();
        let output = upload(&server, temp.path(), 1);
        assert!(!output.status.success(), "{case}: {}", output_text(&output));
        assert!(
            output_text(&output).contains("source changed during S3 copy"),
            "{case}: {}",
            output_text(&output)
        );
        assert!(
            !server.gate.1.load(Ordering::Acquire),
            "{case}: the destination received a whole body"
        );
    }
}

/// A bandwidth limit still spaces the requests that carry file bodies.
#[test]
fn s3_file_body_uploads_follow_the_bandwidth_limit() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = start("paced", temp.path());
    for name in ["first", "second"] {
        std::fs::write(temp.path().join("source").join(name), patterned(STREAMED)).unwrap();
    }
    let started = std::time::Instant::now();
    let output = server
        .command_with_part_size(temp.path(), 0, false)
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-part-size=64M"])
        .arg("--resource-limits=bandwidth=9M")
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
    let elapsed = started.elapsed();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.1.load(Ordering::Acquire));
    // 18 MiB at 9 MiB/s: the second body waits about a second.
    assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
}

/// The highest number of upload bytes held in memory at once, from the
/// diagnostics trace.
fn held_bytes(output: &Output) -> u64 {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let trace = stderr
        .lines()
        .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
        .map(|trace| serde_json::from_str::<serde_json::Value>(trace).unwrap())
        .unwrap_or_else(|| panic!("no diagnostics: {stderr}"));
    trace["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["phase"] == "upload_buffers")
        .map(|event| event["live_bytes"].as_u64().unwrap())
        .max()
        .unwrap_or(0)
}

/// On any endpoint, a single-request file of up to 8 MiB is sent from the
/// bytes that hashed it rather than read again; a larger one is read from
/// the file to send it.
#[test]
fn s3_small_enough_uploads_are_sent_from_the_hashing_read() {
    for (size, reserved) in [
        (3 << 20 | 5, 4 << 20),
        (8 << 20, 8 << 20),
        ((8 << 20) + 1, 0),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = start("held", temp.path());
        std::fs::write(temp.path().join("source/object"), patterned(size)).unwrap();
        let output = upload(&server, temp.path(), 0);
        assert!(output.status.success(), "{size}: {}", output_text(&output));
        assert!(server.gate.1.load(Ordering::Acquire), "{size}");
        assert_eq!(held_bytes(&output), reserved, "{size}");
    }
}
