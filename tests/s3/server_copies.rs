//! Copies between an SSH server and a bucket, typed on a third machine. That
//! machine starts the copy on the server and signs its storage requests. A
//! stand-in for ssh runs the server's command here without this machine's
//! storage credentials, so every request that reaches the fixture must be a
//! URL this machine signed.
use super::*;

const OBJECT: &[u8] = b"an object for the server\n";

/// `fault` is `from-server-<case>:<directory>`. Uploaded bodies are kept in
/// the directory under their keys' last segments; `request-log` there lists
/// every request.
pub(super) fn serve(
    socket: &mut TcpStream,
    fault: &str,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    gate: &(AtomicBool, AtomicBool),
) {
    let (case, directory) = fault.split_once(':').unwrap();
    let directory = Path::new(directory);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let field = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
    };
    {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join("request-log"))
            .unwrap();
        // A listing's line ends with the prefix it lists.
        let prefix = field("list-type")
            .map(|_| {
                format!(
                    " prefix={}",
                    field("prefix").unwrap_or("").replace("%2F", "/")
                )
            })
            .unwrap_or_default();
        // One write, so that concurrent requests keep their own lines.
        log.write_all(format!("{method} {path}{prefix}\n").as_bytes())
            .unwrap();
    }
    // The server holds no credentials: it can only send what was signed.
    assert!(
        !headers.contains_key("authorization"),
        "{method} {target}: the server signed a request itself"
    );
    assert!(
        field("X-Amz-Signature").is_some(),
        "{method} {target}: not a signed URL"
    );
    let expires: u64 = field("X-Amz-Expires").unwrap().parse().unwrap();
    // As long as the URLs any --auth-from copy gets.
    assert!(
        (7 * 24 * 60 * 60 - 3600..=7 * 24 * 60 * 60).contains(&expires),
        "signed for {expires} seconds"
    );
    // The command's header reached the server over the signing session.
    assert_eq!(
        headers.get("x-tigris-consistent").map(String::as_str),
        Some("true")
    );
    let fields = vec![
        ("ETag".to_owned(), "\"fixture\"".to_owned()),
        (
            "Last-Modified".to_owned(),
            "Wed, 01 Jan 2020 00:00:00 GMT".to_owned(),
        ),
    ];
    match method {
        "HEAD" if case.starts_with("from-server-prune-skip") && path == "/bucket/backup/a" => {
            let mut fields = fields;
            fields.push(("Content-Length".into(), (2 << 20).to_string()));
            reply(socket, 200, &fields, b"", true)
        }
        "HEAD" if case == "from-server-prune-conflict" && path == "/bucket/backup/a" => {
            reply(socket, 200, &fields, b"", true)
        }
        "HEAD" if path == "/bucket/stored/object" => {
            let mut fields = fields;
            fields.push(("Content-Length".into(), OBJECT.len().to_string()));
            reply(socket, 200, &fields, b"", true)
        }
        "HEAD" if case == "from-server-many" && path.ends_with(|last: char| last.is_ascii_digit()) => {
            let mut fields = fields;
            fields.push(("Content-Length".into(), "1".into()));
            reply(socket, 200, &fields, b"", true)
        }
        "HEAD" => reply(socket, 404, &[], b"", true),
        "GET" if case == "from-server-report" && query.contains("list-type=2") => reply(
            socket, 200, &[],
            format!("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>stored/object</Key><Size>{}</Size></Contents></ListBucketResult>", OBJECT.len()).as_bytes(),
            false,
        ),
        "GET" if case.starts_with("from-server-prune") && query.contains("list-type=2") => {
            let count = if matches!(case, "from-server-prune" | "from-server-prune-skip") { 1 } else { 192 };
            let mut list = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
            if case == "from-server-prune-conflict" {
                list.push_str("<Contents><Key>backup/a</Key><Size>0</Size></Contents>");
            }
            if case.starts_with("from-server-prune-skip") {
                list.push_str("<Contents><Key>backup/a</Key><Size>2097152</Size></Contents>");
            }
            for n in 0..count {
                list.push_str(&format!("<Contents><Key>backup/extra{n}</Key><Size>1</Size></Contents>"));
            }
            list.push_str("</ListBucketResult>");
            reply(socket, 200, &[], list.as_bytes(), false);
        }
        "DELETE" if case.starts_with("from-server-prune") => {
            assert!(path.starts_with("/bucket/backup/extra"));
            reply(socket, 204, &[], b"", false);
        }
        "GET" if case == "from-server-many" && query.contains("list-type=2") => {
            // Two pages, and no request for a range of them.
            assert!(field("start-after").is_none());
            let (next, objects) = match field("continuation-token") {
                None => ("<NextContinuationToken>1</NextContinuationToken>", 0..1000),
                Some(_) => ("", 1000..1500),
            };
            let more = !next.is_empty();
            let objects: String = objects
                .map(|n| format!("<Contents><Key>stored/{n:04}</Key><Size>1</Size></Contents>"))
                .collect();
            let list = format!("<ListBucketResult><IsTruncated>{more}</IsTruncated>{next}{objects}</ListBucketResult>");
            reply(socket, 200, &[], list.as_bytes(), false);
        }
        "GET" if query.contains("list-type=2") => reply(
            socket,
            200,
            &[],
            b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            false,
        ),
        "GET" => {
            assert_eq!(path, "/bucket/stored/object");
            reply(socket, 200, &fields, OBJECT, false)
        }
        "POST" if case == "from-server-reopen" && field("uploads").is_some() => {
            // Hashing is done. Remove the source before returning the new upload ID.
            std::fs::remove_file(directory.parent().unwrap().join("server-home/large")).unwrap();
            reply(socket, 200, &[],
                b"<InitiateMultipartUploadResult><UploadId>prepared</UploadId></InitiateMultipartUploadResult>", false);
        }
        "DELETE" if case == "from-server-reopen" => {
            assert_eq!(field("uploadId"), Some("prepared"));
            reply(socket, 204, &[], b"", false);
        }
        "PUT" => {
            let length: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; length];
            let received = socket.read_exact(&mut body);
            if case == "from-server-hold" {
                // The copy can be killed while it sends another upload.
                if received.is_err() {
                    return;
                }
                // Say an upload is in flight, and keep it there.
                gate.0.store(true, Ordering::Release);
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while !gate.1.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(5));
                }
                return;
            }
            received.unwrap();
            // A key ending in a slash marks a directory.
            if let Some(name) = path.rsplit('/').next().filter(|name| !name.is_empty()) {
                std::fs::write(directory.join(name), body).unwrap();
            }
            reply(socket, 200, &fields, b"", false)
        }
        _ => panic!("unexpected {method} {target}"),
    }
}

struct Lab {
    // Ends first, as it keeps a log in the directory.
    server: Server,
    temp: tempfile::TempDir,
}

impl Lab {
    fn start(case: &str) -> Self {
        let temp = crate::test_support::tempdir().unwrap();
        let stored = temp.path().join("stored-by-fixture");
        std::fs::create_dir(&stored).unwrap();
        let fault = format!("from-server-{case}:{}", stored.display());
        // Stands in for ssh: drops its options and the host, then runs the
        // command as the server would, with no storage credentials and its
        // process ID on record.
        executable::write_executable(
            &temp.path().join("bin/ssh"),
            br#"#!/bin/sh
if [ -n "${LAB_SSH_FAILS:-}" ]; then
    echo 'ssh: connect to host server: refused' >&2
    exit 255
fi
while [ "$#" -gt 0 ]; do
    case "$1" in
        -O) exit 1 ;;
        -o|-l|-p|-S) shift 2 ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
cd "$LAB_SERVER_HOME" || exit 1
echo "$$" > "$LAB_SERVER_HOME/copy.pid"
exec /bin/sh -c "$1"
"#,
            0o755,
        );
        std::fs::create_dir_all(temp.path().join("server-home/dataset/sub")).unwrap();
        std::fs::write(temp.path().join("server-home/dataset/a"), b"first\n").unwrap();
        std::fs::write(temp.path().join("server-home/dataset/sub/b"), b"second\n").unwrap();
        Self {
            server: Server::start(Box::leak(fault.into_boxed_str())),
            temp,
        }
    }
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.temp.path().join(name)
    }
    fn command(&self, program: &Path) -> Command {
        self.command_at(program, &self.server.address)
    }
    fn command_at(&self, program: &Path, endpoint: &str) -> Command {
        let mut command = self.server.command(self.temp.path());
        command
            .args(["--s3-endpoint", endpoint])
            .args(["--rsh", self.path("bin/ssh").to_str().unwrap()])
            .args(["--syq-path", program.to_str().unwrap()])
            .env("LAB_SERVER_HOME", self.path("server-home"));
        command
    }
    fn run(&self, args: &[&str]) -> Output {
        self.command(Path::new(env!("CARGO_BIN_EXE_syq")))
            .args(args)
            .capture_output()
            .unwrap()
    }
    fn requests(&self) -> String {
        std::fs::read_to_string(self.path("stored-by-fixture/request-log")).unwrap_or_default()
    }
}

const UPLOAD: &[&str] = &[
    "--from",
    "server",
    "--srcs-in",
    "dataset",
    "--to",
    "s3://bucket",
    "--into",
    "backup",
];

#[test]
fn a_separately_authorized_upload_can_fit_the_whole_small_batch() {
    let lab = Lab::start("ok");
    let large = vec![b'x'; 1 << 20];
    std::fs::write(lab.path("server-home/dataset/large"), &large).unwrap();
    let tuning = ["--performance-tuning", "s3-objects=257,s3-requests=257"];
    let output = lab.run(&[UPLOAD, &tuning].concat());
    assert!(output.status.success(), "{}", output_text(&output));
    for name in ["a", "sub/b", "large"] {
        let local = lab.path(&format!("server-home/dataset/{name}"));
        let stored = lab
            .path("stored-by-fixture")
            .join(local.file_name().unwrap());
        assert_eq!(
            std::fs::read(local).unwrap(),
            std::fs::read(stored).unwrap()
        );
    }
}

#[test]
fn a_separately_authorized_upload_can_fit_the_whole_small_batch_before_pruning() {
    let lab = Lab::start("prune");
    let large = vec![b'x'; 1 << 20];
    std::fs::write(lab.path("server-home/dataset/large"), &large).unwrap();
    let tuning = [
        "--performance-tuning",
        "s3-objects=257,s3-requests=257",
        "--prune-before",
    ];
    let output = lab.run(&[UPLOAD, &tuning].concat());
    assert!(output.status.success(), "{}", output_text(&output));
    let requests = lab.requests();
    let writes = requests
        .lines()
        .filter(|line| line.starts_with("PUT ") || line.starts_with("DELETE "))
        .collect::<Vec<_>>();
    assert_eq!(
        writes.first(),
        Some(&"DELETE /bucket/backup/extra0"),
        "{requests}"
    );
    assert!(
        writes[1..].iter().all(|l| l.starts_with("PUT ")),
        "{requests}"
    );
    assert_eq!(
        std::fs::read(lab.path("stored-by-fixture/large")).unwrap(),
        large
    );
}

fn upload_with_limited_descriptors(
    lab: &Lab,
    options: &[&str],
    size: u64,
    limit: libc::rlim_t,
) -> Output {
    std::fs::File::create(lab.path("server-home/dataset/large"))
        .unwrap()
        .set_len(size)
        .unwrap();
    let mut command = lab.command(Path::new(env!("CARGO_BIN_EXE_syq")));
    command.args(UPLOAD).args([
        "--performance-tuning",
        "s3-objects=257,s3-requests=257",
        "--prune-before",
    ]);
    nofile::set_child_nofile_limit(&mut command, limit);
    command.args(options).capture_output().unwrap()
}

/// Before pruning, a copy can have to look at its source once more, if that was listed in
/// ranges. Nothing is signed any more by then, so a signed copy that prunes lists it in
/// another way.
#[test]
fn a_signed_download_that_prunes_does_not_list_in_ranges() {
    let lab = Lab::start("many");
    std::fs::create_dir(lab.path("server-home/restored")).unwrap();
    std::fs::write(lab.path("server-home/restored/extra"), "x").unwrap();
    let mut command = lab.command(Path::new(env!("CARGO_BIN_EXE_syq")));
    let output = command
        .env("SYQ_TEST_S3_ORDERED_LISTINGS", "1")
        .args(["--from", "s3://bucket", "--srcs-in", "stored"])
        .args(["--to", "server", "--into", "restored"])
        .args(["--prune", "--dry-run"])
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}\n{}", lab.requests());
    assert!(text.contains("1 deletion planned"), "{text}");
    assert!(!lab.requests().contains("stored/extra"));
}

#[test]
fn an_empty_signed_upload_needs_no_worker_capacity_to_prune() {
    let lab = Lab::start("prune");
    std::fs::create_dir(lab.path("server-home/empty")).unwrap();
    let mut command = lab.command(Path::new(env!("CARGO_BIN_EXE_syq")));
    nofile::set_child_nofile_limit(&mut command, 64);
    let output = command
        .args([
            "--from",
            "server",
            "--srcs-in",
            "empty",
            "--to",
            "s3://bucket",
            "--into",
            "backup",
            "--prune-before",
            "--performance-tuning",
            "s3-objects=1,s3-requests=1",
        ])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let requests = lab.requests();
    assert!(
        requests.contains("DELETE /bucket/backup/extra0"),
        "{requests}"
    );
    assert!(!requests.contains("PUT "), "{requests}");
}

#[test]
fn a_separately_authorized_upload_leaves_room_for_delete_connections() {
    // 1,200 descriptors allow the 257 workers and the usual headroom,
    // but not the 192 connections that can stay open after deletion.
    let lab = Lab::start("prune-many");
    let output = upload_with_limited_descriptors(&lab, &[], 1 << 20, 1200);
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("capacity before pruning"), "{text}");
    let requests = lab.requests();
    assert!(
        requests.lines().any(|line| line.starts_with("GET ")),
        "{requests}"
    );
    assert!(
        requests
            .lines()
            .all(|line| line.starts_with("GET ") || line.starts_with("HEAD ")),
        "{requests}"
    );
}

/// Deletions keep to a share of the open files, but not where the user fixed
/// the number of requests.
#[test]
fn a_separately_authorized_upload_leaves_room_for_a_fixed_number_of_deletions() {
    for (tuning, refused) in [
        (
            "s3-objects=32,s3-requests=224",
            Some("capacity before pruning"),
        ),
        // The workers alone would fit many times.
        (
            "s3-objects=4,s3-requests=224",
            Some("beside 188 connections for deletions"),
        ),
        ("s3-objects=32,s3-requests=4", None),
    ] {
        let lab = Lab::start("prune-many");
        let mut command = lab.command(Path::new(env!("CARGO_BIN_EXE_syq")));
        command
            .args(UPLOAD)
            .args(["--prune-before", "--performance-tuning", tuning]);
        nofile::set_child_nofile_limit(&mut command, 256);
        let output = command.capture_output().unwrap();
        let (text, requests) = (output_text(&output), lab.requests());
        let fits = refused.is_none();
        assert_eq!(output.status.success(), fits, "{text}\n{requests}");
        assert_eq!(requests.contains("DELETE "), fits, "{requests}");
        assert_eq!(requests.contains("PUT "), fits, "{requests}");
        assert!(refused.is_none_or(|why| text.contains(why)), "{text}");
    }
}

#[test]
fn a_separately_authorized_upload_needs_no_delete_connections_after_a_conflict() {
    let lab = Lab::start("prune-conflict");
    let output = upload_with_limited_descriptors(&lab, &["--if-exists=error"], 1 << 20, 1200);
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("destination already exists: backup/a"),
        "{text}"
    );
    let requests = lab.requests();
    assert!(
        requests
            .lines()
            .any(|line| line == "PUT /bucket/backup/large"),
        "{requests}"
    );
    assert!(
        !requests.contains("DELETE ") && !requests.contains("PUT /bucket/backup/a"),
        "{requests}"
    );
}

#[test]
fn a_separately_authorized_upload_needs_no_connections_for_blocked_deletes() {
    let lab = Lab::start("prune-many");
    let output = upload_with_limited_descriptors(&lab, &["--max-delete=1"], 1 << 20, 1200);
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(25), "{text}");
    assert!(text.contains("--max-delete"), "{text}");
    let requests = lab.requests();
    assert!(
        requests.contains("PUT /bucket/backup/large") && !requests.contains("DELETE "),
        "{requests}"
    );
}

#[test]
fn a_separately_authorized_upload_checks_the_remaining_files_before_pruning() {
    // The full plan isn't a small upload. Keeping a larger file can leave
    // just the small files for the second check.
    for (case, size, limit, fits) in [
        ("prune-skip", 1 << 20, 1200, true),
        ("prune-skip-many", 1 << 20, 1200, false),
        // The small files fit in memory, but even with no open files
        // 1,024 descriptors could only admit 240 workers.
        ("prune-skip", 4096, 1024, false),
        // Even when 257 * 4 + 64 exactly fits, other descriptors are in use.
        ("prune-skip", 4096, 1092, false),
        ("prune-skip", 4096, 1200, true),
    ] {
        let lab = Lab::start(case);
        std::fs::File::create(lab.path("server-home/dataset/a"))
            .unwrap()
            .set_len(2 << 20)
            .unwrap();
        let output = upload_with_limited_descriptors(&lab, &["--if-exists=keep"], size, limit);
        let text = output_text(&output);
        let requests = lab.requests();
        assert_eq!(
            output.status.success(),
            fits,
            "{case} size={size} limit={limit}\n{text}\n{requests}"
        );
        assert!(!requests.contains("PUT /bucket/backup/a"), "{requests}");
        if fits {
            assert!(
                requests.contains("DELETE /bucket/backup/extra0")
                    && requests.contains("PUT /bucket/backup/large"),
                "{requests}"
            );
        } else {
            assert!(text.contains("capacity before pruning"), "{text}");
            assert!(
                !requests.contains("DELETE ") && !requests.contains("PUT "),
                "{requests}"
            );
        }
    }
}

#[test]
fn a_separately_authorized_upload_keeps_its_small_file_limit_before_pruning() {
    let lab = Lab::start("prune");
    // Together with the two small files, this exceeds the whole-plan limit.
    for n in 0..256 {
        std::fs::File::create(lab.path(&format!("server-home/dataset/large{n}")))
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
    }
    let tuning = [
        "--performance-tuning",
        "s3-objects=257,s3-requests=257",
        "--prune-before",
    ];
    let output = lab.run(&[UPLOAD, &tuning].concat());
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("small-upload capacity"), "{text}");
    let requests = lab.requests();
    assert!(
        requests
            .lines()
            .all(|line| line.starts_with("GET ") || line.starts_with("HEAD ")),
        "{requests}"
    );
}

#[test]
fn storage_authorized_recovery_aborts_when_a_prepared_source_disappears() {
    let lab = Lab::start("reopen");
    std::fs::File::create(lab.path("server-home/large"))
        .unwrap()
        .set_len(6 << 20)
        .unwrap();
    // Make only the S3 recovery directory unavailable.
    std::fs::create_dir_all(lab.path("cache/syq")).unwrap();
    std::fs::write(lab.path("cache/syq/s3"), b"blocked").unwrap();
    let output = lab.run(&[
        "--from",
        "server",
        "large",
        "--to",
        "s3://bucket",
        "--as",
        "object",
    ]);
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("without saving recovery progress"), "{text}");
    assert_eq!(
        lab.requests().lines().collect::<Vec<_>>(),
        [
            "HEAD /bucket/object",
            "POST /bucket/object",
            "DELETE /bucket/object"
        ],
        "{text}"
    );
}

#[test]
fn a_server_uploads_with_urls_this_machine_signed() {
    let lab = Lab::start("ok");
    let output = lab.run(&[UPLOAD, &["--results", "results.jsonl"]].concat());
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        std::fs::read(lab.path("stored-by-fixture/a")).unwrap(),
        b"first\n"
    );
    assert_eq!(
        std::fs::read(lab.path("stored-by-fixture/b")).unwrap(),
        b"second\n"
    );
    let requests = lab.requests();
    assert!(requests.contains("PUT /bucket/backup/a"), "{requests}");
    assert!(requests.contains("PUT /bucket/backup/sub/b"), "{requests}");
    // The server's results and summary arrive here, and say where it ran.
    let text = output_text(&output);
    assert!(
        text.contains("Uploaded 3 objects (13 B) → s3://bucket/backup/"),
        "{text}"
    );
    assert!(
        text.contains("this machine signs its storage requests"),
        "{text}"
    );
    let results = parsed_results(lab.temp.path());
    let endpoints = results[0]["endpoints"].as_array().unwrap();
    assert!(endpoints
        .iter()
        .any(|e| e["kind"] == "ssh" && e["host"] == "server"));
    assert!(endpoints
        .iter()
        .any(|e| e["kind"] == "s3" && e["host"] == "s3://bucket"));
    let last = results.last().unwrap();
    assert_eq!(
        (&last["status"], &last["files_transferred"]),
        (&"success".into(), &2.into())
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| r["type"] == "operation_result" && r["action"] == "transfer_file")
            .count(),
        2
    );
}

/// Named sources are signed for at their own names in the destination
/// directory and nowhere else in it, so the copy must look only there:
/// a request for the directory itself would end it. `dataset-b`,
/// `dataset-c` and `dataset.txt` sort between `dataset` and its contents.
#[test]
fn named_sources_upload_within_the_paths_their_names_produce() {
    let lab = Lab::start("ok");
    std::fs::write(lab.path("server-home/note.txt"), b"note\n").unwrap();
    std::fs::write(lab.path("server-home/dataset.txt"), b"text\n").unwrap();
    std::fs::create_dir(lab.path("server-home/dataset-b")).unwrap();
    for name in ["c", "d"] {
        std::fs::write(lab.path("server-home/dataset-b").join(name), b"b\n").unwrap();
    }
    // Enough files to be worth a listing of their own.
    std::fs::create_dir(lab.path("server-home/dataset-c")).unwrap();
    for n in 0..12 {
        std::fs::write(lab.path(&format!("server-home/dataset-c/f{n:02}")), b"c\n").unwrap();
    }
    for options in [&[][..], &["--prune", "--max-delete=0"]] {
        std::fs::remove_file(lab.path("stored-by-fixture/request-log")).ok();
        let output = lab.run(
            &[
                &[
                    "--from",
                    "server",
                    "dataset",
                    "note.txt",
                    "dataset-b",
                    "dataset-c",
                    "dataset.txt",
                ][..],
                &["--to", "s3://bucket", "--into", "backup"],
                options,
            ]
            .concat(),
        );
        assert!(
            output.status.success(),
            "{options:?}: {}",
            output_text(&output)
        );
        assert_eq!(
            std::fs::read(lab.path("stored-by-fixture/note.txt")).unwrap(),
            b"note\n"
        );
        let requests = lab.requests();
        for request in [
            "PUT /bucket/backup/dataset/a",
            "PUT /bucket/backup/dataset/sub/b",
            "PUT /bucket/backup/note.txt",
            "PUT /bucket/backup/dataset.txt",
            "PUT /bucket/backup/dataset-b/c",
            "PUT /bucket/backup/dataset-c/f11",
        ] {
            assert!(requests.contains(request), "{options:?}: {requests}");
        }
        // Pruning lists each named directory under its own prefix. Without
        // it, only `dataset-c` holds enough keys to be worth a listing; the
        // other directories are checked one by one like the named files.
        let mut listed: Vec<_> = requests
            .lines()
            .filter_map(|line| line.split_once(" prefix=").map(|(_, prefix)| prefix))
            .collect();
        listed.sort();
        listed.dedup();
        let expected: &[&str] = if options.is_empty() {
            &["backup/dataset-c/"]
        } else {
            &["backup/dataset-b/", "backup/dataset-c/", "backup/dataset/"]
        };
        assert_eq!(listed, expected, "{options:?}: {requests}");
    }
}

/// With nothing to list under the signed paths, the copy still sends the
/// one listing request it sizes its concurrency from, inside those paths.
#[test]
fn named_files_alone_are_checked_one_by_one() {
    let lab = Lab::start("ok");
    std::fs::write(lab.path("server-home/note.txt"), b"note\n").unwrap();
    std::fs::write(lab.path("server-home/dataset.txt"), b"text\n").unwrap();
    let output = lab.run(&[
        "--from",
        "server",
        "note.txt",
        "dataset.txt",
        "--to",
        "s3://bucket",
        "--into",
        "backup",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    let requests = lab.requests();
    let listed: Vec<_> = requests
        .lines()
        .filter_map(|line| line.split_once(" prefix=").map(|(_, prefix)| prefix))
        .collect();
    assert_eq!(listed, ["backup/dataset.txt/"], "{requests}");
    for request in [
        "HEAD /bucket/backup/note.txt",
        "PUT /bucket/backup/dataset.txt",
    ] {
        assert!(requests.contains(request), "{requests}");
    }
}

#[test]
fn s3_coordinator_paths_include_the_server_and_source_base() {
    let lab = Lab::start("report");
    let upload = lab.run(&[
        "--from",
        "server",
        "-C",
        "dataset",
        "sub/b",
        "--to",
        "s3://bucket",
        "--as",
        "note",
        "-nv",
    ]);
    let text = output_text(&upload);
    assert!(upload.status.success(), "{text}");
    assert!(
        text.contains("would copy server:dataset/sub/b → s3://bucket/note"),
        "{text}"
    );

    std::fs::create_dir(lab.path("server-home/restored")).unwrap();
    std::fs::write(lab.path("server-home/restored/a\nb"), b"extra").unwrap();
    for (flags, copy, delete) in [
        ("-nv", "would copy", "would delete"),
        ("-v", "copied", "deleted"),
    ] {
        let download = lab.run(&[
            "--from",
            "s3://bucket",
            "--srcs-in",
            "stored",
            "--to",
            "server",
            "--into",
            "restored",
            "--prune",
            flags,
        ]);
        let text = output_text(&download);
        assert!(download.status.success(), "{text}");
        assert!(
            text.contains(&format!(
                "{copy} s3://bucket/stored/object → server:restored/object"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(r#"{delete} server:"restored/a\nb""#)),
            "{text}"
        );
        assert!(text.contains("1 object (25 B) → server:restored"), "{text}");
    }
}

#[test]
fn a_server_downloads_with_urls_this_machine_signed() {
    let lab = Lab::start("ok");
    let output = lab.run(&[
        "--from",
        "s3://bucket",
        "stored/object",
        "--to",
        "server",
        "--into",
        "restored",
    ]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        std::fs::read(lab.path("server-home/restored/object")).unwrap(),
        OBJECT
    );
    // Nothing was copied to the machine that typed the command.
    assert!(!lab.path("restored").exists());
}

#[test]
fn a_dry_run_signs_and_sends_no_write() {
    let lab = Lab::start("ok");
    let output = lab.run(&[UPLOAD, &["--dry-run", "--prune"]].concat());
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(output_text(&output).contains("Would upload 3 objects (13 B) → s3://bucket/backup/"));
    let requests = lab.requests();
    assert!(!requests.is_empty());
    assert!(
        requests
            .lines()
            .all(|line| line.starts_with("GET ") || line.starts_with("HEAD ")),
        "{requests}"
    );
}

#[test]
fn a_server_asking_beyond_the_command_gets_nothing_signed() {
    let lab = Lab::start("ok");
    // A server that copies into another prefix than the command names:
    // "secrets" in place of the last word, the destination.
    let wrapper = lab.path("bin/other-prefix");
    executable::write_executable(
        &wrapper,
        format!(
            "#!/bin/sh\ncount=$#\nindex=0\nfor word do\n  index=$((index + 1))\n  if [ \"$index\" -eq \"$count\" ]; then set -- \"$@\" c2VjcmV0cw; else set -- \"$@\" \"$word\"; fi\n  shift\ndone\nexec {} \"$@\"\n",
            env!("CARGO_BIN_EXE_syq")
        ),
        0o755,
    );
    let output = lab.command(&wrapper).args(UPLOAD).capture_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(
        text.contains("syq: refused to sign a storage request from the server: storage operation is outside the approved permissions"),
        "{text}"
    );
    assert_eq!(lab.requests(), "", "a request reached storage");
    assert!(!lab.path("stored-by-fixture/a").exists());
}

#[test]
fn another_build_on_the_server_is_refused_before_anything_is_signed() {
    let lab = Lab::start("ok");
    // A server whose syq says it is another build.
    let wrapper = lab.path("bin/other-build");
    executable::write_executable(
        &wrapper,
        format!(
            "#!/bin/sh\nSYQ_INTERNAL_NATIVE_STORAGE_SIGNING=v0.0.1-other\nexport SYQ_INTERNAL_NATIVE_STORAGE_SIGNING\nexec {} \"$@\"\n",
            env!("CARGO_BIN_EXE_syq")
        ),
        0o755,
    );
    let output = lab.command(&wrapper).args(UPLOAD).capture_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("needs the same syq build on both machines"),
        "{}",
        output_text(&output)
    );
    assert_eq!(lab.requests(), "");
}

#[test]
fn a_server_that_cannot_reach_storage_says_what_to_check() {
    let lab = Lab::start("ok");
    // An address nothing listens on: this machine signs for it without
    // contacting it, and only the server tries to. The port stays taken, or the
    // server of another test could get it.
    let silent = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let any_port = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    silent.bind(&any_port.into()).unwrap();
    let port = silent.local_addr().unwrap().as_socket().unwrap().port();
    let address = format!("http://127.0.0.1:{port}");
    let output = lab
        .command_at(Path::new(env!("CARGO_BIN_EXE_syq")), &address)
        .args(UPLOAD)
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(
        text.contains(&format!(
            "this server got no answer from the storage service at {address}"
        )) && text.contains("never through the machine that started the copy"),
        "{text}"
    );
    assert_eq!(lab.requests(), "");
}

#[test]
fn missing_credentials_here_fail_the_copy_without_starting_transfers() {
    let lab = Lab::start("ok");
    let output = lab
        .command(Path::new(env!("CARGO_BIN_EXE_syq")))
        .args(UPLOAD)
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("this machine's credentials"),
        "{}",
        output_text(&output)
    );
    assert_eq!(lab.requests(), "");
}

#[test]
fn a_failed_ssh_command_does_not_wait_for_slow_credentials() {
    let lab = Lab::start("ok");
    // Credentials that take much longer to arrive than ssh takes to fail.
    let helper = lab.path("bin/slow-credentials");
    executable::write_executable(&helper, "#!/bin/sh\nexec sleep 20\n", 0o755);
    std::fs::write(
        lab.path("aws-config"),
        format!(
            "[profile slow]\ncredential_process = {}\n",
            helper.display()
        ),
    )
    .unwrap();
    let started = std::time::Instant::now();
    let output = lab
        .command(Path::new(env!("CARGO_BIN_EXE_syq")))
        .args(["--s3-profile", "slow"])
        .args(UPLOAD)
        .env("LAB_SSH_FAILS", "1")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env("AWS_CONFIG_FILE", lab.path("aws-config"))
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "waited {:?} for credentials",
        started.elapsed()
    );
    let text = output_text(&output);
    assert!(
        text.contains("refused") && text.contains("exit 255"),
        "{text}"
    );
    assert_eq!(lab.requests(), "");
}

#[test]
fn ending_the_command_stops_the_copy_on_the_server() {
    let lab = Lab::start("hold");
    let mut child = lab
        .command(Path::new(env!("CARGO_BIN_EXE_syq")))
        .args(UPLOAD)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_millis(10));
        }
    };
    // The server is uploading, with every URL it needs already signed.
    wait("an upload in flight", &|| {
        lab.server.gate.0.load(Ordering::Acquire)
    });
    let server_copy: i32 = std::fs::read_to_string(lab.path("server-home/copy.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        unsafe { libc::kill(server_copy, 0) },
        0,
        "the copy is not running"
    );
    // The command ends without a chance to tell the server anything.
    child.kill().unwrap();
    child.wait().unwrap();
    wait("the server's copy to stop", &|| {
        (unsafe { libc::kill(server_copy, 0) }) != 0
    });
    lab.server.gate.1.store(true, Ordering::Release);
    assert!(!lab.path("stored-by-fixture/a").exists());
}

#[test]
fn options_these_copies_cannot_honor_are_refused() {
    let lab = Lab::start("ok");
    for (options, message) in [
        (&["--detach"][..], "--detach is not supported for copies between an SSH server and S3"),
        (&["--auth-from", "ssh"], "S3 authorization requires --auth-from @NAME"),
        (&["--mapping", "manifest"], "--mapping, --mapping-fd and --stream-mapping-fd cannot be used between an SSH server and S3"),
        (&["--mapping-fd", "0"], "--mapping, --mapping-fd and --stream-mapping-fd cannot be used between an SSH server and S3"),
        (&["--coordinate-at", "dst"], "--coordinate-at is not supported for S3 copies"),
        (&["--peer-auth", "broker"], "--peer-auth is not supported for S3 copies"),
        (&["--no-tcp"], "--no-tcp is not supported for S3 copies"),
        (&["--in-place=new"], "--in-place is not supported for S3 copies"),
    ] {
        let output = lab.run(&[options, UPLOAD].concat());
        assert_eq!(output.status.code(), Some(2), "{options:?}: {}", output_text(&output));
        assert!(output_text(&output).contains(message), "{options:?}: {}", output_text(&output));
    }
    for (endpoints, message) in [
        (
            &[
                "--from",
                "@laptop",
                "x",
                "--to",
                "s3://bucket",
                "--into",
                "y",
            ][..],
            "S3 copies cannot use receiving machine @laptop",
        ),
        (
            &[
                "--from",
                "s3://bucket",
                "x",
                "--to",
                "@laptop",
                "--into",
                "y",
            ],
            "S3 copies cannot use receiving machine @laptop",
        ),
    ] {
        let output = lab.run(endpoints);
        assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
        assert!(
            output_text(&output).contains(message),
            "{}",
            output_text(&output)
        );
    }
    // More named sources than signatures name one by one, whoever signs.
    let names: Vec<String> = (0..1025).map(|index| format!("f{index}")).collect();
    for signer in [&[][..], &["--auth-from", "@laptop"]] {
        let mut words = vec!["--from", "server"];
        words.extend(names.iter().map(String::as_str));
        words.extend(["--to", "s3://bucket", "--into", "backup"]);
        words.extend(signer);
        let output = lab.run(&words);
        let text = output_text(&output);
        assert!(!output.status.success(), "{signer:?}: {text}");
        assert!(
            text.contains("this copy names 1025 sources, more than the 1024 one copy accepts")
                && text.contains("--srcs-in"),
            "{signer:?}: {text}"
        );
        assert!(!text.contains("laptop"), "{signer:?}: {text}");
        assert!(
            !lab.path("server-home/copy.pid").exists(),
            "{signer:?}: the server was contacted"
        );
    }
    // A customer-provided encryption key would go to the server.
    for (flag, key) in [
        ("--s3-header", "X-Amz-Server-Side-Encryption-Customer-Key"),
        (
            "--s3-write-header",
            "X-Amz-Server-Side-Encryption-Customer-Key",
        ),
        ("--s3-write-header", "x-goog-encryption-key"),
    ] {
        let header = format!("{key}: a2V5");
        let output = lab.run(&[UPLOAD, &[flag, &header]].concat());
        assert!(!output.status.success(), "{flag}: {}", output_text(&output));
        assert!(
            output_text(&output).contains(
                "the customer-provided encryption key would be sent to it. Run syq on the server"
            ),
            "{flag}: {}",
            output_text(&output)
        );
        assert!(
            !lab.path("server-home/copy.pid").exists(),
            "{flag}: the server was contacted"
        );
    }
    assert_eq!(lab.requests(), "");
}

#[test]
fn server_upload_honors_s3_directory_markers() {
    let lab = Lab::start("ok");
    std::fs::create_dir(lab.path("server-home/dataset/empty_dir")).unwrap();
    let output = lab.run(&[UPLOAD, &["--s3-directory-markers=empty"]].concat());
    assert!(output.status.success(), "{}", output_text(&output));
    let requests = lab.requests();
    assert!(
        requests.contains("PUT /bucket/backup/empty_dir/\n"),
        "{requests}"
    );
    assert!(
        !requests.contains("PUT /bucket/backup/sub/\n"),
        "{requests}"
    );
    assert_eq!(
        std::fs::read(lab.path("stored-by-fixture/a")).unwrap(),
        b"first\n"
    );
    assert_eq!(
        std::fs::read(lab.path("stored-by-fixture/b")).unwrap(),
        b"second\n"
    );
}
