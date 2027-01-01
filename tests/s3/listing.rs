use super::*;
use std::{collections::BTreeMap, sync::Mutex};

/// A bucket served from memory, under any name: ListObjectsV2 with
/// prefixes, the delimiter `/` and pages of up to `max-keys`, HEAD with
/// syq metadata, and GetObjectTagging after a short delay, giving every
/// object the tag `Project=archive`. Every request is logged. A directory bucket's name, ending
/// in `--x-s3` or `--xa-s3`, also gets the session its client asks for
/// first, and refuses a prefix that is neither empty nor ends with `/`.
struct Bucket {
    address: String,
    /// The `--s3-retries` that `run` passes.
    retries: &'static str,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

/// How the bucket fails: `only` lists only that prefix, refusing others;
/// `partial` refuses the second page of every listing; `list_only` refuses
/// every HEAD request; `deny_head` refuses HEAD for one key; `omit_list_time`
/// leaves LastModified out of listings; `missing_bucket` answers every
/// listing with NoSuchBucket; `tagging_error` answers every tagging request
/// with HTTP 404 and that code; `page` lists at most that many keys a page.
#[derive(Clone, Copy, Default)]
struct Faults {
    only: Option<&'static str>,
    partial: bool,
    missing_token: bool,
    list_only: bool,
    deny_head: Option<&'static str>,
    omit_list_time: bool,
    missing_bucket: bool,
    tagging_error: Option<&'static str>,
    page: Option<usize>,
    /// Refuse a first page unless two directories are being listed together.
    wait_for_pair: bool,
    /// Refuse the first HEAD and the first tagging request with HTTP 503 and
    /// this `Retry-After`.
    retry_after: Option<&'static str>,
    /// Hold each HEAD request for an object until there were so many, and
    /// refuse them if that takes too long.
    heads_together: usize,
}

impl Bucket {
    fn start(keys: &[(&str, &str)], faults: Faults) -> Self {
        let keys: Arc<BTreeMap<String, Vec<u8>>> = Arc::new(
            keys.iter()
                .map(|(key, body)| ((*key).to_owned(), body.as_bytes().to_vec()))
                .collect(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stopping = stop.clone();
        let observed = requests.clone();
        let worker = thread::spawn(move || {
            let pair = Arc::new(std::sync::Condvar::new());
            let mut workers = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                let socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                let keys = keys.clone();
                let observed = observed.clone();
                let pair = pair.clone();
                workers.push(thread::spawn(move || {
                    serve_bucket(socket, &keys, faults, &observed, &pair)
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            address,
            retries: "0",
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn find(&self, temp: &Path, args: &[&str]) -> Output {
        self.run(temp, args, false)
    }
    fn run(&self, temp: &Path, args: &[&str], ordered: bool) -> Output {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .args([
                "--s3-region",
                "us-east-1",
                "--s3-retries",
                self.retries,
                "--s3-endpoint",
                &self.address,
            ])
            .env("AWS_ACCESS_KEY_ID", "test-access")
            .env("AWS_SECRET_ACCESS_KEY", "test-secret")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env_remove("AWS_ENDPOINT_URL")
            .env_remove("AWS_ENDPOINT_URL_S3")
            .env(
                "SYQ_TEST_S3_DIVIDE_LISTINGS",
                if ordered { "1" } else { "0" },
            )
            .env("AWS_CONFIG_FILE", temp.join("no-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", temp.join("no-credentials"))
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("XDG_CACHE_HOME", temp.join("cache"))
            .current_dir(temp)
            .capture_output()
            .unwrap()
    }

    /// The requests since the last call: `HEAD key`, or `LIST prefix` with
    /// `/` after it for a delimiter listing. A directory bucket's session is
    /// left out.
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl Drop for Bucket {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

/// Log a lookup, and whether it is the first of its kind.
fn first_lookup(observed: &Mutex<Vec<String>>, kind: &str, key: &str) -> bool {
    let mut requests = observed.lock().unwrap();
    requests.push(format!("{kind} {key}"));
    count(&requests, kind) == 1
}

fn serve_bucket(
    mut socket: TcpStream,
    keys: &BTreeMap<String, Vec<u8>>,
    faults: Faults,
    observed: &Mutex<Vec<String>>,
    pair: &std::sync::Condvar,
) {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = read_head(&mut socket);
    if !request.ends_with(b"\r\n\r\n") {
        return;
    }
    let request = String::from_utf8(request).unwrap();
    let mut words = request.split_whitespace();
    let method = words.next().unwrap();
    let target = words.next().unwrap();
    let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
    let path = percent_encoding::percent_decode_str(url.path())
        .decode_utf8()
        .unwrap();
    let (bucket, key) = path[1..].split_once('/').unwrap_or((&path[1..], ""));
    let directory_bucket = bucket.ends_with("--x-s3") || bucket.ends_with("--xa-s3");
    let query: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
    if method == "GET" && query.contains_key("session") {
        assert!(directory_bucket, "{request}");
        let body = "<CreateSessionResult><Credentials><SessionToken>session</SessionToken><SecretAccessKey>secret</SecretAccessKey><AccessKeyId>access</AccessKeyId><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></CreateSessionResult>";
        reply(&mut socket, 200, &[], body.as_bytes(), false);
        return;
    }
    let refusal = |seconds: &str| vec![("Retry-After".to_owned(), seconds.to_owned())];
    if method == "HEAD" {
        let first = first_lookup(observed, "HEAD", key);
        if let Some(seconds) = faults.retry_after.filter(|_| first) {
            reply(&mut socket, 503, &refusal(seconds), b"", true);
            return;
        }
        if faults.list_only || faults.deny_head == Some(key) {
            reply(&mut socket, 403, &[], b"", true);
            return;
        }
        let Some(body) = keys.get(key) else {
            reply(&mut socket, 404, &[], b"", true);
            return;
        };
        pair.notify_all();
        let (seen, timeout) = pair
            .wait_timeout_while(
                observed.lock().unwrap(),
                Duration::from_secs(20),
                |requests| count(requests, "HEAD") < faults.heads_together,
            )
            .unwrap();
        drop(seen);
        if timeout.timed_out() {
            reply(&mut socket, 403, &[], b"", true);
            return;
        }
        let mut fields = vec![
            ("Content-Length".to_owned(), body.len().to_string()),
            ("ETag".into(), "\"tag\"".into()),
            (
                "Last-Modified".into(),
                "Thu, 01 Jan 2026 00:00:00 GMT".into(),
            ),
        ];
        // Objects whose name holds `rawmeta` carry user metadata, and syq
        // metadata of a format this syq cannot read; others whose name holds
        // `meta` carry syq metadata.
        if key.contains("rawmeta") {
            fields.push(("x-amz-meta-project".into(), "archive".into()));
            fields.push(("x-amz-meta-syq-format".into(), "3".into()));
        } else if key.contains("meta") {
            for (name, value) in [
                ("format", "1"),
                (
                    "kind",
                    if key.ends_with("link") {
                        "symlink"
                    } else {
                        "file"
                    },
                ),
                ("mode", "420"),
                ("uid", "1000"),
                ("gid", "1001"),
                ("mtime", "1700000000"),
                ("mtime-nsec", "0"),
            ] {
                fields.push((format!("x-amz-meta-syq-{name}"), value.into()));
            }
        }
        reply(&mut socket, 200, &fields, b"", true);
        return;
    }
    assert_eq!(method, "GET", "{request}");
    if query.contains_key("tagging") {
        let first = first_lookup(observed, "TAGS", key);
        if let Some(seconds) = faults.retry_after.filter(|_| first) {
            let body = b"<Error><Code>SlowDown</Code></Error>";
            reply(&mut socket, 503, &refusal(seconds), body, false);
            return;
        }
        // Slow enough that a listing not waiting for it would read ahead.
        thread::sleep(Duration::from_millis(200));
        if let Some(code) = faults.tagging_error {
            let body = format!("<Error><Code>{code}</Code></Error>");
            reply(&mut socket, 404, &[], body.as_bytes(), false);
            return;
        }
        let body = "<Tagging><TagSet><Tag><Key>Project</Key><Value>archive</Value></Tag></TagSet></Tagging>";
        reply(&mut socket, 200, &[], body.as_bytes(), false);
        return;
    }
    assert_eq!(key, "", "{request}");
    assert_eq!(query.get("list-type").map(String::as_str), Some("2"));
    let prefix = query.get("prefix").cloned().unwrap_or_default();
    let delimiter = query.contains_key("delimiter");
    observed.lock().unwrap().push(format!(
        "LIST {prefix}{}",
        if delimiter { " /" } else { "" }
    ));
    let token = query.get("continuation-token");
    if faults.wait_for_pair && token.is_none() && !delimiter {
        pair.notify_all();
        let (seen, timeout) = pair
            .wait_timeout_while(observed.lock().unwrap(), Duration::from_secs(5), |seen| {
                ["LIST left/", "LIST right/"]
                    .iter()
                    .any(|name| !seen.iter().any(|s| s == name))
            })
            .unwrap();
        drop(seen);
        if timeout.timed_out() {
            reply(&mut socket, 403, &[], b"", false);
            return;
        }
    }
    if directory_bucket && !(prefix.is_empty() || prefix.ends_with('/')) {
        reply(
            &mut socket,
            400,
            &[],
            b"<Error><Code>InvalidArgument</Code><Message>Prefix must end in a slash</Message></Error>",
            false,
        );
        return;
    }
    if faults.missing_bucket {
        reply(
            &mut socket,
            404,
            &[],
            b"<Error><Code>NoSuchBucket</Code></Error>",
            false,
        );
        return;
    }
    if faults.only.is_some_and(|only| only != prefix) || (faults.partial && token.is_some()) {
        reply(
            &mut socket,
            403,
            &[],
            b"<Error><Code>AccessDenied</Code></Error>",
            false,
        );
        return;
    }
    let max: usize = query.get("max-keys").map_or(1000, |n| n.parse().unwrap());
    let max = faults.page.map_or(max, |page| page.min(max));
    let mut items: Vec<(String, bool)> = Vec::new();
    for key in keys.keys().filter(|key| key.starts_with(&prefix)) {
        match delimiter.then(|| key[prefix.len()..].find('/')).flatten() {
            Some(slash) => {
                let child = key[..prefix.len() + slash + 1].to_owned();
                if items.last() != Some(&(child.clone(), true)) {
                    items.push((child, true));
                }
            }
            None => items.push((key.clone(), false)),
        }
    }
    let start: usize = token.map_or_else(
        || {
            query
                .get("start-after")
                .map_or(0, |lower| items.partition_point(|(key, _)| key <= lower))
        },
        |token| token.parse().unwrap(),
    );
    let end = items.len().min(start + max);
    let truncated = end < items.len();
    let encode =
        |text: &str| -> String { url::form_urlencoded::byte_serialize(text.as_bytes()).collect() };
    let mut body = format!(
        "<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>{truncated}</IsTruncated>"
    );
    if truncated && !faults.missing_token {
        body.push_str(&format!(
            "<NextContinuationToken>{end}</NextContinuationToken>"
        ));
    }
    for (item, directory) in &items[start..end] {
        if *directory {
            body.push_str(&format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                encode(item)
            ));
        } else {
            let last_modified = if faults.omit_list_time {
                ""
            } else {
                "<LastModified>2026-01-01T00:00:00.500Z</LastModified>"
            };
            body.push_str(&format!(
                "<Contents><Key>{}</Key><Size>{}</Size>{last_modified}<ETag>&quot;tag&quot;</ETag></Contents>",
                encode(item),
                keys[item].len()
            ));
        }
    }
    body.push_str("</ListBucketResult>");
    reply(&mut socket, 200, &[], body.as_bytes(), false);
}

const BUCKET: &[(&str, &str)] = &[
    ("top.txt", "top"),
    ("logs/", ""),
    ("logs/2026/a.json", "aa"),
    ("logs/2026/b.log", "b"),
    ("logs/2025/c.json", "c"),
    ("empty/", ""),
    ("deep/x/y/z", "z"),
    ("meta/file", "f"),
    ("meta/link", "target"),
    ("sp ace/a+b%2F", "x"),
];

/// The lines a successful command printed, in order.
fn printed(output: &Output) -> Vec<String> {
    assert!(output.status.success(), "{}", output_text(output));
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn sorted(output: &Output) -> Vec<String> {
    let mut lines = printed(output);
    lines.sort();
    lines
}

fn lists(requests: &[String]) -> Vec<&String> {
    requests.iter().filter(|r| r.starts_with("LIST")).collect()
}

#[test]
fn an_empty_prefix_suggests_a_separate_object_operand_without_an_extra_request() {
    let temp = crate::test_support::tempdir().unwrap();
    let bucket = Bucket::start(&[("logs/note", "hello")], Faults::default());
    for extra in [&[][..], &["--json"], &["--null"]] {
        let args = [&["ls", "--on", "s3://bucket/logs/note"][..], extra].concat();
        let out = bucket.find(temp.path(), &args);
        assert!(
            out.status.success() && out.stdout.is_empty(),
            "{}",
            output_text(&out)
        );
        let text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            text.contains("syq ls --on s3://bucket/logs note"),
            extra.is_empty(),
            "{text}"
        );
        assert_eq!(bucket.take(), ["LIST logs/note/ /"]);
    }
    let missing = Bucket::start(
        &[],
        Faults {
            missing_bucket: true,
            ..Faults::default()
        },
    );
    let out = missing.find(temp.path(), &["ls", "--on", "s3://bucket"]);
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.starts_with("syq: S3 list s3://bucket failed · bucket does not exist"),
        "{text}"
    );
    assert_eq!(missing.take().len(), 1);
}

#[test]
fn find_and_ls_need_only_listings_and_report_each_directory_once() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(BUCKET, Faults::default());
    let everything = [
        "deep",
        "deep/x",
        "deep/x/y",
        "deep/x/y/z",
        "empty",
        "logs",
        "logs/2025",
        "logs/2025/c.json",
        "logs/2026",
        "logs/2026/a.json",
        "logs/2026/b.log",
        "meta",
        "meta/file",
        "meta/link",
        "sp ace",
        "sp ace/a+b%2F",
        "top.txt",
    ];
    for requests in ["1", "4"] {
        let output = bucket.find(
            temp.path(),
            &[
                "find",
                "--on",
                "s3://bucket",
                "--performance-tuning",
                &format!("s3-requests={requests}"),
            ],
        );
        assert_eq!(sorted(&output), everything);
    }
    bucket.take();
    for args in [vec!["ls"], vec!["find", "--depth", "1"]] {
        let output = bucket.find(temp.path(), &[args, vec!["--on", "s3://bucket"]].concat());
        // A page's objects and directories print together in key order.
        assert_eq!(
            printed(&output),
            ["deep", "empty", "logs", "meta", "sp ace", "top.txt"]
        );
        // One delimiter listing of the bucket's root.
        assert_eq!(bucket.take(), ["LIST  /"]);
    }
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--depth", "3"],
    );
    let shallow: Vec<&str> = everything
        .iter()
        .copied()
        .filter(|path| path.matches('/').count() < 3)
        .collect();
    assert_eq!(sorted(&output), shallow);
    // Roots: a directory, a directory with a slash, an object, a prefix base.
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "logs", "top.txt", "deep/"],
    );
    assert_eq!(
        sorted(&output),
        [
            "deep/x",
            "deep/x/y",
            "deep/x/y/z",
            "logs/2025",
            "logs/2025/c.json",
            "logs/2026",
            "logs/2026/a.json",
            "logs/2026/b.log",
            "top.txt",
        ]
    );
    let output = bucket.find(
        temp.path(),
        &["ls", "--on", "s3://bucket", "-C", "logs", "2026"],
    );
    assert_eq!(sorted(&output), ["2026/a.json", "2026/b.log"]);
    let output = bucket.find(temp.path(), &["ls", "--on", "s3://bucket", "empty"]);
    assert_eq!(sorted(&output), Vec::<String>::new());
    // Long and JSON output come from the listing too.
    let output = bucket.find(
        temp.path(),
        &["ls", "--on", "s3://bucket", "--long", "logs/2026"],
    );
    let long = sorted(&output);
    assert!(
        long.iter()
            .any(|line| line == "file          2 B 2026-01-01 00:00:00  logs/2026/a.json"),
        "{long:?}"
    );
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--json", "logs"],
    );
    let json = sorted(&output);
    assert_eq!(json[0], r#"{"path":"logs/2025","kind":"dir"}"#);
    assert_eq!(
        json[1],
        r#"{"path":"logs/2025/c.json","kind":"file","size":1,"s3_last_modified":1767225600,"etag":"\"tag\""}"#
    );
    assert!(bucket
        .take()
        .iter()
        .all(|request| request.starts_with("LIST")));

    // A missing root fails before any output.
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "logs", "missing"],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing"),
        "{}",
        output_text(&output)
    );
}

#[test]
fn path_conditions_narrow_listings_and_other_fields_need_head_requests() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(BUCKET, Faults::default());
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "path glob 'logs/2026/*' and size > 1B",
        ],
    );
    assert_eq!(sorted(&output), ["logs/2026/a.json"]);
    let requests = bucket.take();
    assert!(
        lists(&requests)
            .iter()
            .all(|r| r.starts_with("LIST logs/2026/")),
        "{requests:?}"
    );
    // To a depth, only directories that may hold a match are listed.
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--depth",
            "9",
            "--where",
            "path glob 'logs/*/*.json'",
        ],
    );
    assert_eq!(sorted(&output), ["logs/2025/c.json", "logs/2026/a.json"]);
    let requests = bucket.take();
    assert!(
        !requests
            .iter()
            .any(|r| r.starts_with("LIST deep") || r.starts_with("LIST meta")),
        "{requests:?}"
    );
    // A condition that no path beneath the root can meet lists nothing.
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "logs",
            "--where",
            "path = 'top.txt'",
        ],
    );
    assert_eq!(sorted(&output), Vec::<String>::new());
    assert_eq!(lists(&bucket.take()).len(), 1, "finding the root only");
    // Directories are filtered too, from the listing alone.
    let output = bucket.find(
        temp.path(),
        &[
            "ls",
            "--on",
            "s3://bucket",
            "--where",
            "size is null and name != 'meta'",
        ],
    );
    assert_eq!(sorted(&output), ["deep", "empty", "logs", "sp ace"]);
    assert!(bucket.take().iter().all(|r| r.starts_with("LIST")));

    // Stored metadata needs a HEAD request for each object, not directory.
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "meta",
            "--json",
            "--include",
            "kind,mtime,mode,uid,gid",
        ],
    );
    assert_eq!(
        sorted(&output),
        [
            r#"{"path":"meta/file","kind":"file","mtime":1700000000,"mode":420,"uid":1000,"gid":1001}"#,
            r#"{"path":"meta/link","kind":"symlink","mtime":1700000000,"mode":420,"uid":1000,"gid":1001}"#,
        ]
    );
    let heads: Vec<_> = bucket
        .take()
        .into_iter()
        .filter(|r| r.starts_with("HEAD"))
        .collect();
    assert_eq!(heads.len(), 2, "{heads:?}");
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "kind = 'symlink' or (kind = 'dir' and name = 'deep')",
        ],
    );
    assert_eq!(sorted(&output), ["deep", "meta/link"]);

    // A path condition after one that may fail narrows nothing: division by
    // zero fails on the first listed object instead of skipping `tree`.
    bucket.take();
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "size / 0 = 0B and path = 'tree/missing'",
        ],
    );
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("division by zero"),
        "{}",
        output_text(&output)
    );
    let requests = bucket.take();
    assert!(
        lists(&requests).iter().all(|r| !r.contains("tree")),
        "{requests:?}"
    );
}

/// Whether an object is a directory is known from its key, so comparing
/// its kind with "dir" needs no HEAD request, which a policy that allows
/// only listing refuses.
#[test]
fn kind_compared_with_dir_needs_no_head_request() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        BUCKET,
        Faults {
            list_only: true,
            ..Faults::default()
        },
    );
    let output = bucket.find(
        temp.path(),
        &["ls", "--on", "s3://bucket", "--where", "kind = \"dir\""],
    );
    assert_eq!(sorted(&output), ["deep", "empty", "logs", "meta", "sp ace"]);
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--where", "kind != \"dir\""],
    );
    assert_eq!(
        sorted(&output),
        [
            "deep/x/y/z",
            "logs/2025/c.json",
            "logs/2026/a.json",
            "logs/2026/b.log",
            "meta/file",
            "meta/link",
            "sp ace/a+b%2F",
            "top.txt",
        ]
    );
    let requests = bucket.take();
    assert!(
        requests.iter().all(|r| r.starts_with("LIST")),
        "{requests:?}"
    );
    // Another kind still needs the object's metadata.
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--where", "kind = \"file\""],
    );
    assert!(!output.status.success(), "{}", output_text(&output));
}

/// A HEAD request gives Last-Modified to the second, a listing to the
/// millisecond; an object that needed a HEAD request is compared with the
/// listing's time.
#[test]
fn a_head_request_keeps_the_listed_time() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(&[("plain", "x")], Faults::default());
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "s3_last_modified > timestamp('2026-01-01T00:00:00.250Z') and mtime is null",
        ],
    );
    assert_eq!(sorted(&output), ["plain"]);
    assert_eq!(
        bucket
            .take()
            .iter()
            .filter(|r| r.starts_with("HEAD"))
            .count(),
        1
    );
    // An omitted listing LastModified stays null when HEAD returns one.
    let bucket = Bucket::start(
        &[("plain", "x")],
        Faults {
            omit_list_time: true,
            ..Faults::default()
        },
    );
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "s3_last_modified is null and mtime is null",
        ],
    );
    assert_eq!(sorted(&output), ["plain"]);
    assert_eq!(
        bucket
            .take()
            .iter()
            .filter(|r| r.starts_with("HEAD"))
            .count(),
        1
    );
    // A path condition after one that may send HEAD narrows nothing, so a
    // HEAD failure is still reported regardless of concurrency.
    let bucket = Bucket::start(
        &[("tree/private", "x"), ("tree/public", "x")],
        Faults {
            deny_head: Some("tree/private"),
            ..Faults::default()
        },
    );
    for extra in [&[][..], &["--performance-tuning", "s3-requests=1"][..]] {
        let mut args = vec![
            "find",
            "--on",
            "s3://bucket",
            "tree/",
            "--where",
            "mtime is null and path = 'tree/public'",
        ];
        args.extend_from_slice(extra);
        let output = bucket.find(temp.path(), &args);
        assert!(
            !output.status.success(),
            "{extra:?}: {}",
            output_text(&output)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("403"),
            "{extra:?}: {}",
            output_text(&output)
        );
    }
}

/// An object and keys under its name followed by `/` both print as that
/// name; `--json` tells them apart by kind. A `PATH` names the object.
#[test]
fn an_object_and_a_directory_can_share_a_name() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        &[("tree/a", "object"), ("tree/a/child", "c"), ("tree/b", "b")],
        Faults::default(),
    );
    let output = bucket.find(temp.path(), &["find", "--on", "s3://bucket", "tree"]);
    assert_eq!(
        sorted(&output),
        ["tree/a", "tree/a", "tree/a/child", "tree/b"]
    );
    let output = bucket.find(
        temp.path(),
        &["ls", "--on", "s3://bucket", "tree", "--json"],
    );
    let json = printed(&output);
    assert_eq!(json.len(), 3, "{json:?}");
    assert!(
        json[0].starts_with(r#"{"path":"tree/a","kind":"file","size":6,"#),
        "{json:?}"
    );
    assert_eq!(json[1], r#"{"path":"tree/a","kind":"dir"}"#);
    assert!(
        json[2].starts_with(r#"{"path":"tree/b","kind":"file","#),
        "{json:?}"
    );
    let output = bucket.find(temp.path(), &["find", "--on", "s3://bucket", "tree/a"]);
    assert_eq!(sorted(&output), ["tree/a"]);
    let output = bucket.find(temp.path(), &["find", "--on", "s3://bucket", "tree/a/"]);
    assert_eq!(sorted(&output), ["tree/a/child"]);
}

/// S3 directory buckets and their access points list only prefixes that
/// are empty or end with `/`, and the fixture refuses others. Roots and
/// path conditions still find what they name, and a glob still keeps the
/// listing to the directories that can hold a match.
#[test]
fn directory_buckets_are_listed_with_prefixes_that_end_with_a_slash() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        &[
            ("file", "f"),
            ("logs/file", "x"),
            ("logs/filed/more", "x"),
            ("logs/2025-12/service-a/old.json", "x"),
            ("logs/2026-01/service-a/a.json", "x"),
            ("logs/2026-01/service-a/a.txt", "x"),
            ("logs/2026-01/service-b/b.json", "x"),
            ("logs/2026-02/service-a/c.json", "x"),
            ("other/x", "x"),
        ],
        Faults::default(),
    );
    for name in ["dir--usw2-az1--x-s3", "point--usw2-az1--xa-s3"] {
        let on = format!("s3://{name}");
        for slots in ["1", "32"] {
            let find = |args: &[&str]| {
                let tuning = format!("s3-requests={slots}");
                let output = bucket.find(
                    temp.path(),
                    &[args, &["--on", &on, "--performance-tuning", &tuning][..]].concat(),
                );
                let case = format!("{name} {slots} {args:?}");
                let requests = bucket.take();
                assert!(
                    lists(&requests)
                        .iter()
                        .all(|r| r.trim_end_matches(" /") == "LIST "
                            || r.trim_end_matches(" /").ends_with('/')),
                    "{case}: {requests:?}"
                );
                (sorted(&output), requests)
            };
            assert_eq!(
                find(&["ls", "logs"]).0,
                [
                    "logs/2025-12",
                    "logs/2026-01",
                    "logs/2026-02",
                    "logs/file",
                    "logs/filed",
                ]
            );
            assert_eq!(find(&["find", "file"]).0, ["file"]);
            assert_eq!(find(&["find", "logs/file"]).0, ["logs/file"]);
            assert_eq!(find(&["find", "logs/filed"]).0, ["logs/filed/more"]);
            assert_eq!(
                find(&["find", "--where", "path = 'logs/file'"]).0,
                ["logs/file"]
            );
            let (found, requests) = find(&[
                "find",
                "--where",
                "path glob 'logs/2026-*/service-a/*.json'",
            ]);
            assert_eq!(
                found,
                [
                    "logs/2026-01/service-a/a.json",
                    "logs/2026-02/service-a/c.json",
                ]
            );
            if slots == "32" {
                assert!(
                    !requests.iter().any(|r| r.contains("2025-12")
                        || r.contains("service-b")
                        || r.contains("other")),
                    "{name}: {requests:?}"
                );
            }
            let output = bucket.find(temp.path(), &["find", "--on", &on, "missing"]);
            assert!(!output.status.success(), "{}", output_text(&output));
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("no objects under"),
                "{}",
                output_text(&output)
            );
            bucket.take();
        }
    }
}

#[test]
fn keys_are_decoded_and_a_failed_page_fails_the_listing() {
    let temp = test_support::tempdir().unwrap();
    let keys: Vec<(String, &str)> = (0..1001)
        .map(|i| (format!("prefix/k{i:04}"), "x"))
        .chain([
            ("prefix/line\nbreak%2F".to_owned(), "x"),
            ("prefix/a+b".into(), "x"),
        ])
        .collect();
    let keys: Vec<(&str, &str)> = keys
        .iter()
        .map(|(key, body)| (key.as_str(), *body))
        .collect();
    let bucket = Bucket::start(&keys, Faults::default());
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--null", "prefix"],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    let paths: Vec<&[u8]> = output
        .stdout
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .collect();
    assert_eq!(paths.len(), 1003);
    assert!(paths.contains(&&b"prefix/line\nbreak%2F"[..]));
    assert!(paths.contains(&&b"prefix/a+b"[..]));

    let bucket = Bucket::start(
        &keys,
        Faults {
            partial: true,
            ..Faults::default()
        },
    );
    for args in [vec!["find"], vec!["ls"]] {
        let output = bucket.find(
            temp.path(),
            &[
                args,
                vec![
                    "--on",
                    "s3://bucket",
                    "prefix/",
                    "--performance-tuning",
                    "s3-requests=1",
                ],
            ]
            .concat(),
        );
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("403"),
            "{}",
            output_text(&output)
        );
    }
    let bucket = Bucket::start(
        &keys,
        Faults {
            missing_token: true,
            ..Faults::default()
        },
    );
    let output = bucket.find(temp.path(), &["find", "--on", "s3://bucket", "prefix/"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("continuation token"),
        "{}",
        output_text(&output)
    );
}

/// Where a policy lets only the prefix itself be listed, a listing divided
/// by directory or narrowed by a path condition fails; with nothing printed
/// yet, the listing starts over with one request at a time, which lists
/// only the prefix.
#[test]
fn a_listing_only_the_prefix_may_make_starts_over_with_one_request() {
    let temp = test_support::tempdir().unwrap();
    let keys: Vec<(String, &str)> = (0..40)
        .flat_map(|d| (0..60).map(move |i| (format!("tree/d{d:02}/{i:04}"), "x")))
        .chain([("tree/a".to_owned(), "a"), ("tree/sub/x".to_owned(), "x")])
        .collect();
    let keys: Vec<(&str, &str)> = keys
        .iter()
        .map(|(key, body)| (key.as_str(), *body))
        .collect();
    let bucket = Bucket::start(
        &keys,
        Faults {
            only: Some("tree/"),
            ..Faults::default()
        },
    );
    let output = bucket.find(temp.path(), &["find", "--on", "s3://bucket", "tree/"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).lines().count(),
        40 * 60 + 40 + 3
    );
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "tree/",
            "--where",
            "path = 'tree/a'",
        ],
    );
    assert_eq!(sorted(&output), ["tree/a"]);
    // With one request at a time, an unfiltered listing sends only requests
    // for the prefix itself; a narrowed listing still narrows and falls back
    // if refused before printing.
    bucket.take();
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "tree/",
            "--performance-tuning",
            "s3-requests=1",
        ],
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).lines().count(),
        40 * 60 + 40 + 3
    );
    let requests = bucket.take();
    assert!(requests.iter().all(|r| r == "LIST tree/"), "{requests:?}");

    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "tree/",
            "--where",
            "path glob 'tree/sub/**'",
            "--performance-tuning",
            "s3-requests=1",
        ],
    );
    assert_eq!(sorted(&output), ["tree/sub/x"]);
    let requests = bucket.take();
    assert_eq!(
        requests,
        [
            "LIST tree/",
            "LIST tree/sub/",
            "LIST tree/",
            "LIST tree/",
            "LIST tree/",
        ],
        "{requests:?}"
    );
    // On a normal bucket, s3-requests=1 still narrows to the path condition.
    let normal = Bucket::start(&keys, Faults::default());
    let output = normal.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "tree/",
            "--where",
            "path = 'tree/a'",
            "--performance-tuning",
            "s3-requests=1",
        ],
    );
    assert_eq!(sorted(&output), ["tree/a"]);
    let requests = normal.take();
    assert_eq!(requests, ["LIST tree/", "LIST tree/a"], "{requests:?}");
    // A PATH without a slash names the object or the directory; a policy
    // that refuses the listing of the object's key leaves the directory.
    let output = bucket.find(temp.path(), &["ls", "--on", "s3://bucket", "tree"]);
    let listed = sorted(&output);
    assert_eq!(listed.len(), 42, "{listed:?}");
    assert!(
        ["tree/a", "tree/d00", "tree/sub"]
            .iter()
            .all(|path| listed.iter().any(|line| line == path)),
        "{listed:?}"
    );
    // To a depth, every directory needs its own listing.
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "tree/", "--depth", "2"],
    );
    assert!(!output.status.success());

    // Sequential mode also disables ignore lookahead probes, so --ignore works
    // when only the root prefix may be listed.
    let ignored_keys: Vec<(String, &str)> = (0..1001)
        .map(|i| (format!("tree/a/{i:04}"), "x"))
        .chain([("tree/z/keep".to_owned(), "x")])
        .collect();
    let ignored_keys: Vec<(&str, &str)> = ignored_keys
        .iter()
        .map(|(key, body)| (key.as_str(), *body))
        .collect();
    let bucket = Bucket::start(
        &ignored_keys,
        Faults {
            only: Some("tree/"),
            ..Faults::default()
        },
    );
    for extra in [&[][..], &["--performance-tuning", "s3-requests=1"][..]] {
        let mut args = vec!["find", "--on", "s3://bucket", "tree/", "--ignore", "a/"];
        args.extend_from_slice(extra);
        let output = bucket.find(temp.path(), &args);
        assert_eq!(sorted(&output), ["tree/z", "tree/z/keep"], "{extra:?}");
        let requests = bucket.take();
        if !extra.is_empty() {
            assert!(requests.iter().all(|r| r == "LIST tree/"), "{requests:?}");
        }
    }
}

#[test]
fn find_and_ls_help_and_invalid_arguments() {
    for (args, visible) in [
        (vec!["help"], true),
        (vec!["--help"], true),
        (vec!["--help-all"], true),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .capture_output()
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert_eq!(help.contains("\n  find "), visible, "{help}");
        assert_eq!(help.contains("\n  ls "), visible, "{help}");
        assert!(!help.contains("_ls"));
    }
    for args in [["find", "--help"], ["help", "ls"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .capture_output()
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("--where"), "{help}");
        assert!(help.contains("--on"), "{help}");
    }
    for (args, message) in [
        (vec!["_ls", "s3://bucket/**"], "unrecognized command"),
        (
            vec![
                "find",
                "--on",
                "s3://bucket",
                "--performance-tuning",
                "s3-requests=0",
            ],
            "s3-requests",
        ),
        (
            vec![
                "find",
                "--on",
                "s3://bucket",
                "--performance-tuning",
                "workers=2",
            ],
            "s3-requests",
        ),
        (
            vec!["find", "--performance-tuning", "s3-requests=2"],
            "S3 listings",
        ),
        (vec!["find", "--s3-region", "us-east-1"], "--on s3://BUCKET"),
        (
            vec!["find", "--on", "s3://bucket", "--follow"],
            "filesystem endpoint",
        ),
        (vec!["find", "--rsh", "ssh"], "SSH endpoint"),
        (vec!["find", "--json", "--include", "etag"], "S3 endpoint"),
        (
            vec![
                "find",
                "--on",
                "s3://bucket",
                "--json",
                "--include",
                "ctime",
            ],
            "filesystem endpoint",
        ),
        (vec!["find", "--include", "kind"], "--json"),
        (vec!["find", "--depth", "0"], "0"),
        (vec!["find", "--long", "--json"], "cannot be used"),
        (vec!["find", "--where", "dst.size > 0B"], "no destination"),
        (vec!["find", "--ignore", "-"], "--ignore=-"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(&args)
            .capture_output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{args:?}: {}",
            output_text(&output)
        );
    }
}

#[test]
fn null_comparisons_do_not_fail_and_skip_s3_directories_when_possible() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(BUCKET, Faults::default());

    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--where", "size > 1B"],
    );
    assert_eq!(
        sorted(&output),
        ["logs/2026/a.json", "meta/link", "top.txt"]
    );
    let output = bucket.find(
        temp.path(),
        &["ls", "--on", "s3://bucket", "--where", "size > 1B"],
    );
    assert_eq!(sorted(&output), ["top.txt"]);
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "s3_last_modified > timestamp('2020-01-01T00:00:00Z')",
        ],
    );
    assert_eq!(
        sorted(&output),
        [
            "deep/x/y/z",
            "logs/2025/c.json",
            "logs/2026/a.json",
            "logs/2026/b.log",
            "meta/file",
            "meta/link",
            "sp ace/a+b%2F",
            "top.txt",
        ]
    );
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--where", "not (size > 1B)"],
    );
    assert_eq!(
        sorted(&output),
        [
            "deep/x/y/z",
            "logs/2025/c.json",
            "logs/2026/b.log",
            "meta/file",
            "sp ace/a+b%2F",
        ]
    );

    bucket.take();
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "size > 1B and path glob 'logs/*'",
        ],
    );
    assert_eq!(sorted(&output), Vec::<String>::new());
    let requests = bucket.take();
    assert_eq!(requests, ["LIST logs/ /"], "{requests:?}");

    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "size > 1B and path glob 'logs/*/*.json'",
        ],
    );
    assert_eq!(sorted(&output), ["logs/2026/a.json"]);
    let requests = bucket.take();
    assert!(
        !requests
            .iter()
            .any(|r| r.starts_with("LIST deep") || r.starts_with("LIST meta")),
        "{requests:?}"
    );

    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "s3_last_modified > now - 36500d and path glob 'logs/2026/*'",
        ],
    );
    assert_eq!(sorted(&output), ["logs/2026/a.json", "logs/2026/b.log"]);
    let requests = bucket.take();
    assert_eq!(requests, ["LIST logs/2026/ /"], "{requests:?}");

    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "size > 1B and path = 'top.txt'",
        ],
    );
    assert_eq!(sorted(&output), ["top.txt"]);
    let requests = bucket.take();
    assert_eq!(requests, ["LIST top.txt"], "{requests:?}");

    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "logs",
            "--where",
            "size > 1B and path glob 'logs/*/*.json'",
        ],
    );
    assert_eq!(sorted(&output), ["logs/2026/a.json"]);
    let mut requests = bucket.take();
    requests.sort();
    assert_eq!(
        requests,
        [
            "LIST logs",
            "LIST logs/ /",
            "LIST logs/2025/ /",
            "LIST logs/2026/ /",
        ]
    );
}

fn count(requests: &[String], kind: &str) -> usize {
    requests.iter().filter(|r| r.starts_with(kind)).count()
}

/// Asking for the kind sends a HEAD request, which finds that `meta/link`
/// is a symlink; it still sorts by its listed size.
#[test]
fn sorting_by_size_keeps_the_listed_size_when_output_needs_a_head_request() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(BUCKET, Faults::default());
    let find = |extra: &[&str]| {
        let mut args = vec![
            "find",
            "--on",
            "s3://bucket",
            "meta",
            "--sort",
            "size:desc",
            "--limit",
            "1",
        ];
        args.extend(extra);
        printed(&bucket.find(temp.path(), &args))
    };
    assert_eq!(find(&[]), ["meta/link"]);
    assert_eq!(
        find(&["--json", "--include", "kind"]),
        [r#"{"path":"meta/link","kind":"symlink"}"#]
    );
}

/// Tag conditions need one tagging request an object. A key removed since
/// it was listed is skipped; a missing bucket fails the listing.
#[test]
fn tag_lookups_skip_removed_objects_and_fail_on_a_missing_bucket() {
    let temp = test_support::tempdir().unwrap();
    let args = [
        "find",
        "--on",
        "s3://bucket",
        "logs",
        "--where",
        "s3_tag('Project') = 'archive'",
    ];
    let bucket = Bucket::start(BUCKET, Faults::default());
    assert_eq!(
        sorted(&bucket.find(temp.path(), &args)),
        ["logs/2025/c.json", "logs/2026/a.json", "logs/2026/b.log"]
    );
    assert_eq!(count(&bucket.take(), "TAGS"), 3);

    let removed = Bucket::start(
        BUCKET,
        Faults {
            tagging_error: Some("NoSuchKey"),
            ..Faults::default()
        },
    );
    assert!(printed(&removed.find(temp.path(), &args)).is_empty());

    let missing = Bucket::start(
        BUCKET,
        Faults {
            tagging_error: Some("NoSuchBucket"),
            ..Faults::default()
        },
    );
    let output = missing.find(temp.path(), &args);
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("GetObjectTagging"),
        "{}",
        output_text(&output)
    );
}

/// Metadata and tags that are requested together count in the order of the
/// expression, as if one had followed the other.
#[test]
fn lookups_made_together_keep_the_order_of_the_expression() {
    let temp = test_support::tempdir().unwrap();
    let gone = Faults {
        tagging_error: Some("NoSuchKey"),
        ..Faults::default()
    };
    let refused = Faults {
        list_only: true,
        ..gone
    };
    // HEAD is refused, or gives metadata that syq cannot read, while tagging
    // says that the object is gone. An object that is gone is skipped.
    for (faults, expression, error) in [
        (refused, "s3_tag('Project') = s3_meta('Project')", None),
        (
            refused,
            "s3_meta('Project') = s3_tag('Project')",
            Some("403"),
        ),
        (gone, "has_s3_tag('Project') = (mode = 0o644)", None),
        (
            gone,
            "(mode = 0o644) = has_s3_tag('Project')",
            Some("metadata version 3"),
        ),
    ] {
        let bucket = Bucket::start(&[("rawmeta", "x")], faults);
        let args = ["find", "--on", "s3://bucket", "--where", expression];
        let output = bucket.find(temp.path(), &args);
        assert!(output.stdout.is_empty());
        let text = output_text(&output);
        match error {
            None => assert!(output.status.success(), "{expression}: {text}"),
            Some(error) => assert!(
                !output.status.success() && text.contains(error),
                "{expression}: {text}"
            ),
        }
    }
    // The first also goes first where only one request is made at a time.
    let bucket = Bucket::start(&[("rawmeta", "x")], Faults::default());
    for (expression, order) in [
        ("s3_tag('Project') = s3_meta('Project')", ["TAGS", "HEAD"]),
        ("s3_meta('Project') = s3_tag('Project')", ["HEAD", "TAGS"]),
    ] {
        let args = ["find", "--on", "s3://bucket", "--where", expression];
        let one = ["--performance-tuning", "s3-requests=1"];
        let output = bucket.find(temp.path(), &[&args[..], &one].concat());
        assert_eq!(printed(&output), ["rawmeta"]);
        let order = order.map(|kind| format!("{kind} rawmeta"));
        assert_eq!(bucket.take()[1..], order);
    }
}

/// Objects that the listing rules out do not keep those that need a lookup
/// apart: here more lie between 40 matches than `map` reads ahead.
#[test]
fn a_mapping_reads_metadata_of_scattered_matches_together() {
    let temp = test_support::tempdir().unwrap();
    let keys: Vec<String> = (0..8000).map(|i| format!("k/{i:04}")).collect();
    let objects: Vec<(&str, &str)> = (keys.iter().enumerate())
        .map(|(i, key)| (key.as_str(), if i % 200 == 0 { "xx" } else { "x" }))
        .collect();
    let bucket = Bucket::start(
        &objects,
        Faults {
            heads_together: 40,
            ..Faults::default()
        },
    );
    let mut args = vec!["map", "--from", "s3://bucket", "--src-dir", "k"];
    args.extend(["--include", "kind", "--where", "src.size > 1B"]);
    let written = printed(&bucket.find(temp.path(), &args));
    assert_eq!(written.len(), 40);
    for (line, key) in written.iter().zip(keys.iter().step_by(200)) {
        assert!(line.contains(key.as_str()), "{line}");
    }
}

/// An object that the selection fails on ends the mapping, before requests
/// for the objects after it.
#[test]
fn a_mapping_looks_up_nothing_after_an_object_its_selection_fails_on() {
    let temp = test_support::tempdir().unwrap();
    let mut objects = vec![("k/a", "xx"), ("k/b", "x")];
    let keys: Vec<String> = (0..50).map(|i| format!("k/c{i:02}")).collect();
    objects.extend(keys.iter().map(|key| (key.as_str(), "xx")));
    let bucket = Bucket::start(&objects, Faults::default());
    let output = bucket.find(
        temp.path(),
        &[
            "map",
            "--from",
            "s3://bucket",
            "--src-dir",
            "k",
            "--where",
            "2B / (src.size / 1B - 1) > 0B and src.kind = 'file'",
        ],
    );
    assert!(!output.status.success(), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(text.contains("division by zero"), "{text}");
    let mut requests = bucket.take();
    requests.retain(|request| request.starts_with("HEAD"));
    assert_eq!(requests, ["HEAD k", "HEAD k/a"]);
}

/// The implicit base, `.` and `./` all validate the same bucket with one LIST.
#[test]
fn a_zero_limit_checks_the_bucket() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(BUCKET, Faults::default());
    let args = ["find", "--on", "s3://bucket", "--limit", "0"];
    let missing = Bucket::start(
        BUCKET,
        Faults {
            missing_bucket: true,
            ..Faults::default()
        },
    );
    for paths in [&[][..], &["."], &["./"], &[".", "./"]] {
        let args = [&args[..], paths].concat();
        assert!(printed(&bucket.find(temp.path(), &args)).is_empty());
        assert_eq!(bucket.take(), ["LIST "]);

        let output = missing.find(temp.path(), &args);
        assert!(!output.status.success(), "{}", output_text(&output));
        assert!(output.stdout.is_empty());
        assert_eq!(missing.take(), ["LIST "]);
    }

    // Permission for a named prefix validates only that root.
    let restricted = Bucket::start(
        BUCKET,
        Faults {
            only: Some("logs/"),
            ..Faults::default()
        },
    );
    let named = [&args[..], &["logs/"]].concat();
    assert!(printed(&restricted.find(temp.path(), &named)).is_empty());
    assert_eq!(restricted.take(), ["LIST logs/"]);
    let both = [&named[..], &["."]].concat();
    let output = restricted.find(temp.path(), &both);
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(restricted.take(), ["LIST logs/", "LIST "]);
}

/// `s3_meta` reads the user metadata a HEAD request returns without
/// decoding syq's own metadata, which here has an unknown format; a stored
/// Unix field still needs it.
#[test]
fn user_metadata_does_not_need_readable_syq_metadata() {
    let temp = test_support::tempdir().unwrap();
    let bucket = Bucket::start(&[("rawmeta/a", "a"), ("rawmeta/b", "b")], Faults::default());
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "s3_meta('Project') = 'archive' and name = 'a'",
        ],
    );
    assert_eq!(printed(&output), ["rawmeta/a"]);
    let output = bucket.find(
        temp.path(),
        &["find", "--on", "s3://bucket", "--where", "mode = 0o644"],
    );
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("metadata version 3"),
        "{}",
        output_text(&output)
    );
}

/// With a slow lookup pending that could reach the limit, listing waits for
/// it instead of reading more pages.
#[test]
fn a_limit_stops_listing_while_lookups_are_pending() {
    let temp = test_support::tempdir().unwrap();
    let keys: Vec<(String, &str)> = (0..20).map(|i| (format!("k/{i:02}"), "x")).collect();
    let keys: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let bucket = Bucket::start(
        &keys,
        Faults {
            page: Some(1),
            ..Faults::default()
        },
    );
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "has_s3_tag('Project')",
            "--limit",
            "1",
            "--performance-tuning",
            "s3-requests=1",
        ],
    );
    assert_eq!(printed(&output), ["k/00"]);
    let requests = bucket.take();
    assert_eq!(requests, ["LIST ", "TAGS k/00"], "{requests:?}");
}

/// `find` and `map` start with more lookups at a time than 32, and write what
/// they find in the listed order.
#[test]
fn metadata_of_many_objects_is_read_together_and_written_in_order() {
    let temp = test_support::tempdir().unwrap();
    let keys: Vec<String> = (0..100).map(|i| format!("k/meta{i:03}")).collect();
    let objects: Vec<(&str, &str)> = keys.iter().map(|key| (key.as_str(), "x")).collect();
    for args in [
        &["find", "--on", "s3://bucket", "k/", "--json", "--include"][..],
        &[
            "map",
            "--from",
            "s3://bucket",
            "--src-dir",
            "k",
            "--include",
        ],
    ] {
        let bucket = Bucket::start(
            &objects,
            Faults {
                heads_together: 40,
                ..Faults::default()
            },
        );
        let output = bucket.find(temp.path(), &[args, &["kind"]].concat());
        let written = printed(&output);
        assert_eq!(written.len(), keys.len());
        for (line, key) in written.iter().zip(&keys) {
            assert!(line.contains(key) && line.contains("file"), "{line}");
        }
        let requests = bucket.take();
        assert!(count(&requests, "HEAD") <= keys.len() + 1, "{requests:?}");
    }
}

/// A lookup that the service refuses is sent again within the request limit,
/// which heeds the time the service names. The SDK alone would wait a second
/// at most, as it ignores that time with HTTP 503.
#[test]
fn refused_lookups_wait_as_long_as_the_service_asks() {
    let temp = test_support::tempdir().unwrap();
    let mut bucket = Bucket::start(
        &[("rawmeta", "x")],
        Faults {
            retry_after: Some("2"),
            ..Faults::default()
        },
    );
    bucket.retries = "2";
    let start = std::time::Instant::now();
    let output = bucket.find(
        temp.path(),
        &[
            "find",
            "--on",
            "s3://bucket",
            "--where",
            "s3_meta('Project') = s3_tag('Project')",
        ],
    );
    assert_eq!(printed(&output), ["rawmeta"]);
    assert!(
        start.elapsed() >= Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    let mut requests = bucket.take();
    requests.sort();
    assert_eq!(
        requests,
        [
            "HEAD rawmeta",
            "HEAD rawmeta",
            "LIST ",
            "TAGS rawmeta",
            "TAGS rawmeta"
        ]
    );
}

#[test]
fn diff_streams_byte_order_across_pages_and_parallel_shards() {
    let temp = test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("empty")).unwrap();
    let keys = [
        ("-", "first"),
        ("0-", "0"),
        ("0/f", "1"),
        ("6/x", "2"),
        ("A", "3"),
        ("C", "4"),
        ("deep/", ""),
        ("z", "5"),
    ];
    let args = ["diff", "--from", "s3://bucket", ".", "empty"];
    let bucket = Bucket::start(
        &keys,
        Faults {
            page: Some(1),
            list_only: true,
            ..Default::default()
        },
    );
    let out = bucket.run(temp.path(), &args, true);
    assert_eq!(out.status.code(), Some(1), "{}", output_text(&out));
    let names = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        names
            .lines()
            .map(|l| l.strip_prefix("only-left\t").unwrap())
            .collect::<Vec<_>>(),
        ["-", "0", "0-", "0/f", "6", "6/x", "A", "C", "deep", "z"]
    );
    assert!(!bucket.take().iter().any(|r| r.starts_with("HEAD")));
    let incomplete = Bucket::start(
        &keys,
        Faults {
            partial: true,
            page: Some(1),
            ..Default::default()
        },
    );
    let out = incomplete.run(temp.path(), &args, true);
    assert_eq!(out.status.code(), Some(2), "{}", output_text(&out));
}

#[test]
fn explicit_download_directories_share_the_first_listing_round() {
    let temp = crate::test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        &[
            ("left/a", "a"),
            ("left/b", "b"),
            ("right/c", "c"),
            ("third/d", "d"),
        ],
        Faults {
            page: Some(1),
            wait_for_pair: true,
            ..Default::default()
        },
    );
    for ordered in [false, true] {
        let output = bucket.run(
            temp.path(),
            &[
                "cp",
                "--from",
                "s3://bucket",
                "--src-dir",
                "left",
                "--srcs-in",
                "right",
                "--src-dir",
                "third",
                "--into",
                "restore",
                "--dry-run",
            ],
            ordered,
        );
        let requests = bucket.take();
        assert!(
            output.status.success(),
            "{} {requests:?}",
            output_text(&output)
        );
        for key in ["left", "right", "third"] {
            assert_eq!(
                requests
                    .iter()
                    .filter(|s| **s == format!("HEAD {key}"))
                    .count(),
                1
            );
        }
        let mut pages = lists(&requests)
            .into_iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        // The third directory gets a chance to reuse a connection, even
        // with room to start all three together.
        let first = |of: &str| pages.iter().position(|page| *page == of);
        let others = first("LIST left/").max(first("LIST right/"));
        assert!(others < first("LIST third/"), "{requests:?}");
        // The first goes on, which can take requests further ahead.
        let left = pages.iter().filter(|page| **page == "LIST left/").count();
        assert!((2..=6).contains(&left), "{requests:?}");
        pages.retain(|page| *page != "LIST left/");
        assert_eq!(pages, ["LIST right/", "LIST third/"], "{requests:?}");
    }
}

/// Names that could be an object's or a directory's are looked up together,
/// and what is a directory is listed together with the others, wherever the
/// copy lists its sources first.
#[test]
fn several_names_are_looked_up_and_listed_side_by_side() {
    let temp = crate::test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        &[
            ("left/a", "a"),
            ("left/b", "b"),
            ("object", "o"),
            ("right/c", "c"),
        ],
        Faults {
            wait_for_pair: true,
            ..Default::default()
        },
    );
    let download = ["--into", "restore"];
    let within = ["--to", "s3://other", "--into", "copy"];
    for first in ["left", "--src-dir=left"] {
        for (destination, ordered) in [
            (&download[..], false),
            (&download[..], true),
            (&within[..], false),
        ] {
            let mut args = vec!["cp", "--dry-run", "-v", "--from", "s3://bucket", first];
            args.extend(["--src", "right", "--src", "object"]);
            args.extend(destination);
            let output = bucket.run(temp.path(), &args, ordered);
            let requests = bucket.take();
            let case = format!("{args:?} {ordered} {requests:?} {}", output_text(&output));
            assert!(output.status.success(), "{case}");
            for name in ["left", "object", "right"] {
                let asked = requests.iter().filter(|r| **r == format!("HEAD {name}"));
                assert!(asked.count() >= 1, "{case}");
            }
            let mut pages = lists(&requests);
            pages.retain(|page| !page.contains("copy") && !page.contains("restore"));
            pages.sort_unstable();
            assert_eq!(pages, ["LIST left/", "LIST right/"], "{case}");
            for key in ["left/a", "left/b", "object", "right/c"] {
                assert!(output_text(&output).contains(key), "{key}: {case}");
            }
        }
    }
}

/// Whichever answer comes first, the first source that fails is the one that
/// is reported, and nothing is copied.
#[test]
fn the_first_of_several_names_to_fail_is_reported() {
    let temp = crate::test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        &[("a/1", "a"), ("b/2", "b"), ("c", "object")],
        Faults::default(),
    );
    let download = ["--into", "restore"];
    let within = ["--to", "s3://other", "--into", "copy"];
    for (destination, ordered) in [
        (&download[..], false),
        (&download[..], true),
        (&within[..], false),
    ] {
        let mut args = vec!["cp", "--from", "s3://bucket", "a", "gone", "b"];
        args.extend(["lost", "c"]);
        args.extend(destination);
        let output = bucket.run(temp.path(), &args, ordered);
        let requests = bucket.take();
        let text = output_text(&output);
        assert!(!output.status.success(), "{text}");
        assert!(
            text.contains("\"gone\" contains no objects"),
            "{text} {requests:?}"
        );
        assert!(!text.contains("lost"), "{text}");
        assert!(!temp.path().join("restore/a").exists());
    }
}

#[test]
fn a_conflicting_directory_stops_the_whole_download_before_file_reads() {
    let temp = crate::test_support::tempdir().unwrap();
    let bucket = Bucket::start(
        &[
            ("left/a", "a"),
            ("right", "object"),
            ("right/b", "b"),
            ("third/d", "d"),
        ],
        Faults::default(),
    );
    let output = bucket.run(
        temp.path(),
        &[
            "cp",
            "--from",
            "s3://bucket",
            "--src-dir",
            "left",
            "--src-dir",
            "right",
            "--src-dir",
            "third",
            "--into",
            "restore",
        ],
        false,
    );
    let requests = bucket.take();
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("right"),
        "{}",
        output_text(&output)
    );
    assert!(requests.iter().any(|s| s == "HEAD right"), "{requests:?}");
    assert!(
        !requests
            .iter()
            .any(|s| s == "HEAD left/a" || s == "HEAD right/b"),
        "{requests:?}"
    );
    assert!(!temp.path().join("restore/left/a").exists());
}
