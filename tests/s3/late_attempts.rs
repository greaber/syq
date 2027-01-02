//! The service has a file and does not answer, so syq sends it once more. The first attempt can
//! still be stored after the copy.
use super::*;
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// What the service has of an object: its size, when it was stored, and the fields with it.
type Object = (usize, u64, Vec<(String, String)>);
#[derive(Default)]
struct Bucket {
    objects: BTreeMap<String, Object>,
    attempts: BTreeMap<String, usize>,
    /// How many first attempts were stored late, and how many of their connections had ended with
    /// a reset by then.
    late: usize,
    resets: usize,
}
static BUCKET: Mutex<Option<Bucket>> = Mutex::new(None);
fn bucket<T>(with: impl FnOnce(&mut Bucket) -> T) -> T {
    let mut bucket = BUCKET.lock().unwrap_or_else(|error| error.into_inner());
    with(bucket.get_or_insert_default())
}
fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs()
}
fn date(seconds: u64) -> String {
    let date = aws_smithy_types::DateTime::from_secs(seconds as i64);
    let form = aws_smithy_types::date_time::Format::HttpDate;
    date.fmt(form).unwrap()
}

pub(super) fn serve(
    socket: &mut TcpStream,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let key = path.strip_prefix("/bucket/").unwrap_or_default().to_owned();
    let clock = ("Date".to_owned(), date(now()));
    match method {
        "GET" if query.contains("list-type=") => {
            let object = |(key, (size, at, _)): (&String, &Object)| {
                let at = aws_smithy_types::DateTime::from_secs(*at as i64);
                let form = aws_smithy_types::date_time::Format::DateTime;
                let at = at.fmt(form).unwrap();
                format!("<Contents><Key>{key}</Key><Size>{size}</Size><ETag>\"put\"</ETag><LastModified>{at}</LastModified></Contents>")
            };
            let objects: String = bucket(|bucket| bucket.objects.iter().map(object).collect());
            let list = format!(
                "<ListBucketResult><IsTruncated>false</IsTruncated>{objects}</ListBucketResult>"
            );
            reply(socket, 200, &[clock], list.as_bytes(), false);
        }
        "HEAD" => match bucket(|bucket| bucket.objects.get(&key).cloned()) {
            Some((size, at, mut fields)) => {
                fields.push(("Content-Length".into(), size.to_string()));
                fields.push(("ETag".into(), "\"put\"".into()));
                fields.push(("Last-Modified".into(), date(at)));
                fields.push(clock);
                reply(socket, 200, &fields, b"", true);
            }
            None => reply(socket, 404, &[clock], b"", true),
        },
        "PUT" => {
            // None of them is so large that it is worth a condition, or the service keeps none.
            assert!(!headers.contains_key("if-none-match"), "{target}");
            let size = headers["content-length"].parse().unwrap();
            socket.read_exact(&mut vec![0; size]).unwrap();
            let meta = headers.iter().filter(|(n, _)| n.starts_with("x-amz-meta-"));
            let meta: Vec<_> = meta.map(|(n, v)| (n.clone(), v.clone())).collect();
            let first = bucket(|bucket| {
                let attempts = bucket.attempts.entry(key.clone()).or_default();
                *attempts += 1;
                *attempts == 1
            });
            if first && ["tree/new", "tree/old"].contains(&&*key) {
                let ended = socket.read(&mut [0]);
                // The next run comes later than a note of the last one says.
                thread::sleep(Duration::from_secs(1));
                return bucket(|bucket| {
                    bucket.objects.insert(key, (size, now() + 600, meta));
                    bucket.late += 1;
                    bucket.resets += usize::from(ended.is_err());
                });
            }
            bucket(|bucket| bucket.objects.insert(key, (size, now(), meta)));
            reply(
                socket,
                200,
                &[("ETag".into(), "\"put\"".into()), clock],
                b"",
                false,
            );
        }
        _ => panic!("unexpected {method} {target}"),
    }
}

/// At any service, also if the file is small or replaces another one. What is stored late is the
/// same file, and the next copy finds it so.
#[test]
fn a_silent_file_goes_twice_and_may_be_stored_late() {
    let temp = test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for name in ["a", "b", "c", "d", "e", "f", "new", "old"] {
        std::fs::write(temp.path().join("tree").join(name), [b'x'; 100]).unwrap();
    }
    bucket(|bucket| {
        bucket
            .objects
            .insert("tree/old".into(), (9, 1_600_000_000, Vec::new()))
    });
    let server = Server::start("late-attempts");
    let copy = || {
        let started = std::time::Instant::now();
        let output = server
            .command_with_part_size(temp.path(), 1, false)
            .args(["--s3-endpoint", &server.address])
            .args(["--srcs-in", "tree", "--to", "s3://bucket", "--into", "tree"])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        (started.elapsed(), output_text(&output))
    };
    let (took, _) = copy();
    assert!(took < Duration::from_secs(5), "{took:?}");
    let attempts = || bucket(|bucket| bucket.attempts.clone());
    let expected = ["a", "b", "c", "d", "e", "f", "new", "old"].map(|name| {
        let twice = ["new", "old"].contains(&name);
        (format!("tree/{name}"), 1 + usize::from(twice))
    });
    assert_eq!(attempts(), BTreeMap::from(expected.clone()));
    let started = std::time::Instant::now();
    while bucket(|bucket| bucket.late) < 2 {
        assert!(started.elapsed() < Duration::from_secs(10), "none is late");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(bucket(|bucket| bucket.resets), 2);
    let (_, text) = copy();
    assert_eq!(attempts(), BTreeMap::from(expected), "{text}");
}
