use super::*;
use serde_json::json;

fn parse(line: &str) -> Result<Request, Rejected> {
    Request::parse(line.as_bytes())
}

fn rejected(line: &str) -> (Value, String) {
    let rejected = parse(line).expect_err(line);
    (rejected.id, rejected.error)
}

#[test]
fn requests_parse_ids_ops_and_args() {
    let request = parse(r#"{"id": 7, "op": "ls", "args": ["-l", "dir"]}"#).unwrap();
    assert_eq!(request.id, json!(7));
    assert_eq!(request.op, Op::Command("ls"));
    assert_eq!(request.args, [OsString::from("-l"), OsString::from("dir")]);

    let request = parse(r#"{"id": "a-1", "op": "ping"}"#).unwrap();
    assert_eq!(request.id, json!("a-1"));
    assert_eq!(request.op, Op::Ping);
    assert!(request.args.is_empty());

    for (op, expected) in [
        ("version", Op::Version),
        ("shutdown", Op::Shutdown),
        ("find", Op::Command("find")),
        ("cp", Op::Command("cp")),
        ("rm", Op::Command("rm")),
    ] {
        let line = format!(r#"{{"id": 1, "op": "{op}"}}"#);
        assert_eq!(parse(&line).unwrap().op, expected);
    }
}

#[test]
fn base64_args_carry_bytes_that_are_not_utf8() {
    let request =
        parse(r#"{"id": 1, "op": "rm", "args": [{"encoding": "base64", "value": "/2E="}]}"#)
            .unwrap();
    assert_eq!(request.args, [OsString::from_vec(vec![0xff, b'a'])]);
    for bad in [
        r#"{"encoding": "hex", "value": "ff"}"#,
        r#"{"encoding": "base64"}"#,
        r#"{"encoding": "base64", "value": "/2E=", "extra": 1}"#,
        r#"{"encoding": "base64", "value": "!!"}"#,
        "3",
        "null",
    ] {
        let line = format!(r#"{{"id": 1, "op": "rm", "args": [{bad}]}}"#);
        let (id, _) = rejected(&line);
        assert_eq!(id, json!(1), "{bad}");
    }
}

#[test]
fn malformed_requests_are_rejected_under_their_id_when_it_is_usable() {
    for line in [
        "not json",
        "[1, 2]",
        r#"{"op": "ping"}"#,
        r#"{"id": -1, "op": "ping"}"#,
        r#"{"id": 1.5, "op": "ping"}"#,
        r#"{"id": null, "op": "ping"}"#,
        r#"{"id": {"x": 1}, "op": "ping"}"#,
    ] {
        assert_eq!(rejected(line).0, Value::Null, "{line}");
    }
    for (line, message) in [
        (r#"{"id": 3}"#, "\"op\""),
        (r#"{"id": 3, "op": "map"}"#, "unknown op \"map\""),
        (r#"{"id": 3, "op": "ls", "args": "-l"}"#, "must be an array"),
        (
            r#"{"id": 3, "op": "ls", "cwd": "/"}"#,
            "unknown request field \"cwd\"",
        ),
        (
            r#"{"id": 3, "op": "ping", "args": ["x"]}"#,
            "ping takes no args",
        ),
    ] {
        let (id, error) = rejected(line);
        assert_eq!(id, json!(3), "{line}");
        assert!(error.contains(message), "{line}: {error}");
    }
}

fn connection(input: &[u8]) -> Connection {
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("input");
    fs::write(&path, input).unwrap();
    let mut connection = Connection::new(
        File::open(&path).unwrap(),
        File::options().write(true).open(&path).unwrap(),
    );
    while !connection.input_ended {
        connection.fill();
    }
    connection
}

#[test]
fn lines_are_split_and_a_last_line_needs_no_newline() {
    let mut input = connection(b"{\"a\":1}\n\n{\"b\":2}\r\n{\"c\":3}");
    assert_eq!(
        input.take_line(),
        Some(Line::Request(b"{\"a\":1}".to_vec()))
    );
    assert_eq!(input.take_line(), Some(Line::Request(Vec::new())));
    assert_eq!(
        input.take_line(),
        Some(Line::Request(b"{\"b\":2}\r".to_vec()))
    );
    assert_eq!(
        input.take_line(),
        Some(Line::Request(b"{\"c\":3}".to_vec()))
    );
    assert_eq!(input.take_line(), None);
    assert!(input.finished());
}

#[test]
fn a_line_longer_than_the_limit_is_skipped_without_being_held() {
    let mut long = vec![b'x'; MAX_LINE + 1];
    long.extend_from_slice(b"\nnext\n");
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("input");
    fs::write(&path, &long).unwrap();
    let mut input = Connection::new(
        File::open(&path).unwrap(),
        File::options().write(true).open(&path).unwrap(),
    );
    let mut answers = Vec::new();
    let mut held = 0;
    while !input.input_ended || !input.buffer.is_empty() {
        if let Some(line) = input.take_line() {
            answers.push(line);
            continue;
        }
        if input.input_ended {
            break;
        }
        input.fill();
        held = held.max(input.buffer.len());
    }
    assert_eq!(
        answers,
        [Line::TooLong, Line::Request(b"next".to_vec())],
        "the long line is reported once and what follows it is kept"
    );
    assert!(held <= MAX_LINE + READ_CHUNK, "held {held} bytes");

    // A long line that arrives whole, newline included, is reported too.
    let mut input = connection(&long);
    assert_eq!(input.take_line(), Some(Line::TooLong));
    assert_eq!(input.take_line(), Some(Line::Request(b"next".to_vec())));
}

#[test]
fn events_carry_whole_lines_and_split_only_very_long_ones() {
    let (read, _write) = pipe().unwrap();
    let mut stream = Stream::new("stdout", read);
    let id = json!("r");
    let mut events = Vec::new();
    stream.partial.extend_from_slice(b"one\ntwo\npart");
    stream.take_events(&id, false, &mut events);
    assert_eq!(stream.partial, b"part");
    stream.partial.extend_from_slice(&[0xff, b'\n']);
    stream
        .partial
        .extend(std::iter::repeat_n(b'y', MAX_EVENT + 3));
    stream.take_events(&id, true, &mut events);
    assert!(stream.partial.is_empty());
    let events: Vec<Value> = events
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    let data: Vec<(String, String)> = events
        .iter()
        .map(|event| {
            assert_eq!(event["id"], id);
            assert_eq!(event["type"], "event");
            assert_eq!(event["stream"], "stdout");
            (
                event["encoding"].as_str().unwrap().to_owned(),
                event["data"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(data[0], ("utf-8".to_owned(), "one\n".to_owned()));
    assert_eq!(data[1], ("utf-8".to_owned(), "two\n".to_owned()));
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"part\xff\n");
    assert_eq!(data[2], ("base64".to_owned(), encoded));
    assert_eq!(data[3].1.len(), MAX_EVENT);
    assert_eq!(data[4].1, "yyy");
    assert_eq!(data.len(), 5);
}

#[test]
fn replies_put_the_id_first_and_omit_absent_fields() {
    let id = json!(5);
    let reply = serde_json::to_string(&Outcome::failed(&id, 2, "bad".to_owned())).unwrap();
    assert_eq!(
        reply,
        r#"{"id":5,"type":"result","ok":false,"exit_code":2,"error":"bad"}"#
    );
    let reply = serde_json::to_string(&Outcome::success(&id)).unwrap();
    assert_eq!(
        reply,
        r#"{"id":5,"type":"result","ok":true,"exit_code":0,"error":null}"#
    );
}

/// A directory for sockets that only this user can access.
fn private_directory() -> tempfile::TempDir {
    let directory = crate::test_support::short_tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[test]
fn the_socket_is_private_and_answers_only_its_own_user() {
    let directory = private_directory();
    let path = directory.path().join("s");
    let listener = Listener::bind(&path).unwrap();
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    // SAFETY: geteuid has no preconditions.
    let user = unsafe { libc::geteuid() };
    assert_eq!(metadata.uid(), user);

    // The kernel reports this test's own user for the client; a daemon
    // running as anyone else turns it away unanswered.
    let mut stranger = UnixStream::connect(&path).unwrap();
    // Before the refusal: macOS rejects socket options on a disconnected
    // socket.
    stranger
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let wait = |listener: &Listener| {
        crate::sys::wait_readable(listener.listener.as_raw_fd(), Duration::from_secs(10))
    };
    wait(&listener);
    assert!(listener
        .accept_from(user.wrapping_add(1))
        .unwrap()
        .is_none());
    assert_eq!(
        stranger.read(&mut [0; 1]).unwrap(),
        0,
        "refused client sees EOF"
    );

    let _client = UnixStream::connect(&path).unwrap();
    wait(&listener);
    assert!(listener.accept_from(user).unwrap().is_some());

    // Nothing at the path is ever replaced, not even a stale socket.
    let error = Listener::bind(&path).err().unwrap().to_string();
    assert!(error.contains("already exists"), "{error}");
    drop(listener);
    assert!(!path.exists(), "the daemon removes its own socket");
}

#[test]
fn a_socket_needs_a_private_directory_and_a_replaced_one_is_left_alone() {
    let directory = private_directory();
    let shared = directory.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
    let error = Listener::bind(&shared.join("s")).err().unwrap().to_string();
    assert!(error.contains("no one else can access"), "{error}");
    assert!(!shared.join("s").exists());

    let path = directory.path().join("s");
    let listener = Listener::bind(&path).unwrap();
    fs::rename(&path, directory.path().join("moved")).unwrap();
    fs::write(&path, b"someone else's").unwrap();
    drop(listener);
    assert_eq!(fs::read(&path).unwrap(), b"someone else's");
}
