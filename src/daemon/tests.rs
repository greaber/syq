use super::*;
use serde_json::json;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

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
    // The form syq's JSON output gives paths is accepted as it is.
    let request =
        parse(r#"{"id": 1, "op": "rm", "args": [{"encoding": "utf-8", "value": "a b"}]}"#).unwrap();
    assert_eq!(request.args, [OsString::from("a b")]);
    for bad in [
        r#"{"encoding": "hex", "value": "ff"}"#,
        r#"{"encoding": "utf-8", "value": 3}"#,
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
fn arguments_with_nul_bytes_are_rejected() {
    for bad in [
        r#""a\u0000b""#,
        r#"{"encoding": "utf-8", "value": "a\u0000"}"#,
        r#"{"encoding": "base64", "value": "YQBi"}"#,
    ] {
        let line = format!(r#"{{"id": 1, "op": "rm", "args": [{bad}]}}"#);
        let (id, error) = rejected(&line);
        assert_eq!(id, json!(1), "{bad}");
        assert!(error.contains("NUL"), "{bad}: {error}");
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
    assert!(!stream.take_events(&id, false, &mut events, usize::MAX));
    assert_eq!(stream.partial, b"part");
    stream.partial.extend_from_slice(&[0xff, b'\n']);
    stream
        .partial
        .extend(std::iter::repeat_n(b'y', MAX_EVENT + 3));
    assert!(!stream.take_events(&id, true, &mut events, usize::MAX));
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

/// Each event repeats the request's id, so one read of many short lines
/// under a long id is encoded a batch at a time, not all at once.
#[test]
fn events_for_one_read_are_encoded_in_bounded_batches() {
    let (read, _write) = pipe().unwrap();
    let mut stream = Stream::new("stdout", read);
    let id = json!("i".repeat(100 << 10));
    let lines = 200;
    stream.partial = b"\n".repeat(lines);
    let one_event = {
        let mut event = Vec::new();
        write_event(&mut event, &id, "stdout", b"\n");
        event.len()
    };
    let mut seen = 0;
    let mut batches = 0;
    loop {
        let mut events = Vec::new();
        let more = stream.take_events(&id, false, &mut events, EVENT_BATCH);
        assert!(
            events.len() < EVENT_BATCH + one_event,
            "a batch of {} bytes",
            events.len()
        );
        seen += events.len() / one_event;
        batches += 1;
        if !more {
            break;
        }
    }
    assert_eq!(seen, lines);
    assert!(stream.partial.is_empty());
    assert_eq!(batches, lines);
}

/// Replies a client is not reading wait in memory instead of blocking the
/// daemon, and go out once it reads. A failure other than a closed reader
/// is kept, as for the daemon's stdout it decides the exit status.
#[test]
fn replies_wait_for_a_client_that_is_not_reading() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let mut connection = Connection::socket(ours).unwrap();
    let id = json!(1);
    let mut sent = 0;
    while !connection.blocked() {
        connection.send_line(&Outcome::success(&id));
        sent += 1;
        assert!(sent < 10_000_000, "the socket never filled");
    }
    assert!(!connection.output_failed);
    theirs
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let expected = sent * (serde_json::to_vec(&Outcome::success(&id)).unwrap().len() + 1);
    let mut received = 0;
    let mut buffer = vec![0; 1 << 16];
    while received < expected {
        received += theirs.read(&mut buffer).unwrap();
        connection.flush();
    }
    assert_eq!(received, expected);
    assert!(!connection.blocked());

    // A client that has gone is no failure of the daemon's.
    drop(theirs);
    connection.send_line(&Outcome::success(&id));
    assert!(connection.output_failed);
    assert!(connection.error.is_none());

    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("read-only");
    fs::write(&path, b"").unwrap();
    let mut connection = Connection::new(File::open(&path).unwrap(), File::open(&path).unwrap());
    connection.send_line(&Outcome::success(&id));
    assert!(connection.output_failed);
    assert!(connection.error.is_some());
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
    let error = Listener::bind(&shared.join("s")).err().unwrap();
    assert!(
        error.to_string().contains("only you can access"),
        "{error:#}"
    );
    assert!(!shared.join("s").exists());

    // The directory itself may not be a symlink, even to a private one.
    let private = directory.path().join("private");
    fs::create_dir(&private).unwrap();
    std::os::unix::fs::symlink(&private, directory.path().join("link")).unwrap();
    let error = Listener::bind(&directory.path().join("link/s"))
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("symlinks are refused"),
        "{error:#}"
    );
    assert!(!private.join("s").exists());

    let path = directory.path().join("s");
    let listener = Listener::bind(&path).unwrap();
    fs::rename(&path, directory.path().join("moved")).unwrap();
    fs::write(&path, b"someone else's").unwrap();
    drop(listener);
    assert_eq!(fs::read(&path).unwrap(), b"someone else's");
}

/// The socket is created, checked and removed in the directory that was
/// checked, whatever its path comes to name.
#[test]
fn the_socket_stays_with_the_directory_that_was_checked() {
    let directory = private_directory();
    let checked = directory.path().join("d");
    fs::create_dir(&checked).unwrap();
    fs::set_permissions(&checked, fs::Permissions::from_mode(0o700)).unwrap();
    let listener = Listener::bind(&checked.join("s")).unwrap();
    let moved = directory.path().join("moved");
    fs::rename(&checked, &moved).unwrap();
    fs::create_dir(&checked).unwrap();
    let other = UnixListener::bind(checked.join("s")).unwrap();
    drop(listener);
    assert!(!moved.join("s").exists(), "its own socket is removed");
    assert!(checked.join("s").exists(), "the other one is left alone");
    drop(other);

    // A path too long for clients to connect by is refused cleanly.
    let long = directory
        .path()
        .join("x".repeat(crate::private_broker::max_socket_path()));
    let error = Listener::bind(&long).err().unwrap().to_string();
    assert!(error.contains("longer than this system allows"), "{error}");
}

#[test]
fn a_directory_form_socket_path_is_rejected_before_binding() {
    let directory = private_directory();
    let path = directory.path().join("s/");
    assert!(Listener::bind(&path).is_err());
    assert!(!directory.path().join("s").exists());
}

#[test]
fn a_failed_socket_check_leaves_the_entry_alone() {
    let directory = private_directory();
    let path = directory.path().join("s");
    let listener = UnixListener::bind(&path).unwrap();
    let verify = |socket| {
        Listener::from_bound(
            socket,
            &path,
            File::open(directory.path()).unwrap(),
            CString::new("s").unwrap(),
        )
    };

    // A default ACL can take away the owner's write permission at bind.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(verify(listener.try_clone().unwrap()).is_err());
    assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o777, 0o400);

    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replacement").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(verify(listener).is_err());
    assert_eq!(fs::read(path).unwrap(), b"replacement");
}
