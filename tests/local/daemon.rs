//! `syq daemon`: requests over stdin and stdout, and over a Unix socket.

use super::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(60);

fn request(id: Value, op: &str, args: &[&str]) -> String {
    format!("{}\n", json!({"id": id, "op": op, "args": args}))
}

fn daemon_command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("daemon")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Run a daemon on stdin and stdout over `input`, then end its input, and
/// return its replies.
fn stdio_session(dir: &Path, args: &[&str], input: Vec<u8>) -> (Vec<Value>, Output) {
    session(daemon_command(dir, args), input)
}

/// [`stdio_session`] for a daemon started by `command`.
fn session(mut command: Command, input: Vec<u8>) -> (Vec<Value>, Output) {
    let mut child = command.start().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // The daemon may stop reading early, as after `shutdown`.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = wait_for_child_output(child, DEADLINE);
    writer.join().unwrap();
    let replies = output
        .stdout
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_slice(line).unwrap_or_else(|error| {
                panic!("reply {:?}: {error}", String::from_utf8_lossy(line))
            })
        })
        .collect();
    (replies, output)
}

/// A request's output text on each stream and its result. The result must
/// be its last reply.
fn answer(replies: &[Value], id: &Value) -> (String, String, Value) {
    let mine: Vec<&Value> = replies.iter().filter(|reply| reply["id"] == *id).collect();
    let (result, events) = mine
        .split_last()
        .unwrap_or_else(|| panic!("no reply to {id}"));
    assert_eq!(result["type"], "result", "{id}: {mine:?}");
    let (mut stdout, mut stderr) = (String::new(), String::new());
    for event in events {
        assert_eq!(event["type"], "event", "{id}: {mine:?}");
        assert_eq!(event["encoding"], "utf-8");
        let data = event["data"].as_str().unwrap();
        match event["stream"].as_str().unwrap() {
            "stdout" => stdout.push_str(data),
            "stderr" => stderr.push_str(data),
            other => panic!("unexpected stream {other}"),
        }
    }
    (stdout, stderr, (*result).clone())
}

fn assert_ok(result: &Value) {
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["exit_code"], 0, "{result}");
    assert_eq!(result["error"], Value::Null, "{result}");
}

fn ids(replies: &[Value]) -> Vec<Value> {
    replies
        .iter()
        .filter(|reply| reply["type"] == "result")
        .map(|reply| reply["id"].clone())
        .collect()
}

#[test]
fn stdio_runs_each_op_and_keeps_serving_after_a_failure() {
    let t = Tmp::new();
    let dir = t.path("work");
    write(&dir.join("src/a.txt"), b"alpha");
    write(&dir.join("src/sub/b.txt"), b"beta");
    let input = [
        request(json!(1), "ping", &[]),
        request(json!("v"), "version", &[]),
        request(json!(2), "ls", &["src"]),
        request(json!(3), "find", &["src"]),
        request(json!(4), "ls", &["--no-such-flag"]),
        request(json!(5), "cp", &["-q", "src", "--into", "dst"]),
        request(json!(6), "find", &["dst"]),
        request(json!(7), "rm", &["-q", "--src-dir", "dst"]),
        request(json!("last"), "ls", &[]),
    ]
    .concat();
    let (replies, output) = stdio_session(&dir, &[], input.into_bytes());
    assert_output_ok(&output);
    assert_eq!(
        ids(&replies),
        [
            json!(1),
            json!("v"),
            json!(2),
            json!(3),
            json!(4),
            json!(5),
            json!(6),
            json!(7),
            json!("last")
        ],
        "one result per request, in order"
    );

    assert_ok(&answer(&replies, &json!(1)).2);
    let version = answer(&replies, &json!("v")).2;
    assert_ok(&version);
    let printed = run_native_ok(&["--version"]);
    assert_eq!(
        printed.trim(),
        format!("syq {}", version["version"].as_str().unwrap())
    );

    let (stdout, _, result) = answer(&replies, &json!(2));
    assert_ok(&result);
    assert_eq!(stdout, "src/a.txt\nsrc/sub\n");
    let (stdout, _, result) = answer(&replies, &json!(3));
    assert_ok(&result);
    assert_eq!(stdout, "src/a.txt\nsrc/sub\nsrc/sub/b.txt\n");

    // A usage error fails only its own request, with the status the command
    // line gives it.
    let (stdout, stderr, result) = answer(&replies, &json!(4));
    assert_eq!(result["ok"], false);
    assert_eq!(result["exit_code"], 2);
    assert!(result["error"].as_str().unwrap().contains("status 2"));
    assert!(stdout.is_empty());
    assert!(stderr.contains("--no-such-flag"), "{stderr}");

    assert_ok(&answer(&replies, &json!(5)).2);
    let (stdout, _, result) = answer(&replies, &json!(6));
    assert_ok(&result);
    assert_eq!(
        stdout,
        "dst/src\ndst/src/a.txt\ndst/src/sub\ndst/src/sub/b.txt\n"
    );
    assert_ok(&answer(&replies, &json!(7)).2);
    assert!(!dir.join("dst").exists());
    let (stdout, _, result) = answer(&replies, &json!("last"));
    assert_ok(&result);
    assert_eq!(stdout, "src\n");
}

#[test]
fn malformed_and_oversize_lines_are_answered_and_skipped() {
    let t = Tmp::new();
    let mut input = request(json!(1), "ping", &[]).into_bytes();
    input.extend(std::iter::repeat_n(b'x', (1 << 20) + 10));
    input.push(b'\n');
    input.extend(request(json!(2), "ping", &[]).into_bytes());
    input.extend(b"{not json}\n\n   \n");
    input.extend(b"{\"id\": 3}\n");
    input.extend(b"{\"id\": \"u\", \"op\": \"format-disk\"}\n");
    // The last request may end without a newline.
    input.extend(br#"{"id": 4, "op": "ping"}"#);
    let (replies, output) = stdio_session(&t.0, &[], input);
    assert_output_ok(&output);
    assert_eq!(
        ids(&replies),
        [
            json!(1),
            Value::Null,
            json!(2),
            Value::Null,
            json!(3),
            json!("u"),
            json!(4)
        ]
    );
    for (reply, expected) in replies.iter().zip([
        None,
        Some("longer than 1048576 bytes"),
        None,
        Some("malformed request"),
        Some("\"op\""),
        Some("unknown op \"format-disk\""),
        None,
    ]) {
        match expected {
            None => assert_ok(reply),
            Some(message) => {
                assert_eq!(reply["ok"], false, "{reply}");
                assert_eq!(reply["exit_code"], 2, "{reply}");
                let error = reply["error"].as_str().unwrap();
                assert!(error.contains(message), "{error}");
            }
        }
    }
}

#[test]
fn shutdown_and_limits_end_the_daemon_cleanly() {
    let t = Tmp::new();
    let pings = |ids: &[u64]| {
        ids.iter()
            .map(|id| request(json!(id), "ping", &[]))
            .collect::<String>()
    };
    let input = [pings(&[1]), request(json!(2), "shutdown", &[]), pings(&[3])].concat();
    let (replies, output) = stdio_session(&t.0, &[], input.into_bytes());
    assert_output_ok(&output);
    assert_eq!(ids(&replies), [json!(1), json!(2)]);

    let (replies, output) = stdio_session(
        &t.0,
        &["--max-requests", "2"],
        pings(&[1, 2, 3]).into_bytes(),
    );
    assert_output_ok(&output);
    assert_eq!(ids(&replies), [json!(1), json!(2)]);

    // Without input, an idle daemon exits on its own.
    let started = Instant::now();
    let mut child = daemon_command(&t.0, &["--idle-timeout", "1"])
        .start()
        .unwrap();
    let _stdin = child.stdin.take();
    let output = wait_for_child_output(child, DEADLINE);
    assert_output_ok(&output);
    assert!(output.stdout.is_empty());
    assert!(started.elapsed() >= Duration::from_secs(1));
}

/// A supervisor may start the daemon with SIGCHLD blocked; the daemon
/// still sees each command end.
#[test]
fn a_daemon_started_with_sigchld_blocked_still_answers() {
    let t = Tmp::new();
    write(&t.path("src/a.txt"), b"alpha");
    let mut command = daemon_command(&t.0, &[]);
    // SAFETY: the hook only changes the new process's signal mask.
    unsafe {
        command.pre_exec(|| {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGCHLD);
            match libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) {
                0 => Ok(()),
                error => Err(std::io::Error::from_raw_os_error(error)),
            }
        });
    }
    let input = [
        request(json!(1), "ls", &["src"]),
        request(json!(2), "find", &["src"]),
    ]
    .concat();
    let (replies, output) = session(command, input.into_bytes());
    assert_output_ok(&output);
    let (stdout, _, result) = answer(&replies, &json!(1));
    assert_ok(&result);
    assert_eq!(stdout, "src/a.txt\n");
    assert_ok(&answer(&replies, &json!(2)).2);
}

/// A daemon whose replies cannot be written stops. A reader that closed
/// its end has what it wanted, as for any command's output; any other
/// failure, such as a full disk, fails the daemon.
#[test]
fn a_daemon_whose_stdout_fails_stops() {
    let t = Tmp::new();
    let input = request(json!(1), "ping", &[]).repeat(3);
    let mut child = daemon_command(&t.0, &[]).start().unwrap();
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = wait_for_child_output(child, DEADLINE);
    assert_output_ok(&output);

    #[cfg(target_os = "linux")]
    {
        let full = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let mut child = daemon_command(&t.0, &[]).stdout(full).start().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = wait_for_child_output(child, DEADLINE);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("cannot write to stdout"), "{stderr}");
    }
}

/// A command cannot reach the descriptors the daemon holds, such as its
/// own replies, so it cannot write into another request's answers.
#[test]
fn commands_get_only_their_own_streams() {
    let t = Tmp::new();
    let dir = t.path("work");
    write(&dir.join("src/a.txt"), b"alpha");
    let mut input = String::new();
    for fd in 3..10 {
        let descriptor = fd.to_string();
        input += &request(
            json!(fd),
            "cp",
            &["-q", "src", "--into", "dst", "--results-fd", &descriptor],
        );
    }
    input += &request(json!("after"), "ping", &[]);
    let (replies, output) = stdio_session(&dir, &[], input.into_bytes());
    assert_output_ok(&output);
    for fd in 3..10 {
        let (stdout, stderr, result) = answer(&replies, &json!(fd));
        assert_eq!(result["ok"], false, "{result}");
        assert!(stdout.is_empty());
        assert!(stderr.contains("not open"), "{stderr}");
    }
    assert_ok(&answer(&replies, &json!("after")).2);
    assert!(!dir.join("dst").exists());
}

/// Read a connection's replies on a thread, so a test can wait for them
/// with a deadline.
fn replies_of(stream: &UnixStream) -> mpsc::Receiver<Value> {
    let reader = BufReader::new(stream.try_clone().unwrap());
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if sender.send(serde_json::from_str(&line).unwrap()).is_err() {
                break;
            }
        }
    });
    receiver
}

/// The replies up to and including the result for `id`.
fn until_result(replies: &mpsc::Receiver<Value>, id: &Value) -> Vec<Value> {
    let mut seen = Vec::new();
    loop {
        let reply = replies
            .recv_timeout(DEADLINE)
            .unwrap_or_else(|error| panic!("no result for {id} ({error}); saw {seen:?}"));
        assert_eq!(reply["id"], *id, "{reply}");
        let done = reply["type"] == "result";
        seen.push(reply);
        if done {
            return seen;
        }
    }
}

/// A directory for sockets that only this user can access.
fn private_directory() -> tempfile::TempDir {
    let directory = test_support::short_tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

fn wait_for_socket(child: &mut std::process::Child, path: &Path) {
    let deadline = Instant::now() + DEADLINE;
    while !path.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "daemon exited before listening"
        );
        assert!(Instant::now() < deadline, "no socket at {}", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_socket_daemon_serves_several_clients_and_removes_its_socket() {
    let t = Tmp::new();
    write(&t.path("src/a.txt"), b"alpha");
    let private = private_directory();
    let socket = private.path().join("syq.sock");
    let socket_arg = socket.to_str().unwrap();
    let mut daemon = daemon_command(&t.0, &["--socket", socket_arg])
        .stdin(Stdio::null())
        .start()
        .unwrap();
    wait_for_socket(&mut daemon, &socket);
    let metadata = fs::symlink_metadata(&socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.mode() & 0o777, 0o600);

    let mut first = UnixStream::connect(&socket).unwrap();
    let mut second = UnixStream::connect(&socket).unwrap();
    let (first_replies, second_replies) = (replies_of(&first), replies_of(&second));
    second
        .write_all(request(json!("b"), "ls", &["src"]).as_bytes())
        .unwrap();
    first
        .write_all(request(json!("a"), "ping", &[]).as_bytes())
        .unwrap();
    assert_ok(&until_result(&first_replies, &json!("a"))[0]);
    let (stdout, _, result) = answer(&until_result(&second_replies, &json!("b")), &json!("b"));
    assert_ok(&result);
    assert_eq!(stdout, "src/a.txt\n");

    // Another daemon refuses the path rather than taking it over, and this
    // one keeps serving.
    let other = daemon_command(&t.0, &["--socket", socket_arg])
        .stdin(Stdio::null())
        .run()
        .unwrap();
    assert_eq!(other.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    // A client that leaves does not stop the daemon, even one that leaves
    // before its replies can be written.
    drop(second);
    let mut leaving = UnixStream::connect(&socket).unwrap();
    leaving
        .write_all(request(json!("gone"), "ls", &["src"]).as_bytes())
        .unwrap();
    drop(leaving);
    first
        .write_all(request(json!("again"), "ping", &[]).as_bytes())
        .unwrap();
    assert_ok(&until_result(&first_replies, &json!("again"))[0]);

    first
        .write_all(request(json!("stop"), "shutdown", &[]).as_bytes())
        .unwrap();
    assert_ok(&until_result(&first_replies, &json!("stop"))[0]);
    let output = wait_for_child_output(daemon, DEADLINE);
    assert_output_ok(&output);
    assert!(!socket.exists(), "the daemon removes its socket");
}

#[test]
fn a_socket_daemon_refuses_shared_directories_and_existing_files() {
    let t = Tmp::new();
    let private = private_directory();
    let shared = private.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
    let existing = private.path().join("file");
    fs::write(&existing, b"keep").unwrap();
    for (path, message) in [
        (shared.join("s"), "only you can access"),
        (existing.clone(), "already exists"),
    ] {
        let output = daemon_command(&t.0, &["--socket", path.to_str().unwrap()])
            .stdin(Stdio::null())
            .run()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{stderr}");
    }
    assert!(!shared.join("s").exists());
    assert_eq!(fs::read(&existing).unwrap(), b"keep");
}

/// SIGTERM ends the running command as it would end a command started
/// directly; the daemon answers for it, removes its socket, and then ends
/// by the same signal.
#[test]
fn sigterm_ends_the_running_command_and_then_the_daemon() {
    let t = Tmp::new();
    let fifo = t.path("fifo");
    let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let private = private_directory();
    let socket = private.path().join("syq.sock");
    let mut daemon = daemon_command(&t.0, &["--socket", socket.to_str().unwrap()])
        .stdin(Stdio::null())
        .start()
        .unwrap();
    wait_for_socket(&mut daemon, &socket);
    let mut client = UnixStream::connect(&socket).unwrap();
    let replies = replies_of(&client);
    client
        .write_all(request(json!("blocked"), "cp", &["-q", "fifo", "--as", "out"]).as_bytes())
        .unwrap();
    // Opening the pipe's write end waits until the command opens it to read,
    // so the command is running once this returns. Hold it open so that the
    // command keeps waiting for data.
    let _writer = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    assert_eq!(
        unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let result = until_result(&replies, &json!("blocked")).pop().unwrap();
    assert_eq!(result["ok"], false, "{result}");
    assert_ne!(result["exit_code"], 0, "{result}");
    let output = wait_for_child_output(daemon, DEADLINE);
    assert_eq!(output.status.signal(), Some(libc::SIGTERM), "{output:?}");
    assert!(!socket.exists(), "the daemon removes its socket");
    assert!(!t.path("out").exists());
}

fn make_fifo(path: &Path) {
    let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: name is a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
}

/// A client's pipelined requests take turns with other clients' requests
/// rather than all going first.
#[test]
fn clients_take_turns_even_with_pipelined_requests() {
    let t = Tmp::new();
    let (first_fifo, second_fifo) = (t.path("fifo1"), t.path("fifo2"));
    make_fifo(&first_fifo);
    make_fifo(&second_fifo);
    let private = private_directory();
    let socket = private.path().join("syq.sock");
    let mut daemon = daemon_command(&t.0, &["--socket", socket.to_str().unwrap()])
        .stdin(Stdio::null())
        .start()
        .unwrap();
    wait_for_socket(&mut daemon, &socket);
    let mut other = UnixStream::connect(&socket).unwrap();
    let other_replies = replies_of(&other);
    other
        .write_all(request(json!("hello"), "ping", &[]).as_bytes())
        .unwrap();
    assert_ok(&until_result(&other_replies, &json!("hello"))[0]);

    // Three requests in one write: the first and last wait on a FIFO.
    let mut busy = UnixStream::connect(&socket).unwrap();
    let busy_replies = replies_of(&busy);
    let requests = [
        request(json!(1), "cp", &["-q", "fifo1", "--as", "out1"]),
        request(json!(2), "ping", &[]),
        request(json!(3), "cp", &["-q", "fifo2", "--as", "out2"]),
    ]
    .concat();
    busy.write_all(requests.as_bytes()).unwrap();
    // Opening a FIFO to write waits until the command opens it to read.
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(&first_fifo)
        .unwrap();
    other
        .write_all(request(json!("turn"), "ping", &[]).as_bytes())
        .unwrap();
    drop(writer);
    // This answer comes before the third request, which waits until the
    // test opens the second FIFO.
    let turn = other_replies.recv_timeout(DEADLINE);
    drop(
        fs::OpenOptions::new()
            .write(true)
            .open(&second_fifo)
            .unwrap(),
    );
    let Ok(turn) = turn else {
        let _ = daemon.kill();
        panic!("the other client's request waited for the busy client's");
    };
    assert_eq!(turn["id"], "turn", "{turn}");
    assert_ok(&turn);
    for id in [json!(1), json!(2), json!(3)] {
        until_result(&busy_replies, &id);
    }

    other
        .write_all(request(json!("stop"), "shutdown", &[]).as_bytes())
        .unwrap();
    assert_ok(&until_result(&other_replies, &json!("stop"))[0]);
    assert_output_ok(&wait_for_child_output(daemon, DEADLINE));
}

/// A client that stops reading holds up its own command, but a signal
/// still ends the command and then the daemon, which drops the replies the
/// client has not read rather than wait for it.
#[test]
fn sigterm_ends_a_daemon_whose_client_stopped_reading() {
    let t = Tmp::new();
    // Far more output than the pipes and the socket hold.
    let long = "n".repeat(200);
    for n in 0..4000 {
        write(&t.path(&format!("tree/{n}-{long}")), b"");
    }
    let private = private_directory();
    let socket = private.path().join("syq.sock");
    let mut daemon = daemon_command(&t.0, &["--socket", socket.to_str().unwrap()])
        .stdin(Stdio::null())
        .start()
        .unwrap();
    wait_for_socket(&mut daemon, &socket);
    let mut client = UnixStream::connect(&socket).unwrap();
    client
        .write_all(request(json!("big"), "find", &["tree"]).as_bytes())
        .unwrap();
    // Replies have started to arrive; leave them unread until the daemon
    // has filled the socket.
    let mut ready = libc::pollfd {
        fd: client.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = DEADLINE.as_millis() as libc::c_int;
    assert_eq!(
        unsafe { libc::poll(&mut ready, 1, millis) },
        1,
        "no replies"
    );
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let output = wait_for_child_output(daemon, DEADLINE);
    assert_eq!(output.status.signal(), Some(libc::SIGTERM), "{output:?}");
    assert!(!socket.exists(), "the daemon removes its socket");
}

#[test]
fn disconnected_clients_free_slots_while_requests_are_pipelined() {
    let t = Tmp::new();
    let fifo = t.path("fifo");
    make_fifo(&fifo);
    let private = private_directory();
    let socket = private.path().join("s");
    let mut daemon = daemon_command(
        &t.0,
        &["--socket", socket.to_str().unwrap(), "--idle-timeout", "10"],
    )
    .start()
    .unwrap();
    wait_for_socket(&mut daemon, &socket);

    // Fill all 64 slots. The last client holds the daemon in its first
    // request until the other clients leave and a new one is queued.
    let idle: Vec<_> = (0..63)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    let mut busy = UnixStream::connect(&socket).unwrap();
    let pipeline = request(json!(0), "cp", &["-q", "fifo", "--as", "out"])
        + &request(json!(1), "ping", &[]).repeat(8)
        + &request(json!(2), "shutdown", &[]);
    busy.write_all(pipeline.as_bytes()).unwrap();
    let writer = fs::OpenOptions::new().write(true).open(fifo).unwrap();
    drop(idle);
    let mut newcomer = UnixStream::connect(&socket).unwrap();
    newcomer
        .write_all(request(json!(3), "ping", &[]).as_bytes())
        .unwrap();
    drop(writer);

    assert_output_ok(&wait_for_child_output(daemon, DEADLINE));
    let mut reply = String::new();
    BufReader::new(newcomer).read_line(&mut reply).unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["id"], 3);
    assert_ok(&reply);
}
