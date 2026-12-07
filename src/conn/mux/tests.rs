use super::*;
use crate::dst::SplitMix64;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

/// Long enough that only a hang reaches it.
const PATIENCE: Duration = Duration::from_secs(20);

fn limits(max_streams: u16, stream_window: u32) -> StreamLimits {
    StreamLimits {
        max_streams,
        stream_window,
    }
}

/// A client connected to `serve` running `handler` on its own thread.
struct Loopback {
    client: Option<Client>,
    server: Option<std::thread::JoinHandle<io::Result<()>>>,
}

impl Loopback {
    fn start(
        client_limits: StreamLimits,
        server_limits: StreamLimits,
        handler: impl Fn(Vec<u8>, &mut Responder) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        // One channel each way, as ssh gives a remote syq stdin and stdout:
        // closing a writer ends what its reader reads.
        let (client_writes, server_reads) = UnixStream::pair().unwrap();
        let (server_writes, client_reads) = UnixStream::pair().unwrap();
        let handler: Arc<Handler> = Arc::new(handler);
        let server = std::thread::spawn(move || {
            serve(
                server_reads,
                server_writes,
                server_limits,
                client_limits,
                handler,
            )
        });
        let client =
            Client::new(client_reads, client_writes, client_limits, server_limits).unwrap();
        Self {
            client: Some(client),
            server: Some(server),
        }
    }

    fn client(&self) -> &Client {
        self.client.as_ref().unwrap()
    }

    /// Close the client and return how the server ended.
    fn finish(mut self) -> io::Result<()> {
        let client = self.client.take().unwrap();
        assert_eq!(client.pending(), 0, "requests left waiting");
        assert_eq!(client.buffered(), 0, "reply data left buffered");
        drop(client);
        self.server.take().unwrap().join().unwrap()
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        // On a failed test, closing the client stops the server.
        drop(self.client.take());
    }
}

/// The reply's data, failing the test rather than waiting forever.
fn collect(mut reply: Reply<'_>) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + PATIENCE;
    let mut data = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match reply.next_timeout(left)? {
            Some(Some(piece)) => data.extend_from_slice(&piece),
            Some(None) => return Ok(data),
            None => panic!("reply to request {} never ended", reply.id()),
        }
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A gate handlers wait at until the test opens it, or their request is
/// cancelled.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.changed.notify_all();
    }

    /// True once open; false when the request was cancelled first.
    fn wait(&self, responder: &Responder) -> bool {
        loop {
            let open = self.open.lock().unwrap();
            let (open, _) = self
                .changed
                .wait_timeout(open, Duration::from_millis(5))
                .unwrap();
            if *open {
                return true;
            }
            drop(open);
            if responder.cancelled() {
                return false;
            }
        }
    }
}

fn echo(request: Vec<u8>, responder: &mut Responder) -> Result<(), String> {
    responder.send(&request).map_err(|error| error.to_string())
}

/// A frame's kind, request ID and body.
type Frame = (Kind, u64, Vec<u8>);

/// Every frame in `bytes`.
fn frames(mut bytes: &[u8]) -> io::Result<Vec<Frame>> {
    let mut frames = Vec::new();
    while let Some(header) = read_header(&mut bytes)? {
        frames.push((
            header.kind,
            header.id,
            read_body(&mut bytes, header.body_len)?,
        ));
    }
    Ok(frames)
}

#[test]
fn golden_frame_fixture() {
    // Written by hand from the layout in the module documentation, not by
    // this encoder. Do not regenerate it with the encoder.
    let fixture = include_bytes!("../../../tests/fixtures/protocol/wire-v2-mux-frames.bin");
    let expected = vec![
        (Kind::Data { end: true }, 1, b"ping".to_vec()),
        (Kind::Data { end: false }, 1, b"po".to_vec()),
        (Kind::Data { end: true }, 1, b"ng".to_vec()),
        (Kind::Data { end: true }, 2, b"slow".to_vec()),
        (Kind::Credit, 2, 4096u32.to_le_bytes().to_vec()),
        (Kind::Cancel, 2, Vec::new()),
        (Kind::End, 2, Vec::new()),
        (Kind::Error, 3, b"gone".to_vec()),
    ];
    assert_eq!(frames(fixture).unwrap(), expected);
    let encoded: Vec<u8> = expected
        .iter()
        .flat_map(|(kind, id, body)| encode_frame(*kind, *id, body))
        .collect();
    assert_eq!(encoded, fixture);
}

#[test]
fn malformed_frames_are_refused_before_their_body_is_read() {
    let header = |length: u32, flags: u8, id: u64| {
        let mut bytes = length.to_le_bytes().to_vec();
        bytes.push(flags);
        bytes.extend_from_slice(&id.to_le_bytes());
        bytes
    };
    let cases = [
        (header(8, flags::DATA, 1), "frame length 8 is too short"),
        (header(u32::MAX, flags::DATA, 1), "exceeds the"),
        (header(13, flags::DATA, 0), "request id 0 is reserved"),
        (
            header(9, 0x20 | flags::END_STREAM, 1),
            "unknown frame flags 0x22",
        ),
        (header(9, 0, 1), "flags 0x00 with a 0 byte body"),
        (header(9, flags::DATA, 1), "flags 0x01 with a 0 byte body"),
        (
            header(10, flags::END_STREAM, 1),
            "flags 0x02 with a 1 byte body",
        ),
        (
            header(10, flags::CANCEL, 1),
            "flags 0x04 with a 1 byte body",
        ),
        (
            header(12, flags::CREDIT, 1),
            "flags 0x10 with a 3 byte body",
        ),
        (header(13, flags::ERROR, 1), "flags 0x08 with a 4 byte body"),
        (
            header(
                (COUNTED_HEADER + MAX_ERROR_BODY + 1) as u32,
                flags::ERROR | flags::END_STREAM,
                1,
            ),
            "flags 0x0a with a 65537 byte body",
        ),
        (header(13, flags::DATA | flags::CANCEL, 1), "flags 0x05"),
        (
            header(13, flags::CREDIT | flags::END_STREAM, 1),
            "flags 0x12",
        ),
    ];
    for (bytes, expected) in cases {
        // No body follows: refusing must not wait for one.
        let error = read_header(&mut bytes.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{expected}");
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    }
    assert!(read_header(&mut &[][..]).unwrap().is_none());
    let error = read_header(&mut &[9, 0, 0][..]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("within a frame header"));
    let truncated = &encode_frame(Kind::Data { end: true }, 1, b"body")[..HEADER_LEN + 2];
    let error = frames(truncated).unwrap_err();
    assert!(error.to_string().contains("within a frame body"), "{error}");
}

/// The reply to request `index` of a seeded run: up to three windows.
fn seeded_reply(seed: u64, index: u64, window: u32) -> Vec<u8> {
    let mut rng = SplitMix64(seed ^ index.wrapping_mul(0x9e37_79b9));
    let len = 1 + rng.below(3 * u64::from(window)) as usize;
    (0..len).map(|_| rng.next() as u8).collect()
}

#[test]
fn sixty_four_requests_at_once_get_their_own_replies_in_reverse_order() {
    const REQUESTS: u64 = 64;
    const WINDOW: u32 = 16 << 10;
    // Each handler waits for the one after it, so replies end in exactly
    // the reverse of request order.
    let turn = Arc::new((Mutex::new(REQUESTS - 1), Condvar::new()));
    let finished = Arc::new(Mutex::new(Vec::new()));
    let (handler_turn, handler_finished) = (turn.clone(), finished.clone());
    let loopback = Loopback::start(
        limits(64, WINDOW),
        limits(64, 1 << 10),
        move |request, responder| {
            let index = u64::from_le_bytes(request.try_into().unwrap());
            let (next, changed) = &*handler_turn;
            let guard = changed
                .wait_while(next.lock().unwrap(), |next| *next != index)
                .unwrap();
            drop(guard);
            responder
                .send(&seeded_reply(7, index, WINDOW))
                .map_err(|error| error.to_string())?;
            handler_finished.lock().unwrap().push(responder.id());
            *next.lock().unwrap() = index.wrapping_sub(1);
            changed.notify_all();
            Ok(())
        },
    );
    let client = loopback.client();
    let replies: Vec<_> = (0..REQUESTS)
        .map(|index| client.request(&index.to_le_bytes()).unwrap())
        .collect();
    assert_eq!(client.pending(), 64);
    std::thread::scope(|scope| {
        for (index, reply) in replies.into_iter().enumerate() {
            scope.spawn(move || {
                assert_eq!(reply.id(), index as u64 + 1);
                assert_eq!(
                    collect(reply).unwrap(),
                    seeded_reply(7, index as u64, WINDOW)
                );
            });
        }
    });
    assert_eq!(
        *finished.lock().unwrap(),
        (1..=REQUESTS).rev().collect::<Vec<_>>()
    );
    loopback.finish().unwrap();
}

#[test]
fn a_slow_request_does_not_hold_back_fifteen_fast_ones() {
    let gate = Arc::new(Gate::default());
    let handler_gate = gate.clone();
    let loopback = Loopback::start(
        limits(16, 4096),
        limits(16, 4096),
        move |request, responder| {
            if request == b"slow" && !handler_gate.wait(responder) {
                return Err("cancelled".into());
            }
            echo(request, responder)
        },
    );
    let client = loopback.client();
    let mut slow = client.request(b"slow").unwrap();
    std::thread::scope(|scope| {
        for index in 0..15u32 {
            scope.spawn(move || {
                let body = format!("fast {index}");
                let reply = client.request(body.as_bytes()).unwrap();
                assert_eq!(collect(reply).unwrap(), body.as_bytes());
            });
        }
    });
    // Every fast request finished while the slow one still waits.
    assert!(slow.next_timeout(Duration::ZERO).unwrap().is_none());
    assert_eq!(client.pending(), 1);
    gate.open();
    assert_eq!(collect(slow).unwrap(), b"slow");
    loopback.finish().unwrap();
}

/// How long a small request waits while a large reply nobody reads holds
/// the connection, with `max_streams` requests at once: one at a time is
/// what replies in request order (protocol 1) allow.
fn small_reply_latency(max_streams: u16) -> (Duration, bool) {
    const WINDOW: u32 = 64 << 10;
    const LARGE: usize = 8 << 20;
    let loopback = Loopback::start(
        limits(max_streams, WINDOW),
        limits(max_streams, WINDOW),
        |request, responder| {
            if request == b"large" {
                responder
                    .send(&vec![7; LARGE])
                    .map_err(|error| error.to_string())
            } else {
                echo(request, responder)
            }
        },
    );
    let client = loopback.client();
    let mut large = client.request(b"large").unwrap();
    // Wait for the large reply to fill its window and stall.
    wait_until("the large reply fills its window", || {
        client.buffered() == WINDOW as usize
    });
    let (latency, large_was_pending) = std::thread::scope(|scope| {
        let started = Instant::now();
        let small = scope.spawn(move || {
            let reply = client.request(b"small").unwrap();
            assert_eq!(collect(reply).unwrap(), b"small");
            started.elapsed()
        });
        // Read nothing of the large reply for a while: a small request
        // that needs it read first is still waiting then.
        std::thread::sleep(Duration::from_millis(300));
        let large_was_pending = !small.is_finished();
        let mut received = 0;
        let mut most_buffered = 0;
        while let Some(piece) = large.next().unwrap() {
            received += piece.len();
            most_buffered = most_buffered.max(client.buffered());
        }
        assert_eq!(received, LARGE);
        // Within this request's window and the small reply's.
        assert!(most_buffered <= 2 * WINDOW as usize, "{most_buffered}");
        (small.join().unwrap(), large_was_pending)
    });
    drop(large);
    loopback.finish().unwrap();
    (latency, large_was_pending)
}

#[test]
fn a_small_reply_does_not_wait_behind_a_stalled_large_one() {
    let (multiplexed, waited) = small_reply_latency(16);
    assert!(!waited, "the small request waited for the large reply");
    let (in_order, waited) = small_reply_latency(1);
    assert!(waited, "one request at a time let the small one pass");
    eprintln!("small reply behind a stalled 8 MiB reply: multiplexed {multiplexed:?}, one at a time {in_order:?}");
    assert!(multiplexed < Duration::from_millis(300), "{multiplexed:?}");
    assert!(in_order >= Duration::from_millis(300), "{in_order:?}");
}

#[test]
fn cancelling_a_request_stops_it_frees_its_slot_and_drops_late_replies() {
    let stopped = Arc::new(AtomicUsize::new(0));
    let handler_stopped = stopped.clone();
    let loopback = Loopback::start(
        limits(2, 1024),
        limits(2, 1024),
        move |request, responder| {
            if request != b"stream" {
                return echo(request, responder);
            }
            // Send until cancelled; frames already sent then arrive late.
            loop {
                if responder.send(&[1; 512]).is_err() {
                    assert!(responder.wait_cancelled(Duration::ZERO));
                    handler_stopped.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
            }
        },
    );
    let client = loopback.client();
    for round in 1..=3 {
        let mut streaming = client.request(b"stream").unwrap();
        assert_eq!(streaming.next().unwrap().unwrap(), [1; 512]);
        // Let the server fill the window again before cancelling.
        wait_until("the stream fills its window", || client.buffered() >= 1024);
        streaming.cancel();
        assert_eq!(client.buffered(), 0);
        wait_until("the server ends the cancelled request", || {
            client.pending() == 0
        });
        assert_eq!(stopped.load(Ordering::SeqCst), round);
        assert_eq!(client.buffered(), 0);
        // The connection still works, with both slots.
        let first = client.request(b"one").unwrap();
        let second = client.request(b"two").unwrap();
        assert_eq!(collect(second).unwrap(), b"two");
        assert_eq!(collect(first).unwrap(), b"one");
    }
    loopback.finish().unwrap();
}

#[test]
fn a_failed_request_reports_the_server_text_and_the_connection_goes_on() {
    let loopback =
        Loopback::start(
            limits(4, 4096),
            limits(4, 4096),
            |request, responder| match request.as_slice() {
                b"missing" => Err("no such file".into()),
                b"verbose" => Err("é".repeat(MAX_ERROR_BODY)),
                _ => echo(request, responder),
            },
        );
    let client = loopback.client();
    let error = collect(client.request(b"missing").unwrap()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "no such file");
    // Error text is cut to its limit at a character boundary.
    let error = collect(client.request(b"verbose").unwrap()).unwrap_err();
    assert_eq!(error.to_string(), "é".repeat(MAX_ERROR_BODY / 2));
    assert_eq!(collect(client.request(b"fine").unwrap()).unwrap(), b"fine");
    loopback.finish().unwrap();
}

#[test]
fn requests_wait_for_a_slot_when_as_many_as_the_server_accepts_are_running() {
    let gate = Arc::new(Gate::default());
    let handler_gate = gate.clone();
    // The client would take 8; the server accepts 4.
    let loopback = Loopback::start(
        limits(8, 4096),
        limits(4, 4096),
        move |request, responder| {
            if !handler_gate.wait(responder) {
                return Err("cancelled".into());
            }
            echo(request, responder)
        },
    );
    let client = loopback.client();
    let running: Vec<_> = (0..4u8).map(|i| client.request(&[i]).unwrap()).collect();
    std::thread::scope(|scope| {
        let (sent, fifth_sent) = mpsc::channel();
        let fifth = scope.spawn(move || {
            let reply = client.request(b"fifth").unwrap();
            sent.send(()).unwrap();
            collect(reply).unwrap()
        });
        assert_eq!(
            fifth_sent.recv_timeout(Duration::from_millis(200)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        // The fifth waits for a slot, not yet counted.
        assert_eq!(client.pending(), 4);
        gate.open();
        fifth_sent.recv_timeout(PATIENCE).unwrap();
        for (i, reply) in running.into_iter().enumerate() {
            assert_eq!(collect(reply).unwrap(), [i as u8]);
        }
        assert_eq!(fifth.join().unwrap(), b"fifth");
    });
    // A request larger than the server accepts fails alone.
    let error = client.request(&vec![0; 4097]).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        collect(client.request(b"after").unwrap()).unwrap(),
        b"after"
    );
    loopback.finish().unwrap();
}

/// What the server makes of `frames` from a client that breaks the rules:
/// its error, and whether it then closed the connection.
fn served(server_limits: StreamLimits, client_frames: &[Frame]) -> String {
    let (client_side, server_side) = UnixStream::pair().unwrap();
    let mut writer = client_side.try_clone().unwrap();
    for (kind, id, body) in client_frames {
        writer.write_all(&encode_frame(*kind, *id, body)).unwrap();
    }
    let server_reader = server_side.try_clone().unwrap();
    let gate = Arc::new(Gate::default());
    let handler_gate = gate.clone();
    let server = std::thread::spawn(move || {
        serve(
            server_reader,
            server_side,
            server_limits,
            limits(4, 4096),
            Arc::new(move |request: Vec<u8>, responder: &mut Responder| {
                handler_gate.wait(responder);
                echo(request, responder)
            }),
        )
    });
    let error = server.join().unwrap().unwrap_err();
    // The server closed its side: the client reads to the end, or finds
    // the connection reset when the server left frames unread.
    let mut reader = client_side;
    reader.set_read_timeout(Some(PATIENCE)).unwrap();
    if let Err(error) = reader.read_to_end(&mut Vec::new()) {
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
    }
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    error.to_string()
}

#[test]
fn a_server_refuses_a_client_that_breaks_the_rules() {
    let request = |id: u64| (Kind::Data { end: true }, id, b"x".to_vec());
    let credit = |id: u64, bytes: u32| (Kind::Credit, id, bytes.to_le_bytes().to_vec());
    let server = limits(2, 16);
    let cases = [
        (
            vec![request(1), request(1)],
            "request 1 does not follow request 1",
        ),
        (
            vec![request(3), request(2)],
            "request 2 does not follow request 3",
        ),
        (
            vec![request(1), request(2), request(3)],
            "more than 2 requests at once",
        ),
        (
            vec![(Kind::Data { end: true }, 1, vec![0; 17])],
            "a request of 17 bytes exceeds the 16 byte limit",
        ),
        (
            vec![(Kind::Data { end: false }, 1, b"x".to_vec())],
            "a request must be a single frame",
        ),
        (
            vec![request(1), (Kind::End, 1, Vec::new())],
            "a client may not send End frames",
        ),
        (
            vec![(Kind::Cancel, 9, Vec::new())],
            "cancel of request 9, which was never sent",
        ),
        (
            vec![credit(9, 1)],
            "credit of 1 for request 9, which was never sent",
        ),
        (
            vec![request(1), credit(1, 0)],
            "a credit of 0 bytes for request 1",
        ),
        (
            vec![request(1), credit(1, 1)],
            "credit for request 1 exceeds its window",
        ),
    ];
    for (frames, expected) in cases {
        let error = served(server, &frames);
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

/// A client whose server is the test: what it wrote, and its socket.
fn scripted(client_limits: StreamLimits) -> (Client, UnixStream) {
    let (client_side, server_side) = UnixStream::pair().unwrap();
    server_side.set_read_timeout(Some(PATIENCE)).unwrap();
    let client = Client::new(
        client_side.try_clone().unwrap(),
        client_side,
        client_limits,
        limits(64, 1 << 20),
    )
    .unwrap();
    (client, server_side)
}

fn read_request(server: &mut UnixStream) -> u64 {
    let header = read_header(server).unwrap().unwrap();
    assert_eq!(header.kind, Kind::Data { end: true });
    read_body(server, header.body_len).unwrap();
    header.id
}

#[test]
fn a_client_refuses_a_server_that_breaks_the_rules() {
    let cases: [(&[Frame], &str); 6] = [
        (
            &[(Kind::End, 7, vec![])],
            "reply for request 7, which is not waiting",
        ),
        (
            &[(Kind::End, 1, vec![]), (Kind::End, 1, vec![])],
            "reply for request 1, which is not waiting",
        ),
        (
            &[(Kind::Cancel, 1, vec![])],
            "a server may not send Cancel frames",
        ),
        (
            &[(Kind::Credit, 1, vec![1, 0, 0, 0])],
            "a server may not send Credit frames",
        ),
        (
            &[(Kind::Error, 1, vec![0xff])],
            "error text for request 1 is not UTF-8",
        ),
        (
            &[
                (Kind::Data { end: false }, 1, vec![0; 4096]),
                (Kind::Data { end: false }, 1, vec![0]),
            ],
            "1 reply bytes for request 1 exceed its 0 remaining",
        ),
    ];
    for (frames, expected) in cases {
        let (client, mut server) = scripted(limits(4, 4096));
        let first = client.request(b"first").unwrap();
        let second = client.request(b"second").unwrap();
        assert_eq!(read_request(&mut server), 1);
        assert_eq!(read_request(&mut server), 2);
        for (kind, id, body) in frames {
            server.write_all(&encode_frame(*kind, *id, body)).unwrap();
        }
        // Take nothing until the client failed: taking grants credit.
        wait_until("the connection fails", || client.pending() == 0);
        // A request the server ended first ended well; every other one
        // fails with the connection's error, as does the next request.
        if let Err(error) = collect(first) {
            assert!(error.to_string().contains(expected), "{expected}: {error}");
        }
        for error in [
            collect(second).unwrap_err(),
            client.request(b"third").err().unwrap(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{expected}");
            assert!(error.to_string().contains(expected), "{expected}: {error}");
        }
        assert_eq!(client.buffered(), 0);
    }
}

#[test]
fn a_reply_beyond_its_window_fails_the_connection_before_its_body_arrives() {
    let (client, mut server) = scripted(limits(4, 4096));
    let reply = client.request(b"x").unwrap();
    assert_eq!(read_request(&mut server), 1);
    // Only the header of a 32 MiB frame: refusing it must neither wait for
    // nor allocate its body.
    let len = 32 << 20;
    let mut header = ((COUNTED_HEADER + len) as u32).to_le_bytes().to_vec();
    header.push(flags::DATA);
    header.extend_from_slice(&1u64.to_le_bytes());
    server.write_all(&header).unwrap();
    let error = collect(reply).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("33554432 reply bytes for request 1 exceed its 4096 remaining"),
        "{error}"
    );
}

#[test]
fn reply_data_held_never_exceeds_the_windows() {
    const WINDOW: u32 = 16 << 10;
    const STREAMS: u16 = 4;
    let loopback = Loopback::start(
        limits(STREAMS, WINDOW),
        limits(STREAMS, 64),
        |_, responder| {
            responder
                .send(&vec![3; 1 << 20])
                .map_err(|error| error.to_string())
        },
    );
    let client = loopback.client();
    let most = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..STREAMS {
            let most = &most;
            scope.spawn(move || {
                let mut reply = client.request(b"go").unwrap();
                let mut received = 0;
                while let Some(piece) = reply.next().unwrap() {
                    received += piece.len();
                    most.fetch_max(client.buffered(), Ordering::SeqCst);
                    std::thread::sleep(Duration::from_micros(50));
                }
                assert_eq!(received, 1 << 20);
            });
        }
    });
    let most = most.load(Ordering::SeqCst);
    assert!(most > 0);
    assert!(
        most <= limits(STREAMS, WINDOW).buffered_bytes(),
        "{most} bytes buffered"
    );
    loopback.finish().unwrap();
}

#[test]
fn losing_the_connection_wakes_every_waiting_request_with_its_error() {
    let partial_body =
        encode_frame(Kind::Data { end: false }, 3, b"partial")[..HEADER_LEN + 3].to_vec();
    for (ending, expected) in [
        (Vec::new(), "the remote syq closed the connection"),
        (vec![9, 0, 0], "connection closed within a frame header"),
        (partial_body, "connection closed within a frame body"),
    ] {
        let (client, mut server) = scripted(limits(8, 4096));
        let (woke, woken) = mpsc::channel();
        std::thread::scope(|scope| {
            for i in 0..8u8 {
                let reply = client.request(&[i]).unwrap();
                let woke = woke.clone();
                scope.spawn(move || woke.send(collect(reply).unwrap_err()).unwrap());
            }
            for id in 1..=8 {
                assert_eq!(read_request(&mut server), id);
            }
            server.write_all(&ending).unwrap();
            drop(server);
            let dropped = Instant::now();
            for _ in 0..8 {
                let error = woken.recv_timeout(PATIENCE).unwrap();
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{expected}");
                assert!(error.to_string().contains(expected), "{expected}: {error}");
            }
            assert!(dropped.elapsed() < Duration::from_secs(5));
        });
        let error = client.request(b"later").err().unwrap();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
        assert_eq!(client.pending(), 0);
    }
}

/// A transport that fails with the error the test sends.
struct FailingTransport(mpsc::Receiver<io::Error>);

impl Read for FailingTransport {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self
            .0
            .recv()
            .unwrap_or_else(|_| io::Error::other("the test ended")))
    }
}

#[test]
fn a_transport_error_reaches_every_waiting_request_unchanged() {
    let (fail, failure) = mpsc::channel();
    let client = Client::new(
        FailingTransport(failure),
        io::sink(),
        limits(4, 4096),
        limits(4, 4096),
    )
    .unwrap();
    let replies: Vec<_> = (0..3u8).map(|i| client.request(&[i]).unwrap()).collect();
    fail.send(io::Error::new(
        io::ErrorKind::ConnectionReset,
        "connection reset by peer",
    ))
    .unwrap();
    for reply in replies {
        let error = collect(reply).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(error.to_string(), "connection reset by peer");
    }
    let error = client.request(b"later").err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[test]
fn seeded_frame_corpus_round_trips_and_survives_corruption() {
    for seed in [0, 1, 42, 0xdead_beef, u64::MAX] {
        let mut rng = SplitMix64(seed);
        let mut bytes = Vec::new();
        let mut expected = Vec::new();
        for _ in 0..200 {
            let id = 1 + rng.below(u64::MAX - 1);
            let random = |rng: &mut SplitMix64, len: u64| {
                (0..len).map(|_| rng.next() as u8).collect::<Vec<_>>()
            };
            let (kind, body) = match rng.below(6) {
                0 => (Kind::Data { end: false }, {
                    let len = 1 + rng.below(2048);
                    random(&mut rng, len)
                }),
                1 => (Kind::Data { end: true }, {
                    let len = 1 + rng.below(2048);
                    random(&mut rng, len)
                }),
                2 => (Kind::End, Vec::new()),
                3 => (Kind::Error, {
                    let len = rng.below(300);
                    random(&mut rng, len)
                }),
                4 => (Kind::Cancel, Vec::new()),
                _ => (Kind::Credit, random(&mut rng, 4)),
            };
            bytes.extend_from_slice(&encode_frame(kind, id, &body));
            expected.push((kind, id, body));
        }
        assert_eq!(frames(&bytes).unwrap(), expected, "seed {seed}");
        for _ in 0..200 {
            let mut corrupt = bytes.clone();
            for _ in 0..1 + rng.below(8) {
                let at = rng.below(corrupt.len() as u64) as usize;
                corrupt[at] = rng.next() as u8;
            }
            corrupt.truncate(corrupt.len() - rng.below(64) as usize);
            // Reading stops at the first broken frame, without panicking
            // and within the frame limit.
            let mut rest = corrupt.as_slice();
            while let Ok(Some(header)) = read_header(&mut rest) {
                assert!(header.body_len <= MAX_BODY);
                if read_body(&mut rest, header.body_len).is_err() {
                    break;
                }
            }
        }
    }
}

#[test]
fn seeded_runs_match_every_reply_to_its_request() {
    for seed in [0u64, 1, 42, 0xdead_beef, u64::MAX] {
        let mut rng = SplitMix64(seed);
        let window = 1024 + rng.below(32 << 10) as u32;
        let streams = 1 + rng.below(16) as u16;
        let requests = 32 + rng.below(64);
        let loopback = Loopback::start(
            limits(streams, window),
            limits(streams, 64),
            move |request, responder| {
                let index = u64::from_le_bytes(request.try_into().unwrap());
                let delay = SplitMix64(seed ^ index).below(2000);
                std::thread::sleep(Duration::from_micros(delay));
                responder
                    .send(&seeded_reply(seed, index, window))
                    .map_err(|error| error.to_string())
            },
        );
        let client = loopback.client();
        let cancelled = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let cancelled = &cancelled;
                scope.spawn(move || {
                    let mut rng = SplitMix64(seed.wrapping_add(worker));
                    for index in (worker..requests).step_by(4) {
                        let mut reply = client.request(&index.to_le_bytes()).unwrap();
                        if rng.below(4) == 0 {
                            // Abandon it partway.
                            reply.next_timeout(PATIENCE).unwrap().unwrap();
                            reply.cancel();
                            cancelled.store(true, Ordering::SeqCst);
                            continue;
                        }
                        assert_eq!(
                            collect(reply).unwrap(),
                            seeded_reply(seed, index, window),
                            "seed {seed} request {index}"
                        );
                    }
                });
            }
        });
        assert!(
            cancelled.load(Ordering::SeqCst),
            "seed {seed} cancelled nothing"
        );
        wait_until("cancelled requests end", || client.pending() == 0);
        loopback.finish().unwrap();
    }
}
