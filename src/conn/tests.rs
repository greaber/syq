#[test]
fn bootstrap_notices_exclude_ssh_noise_and_preserve_individual_lines() {
    let stderr = b"Warning: new host key\nsshd banner\n\nsyq-remote-install-notice:installed syq\n\nrc noise\n\nsyq-remote-install-notice:check SSH PATH\r\n";
    assert_eq!(
        super::install_notices(stderr).collect::<Vec<_>>(),
        ["installed syq", "check SSH PATH"]
    );
    assert_eq!(
        super::output_suffix(stderr),
        ": Warning: new host key\nsshd banner\n\nrc noise"
    );
    assert_eq!(
        super::output_suffix(b"syq-remote-install-notice:installed syq\r\n"),
        ""
    );
    assert_eq!(
        super::output_message(b"syq: error mentions syq-remote-install-notice: tag\n"),
        "error mentions syq-remote-install-notice: tag"
    );
}

#[test]
fn bootstrap_errors_preserve_blank_lines_except_notice_separators() {
    let diagnostic = "syq: first paragraph\n\nsecond paragraph\n\n\nlast paragraph\n";
    assert_eq!(
        super::output_message(diagnostic.as_bytes()),
        diagnostic.trim().strip_prefix("syq: ").unwrap()
    );
    let stderr = b"first\n\n\nsyq-remote-install-notice:installed\n\nsyq-remote-install-notice:PATH hint\nlast\n";
    assert_eq!(super::output_message(stderr), "first\n\nlast");
}

#[test]
fn bootstrap_stderr_preserves_invalid_utf8_in_both_channels() {
    let stderr = b"SSH noise: \xff\nsyq-remote-install-notice:installed at \xfe\r\n";
    assert_eq!(
        super::install_notices(stderr).collect::<Vec<_>>(),
        ["installed at \u{fffd}"]
    );
    assert_eq!(super::output_message(stderr), "SSH noise: \u{fffd}");
}

#[test]
fn advertised_tcp_port_must_match_requested_range() {
    for port in [47_600, 47_650, 47_699] {
        super::validate_advertised_tcp_port(port, (47_600, 47_699)).unwrap();
    }
    for port in [0, 22, 47_599, 47_700, u16::MAX] {
        assert!(super::validate_advertised_tcp_port(port, (47_600, 47_699)).is_err());
    }
    super::validate_advertised_tcp_port(12345, (12345, 12345)).unwrap();
    assert!(super::validate_advertised_tcp_port(12346, (12345, 12345)).is_err());
    // Existing test and local listener callers use (0, 0) for OS allocation.
    for port in [1, 47_650, u16::MAX] {
        super::validate_advertised_tcp_port(port, (0, 0)).unwrap();
    }
    assert!(super::validate_advertised_tcp_port(0, (0, 0)).is_err());
}

#[test]
fn tcp_connection_ids_fail_at_nonce_space_exhaustion() {
    let next = std::sync::atomic::AtomicU32::new(crate::tcp_records::CONNECTION_ID_MAX);
    assert_eq!(super::next_tcp_connection_id(&next).unwrap(), 0x00ff_ffff);
    for _ in 0..3 {
        assert!(super::next_tcp_connection_id(&next)
            .unwrap_err()
            .to_string()
            .contains("restart the copy"));
    }
    assert_eq!(next.load(std::sync::atomic::Ordering::Relaxed), 0x0100_0000);
}

use super::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::AtomicUsize;

pub(crate) fn hello_ok() -> Response {
    Response::HelloOk {
        descriptors: None,
        platform: crate::identity::platform(),
        supports_confined_socket_nodes: crate::identity::supports_confined_socket_nodes(),
        ssh_worker_ticket: None,
        udp: None,
    }
}

#[test]
fn response_start_precedes_payload_and_buffered_replies_have_no_wait() {
    // Feed the real reader in separately released chunks. No clock sleeps:
    // the reader announces each blocking input read, so arrival ordering is
    // checked independently of how fast the test machine runs.
    struct Chunks {
        current: std::io::Cursor<Vec<u8>>,
        input: std::sync::mpsc::Receiver<Vec<u8>>,
        waiting: std::sync::mpsc::Sender<()>,
    }
    impl Read for Chunks {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if out.is_empty() {
                return Ok(0);
            }
            loop {
                let n = self.current.read(out)?;
                if n > 0 {
                    return Ok(n);
                }
                self.waiting.send(()).map_err(std::io::Error::other)?;
                match self.input.recv_timeout(std::time::Duration::from_secs(2)) {
                    Ok(chunk) if chunk.is_empty() => {
                        return Err(std::io::ErrorKind::Interrupted.into());
                    }
                    Ok(chunk) => self.current = std::io::Cursor::new(chunk),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                    Err(error) => return Err(std::io::Error::other(error)),
                }
            }
        }
    }
    let (send, input) = std::sync::mpsc::channel();
    let (waiting, blocked) = std::sync::mpsc::channel();
    let next_read = || {
        blocked
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
    };
    let (rx, reader) = spawn_reader(
        Box::new(Chunks {
            current: std::io::Cursor::new(Vec::new()),
            input,
            waiting,
        }),
        4,
    );
    let mut wire = Vec::new();
    FrameWriter::new(&mut wire, false)
        .write_msg(&hello_ok())
        .unwrap();
    next_read();
    send.send(wire).unwrap();
    assert!(matches!(
        rx.recv().unwrap().unwrap().value,
        Response::HelloOk { .. }
    ));
    let mut wire = Vec::new();
    let mut writer = FrameWriter::with_preamble_written(&mut wire, false);
    let data = vec![42; 1 << 20];
    writer
        .write_msg(&Response::SmallBlocks(vec![Ok(SmallBlock {
            source: None,
            hash: crate::fsops::content_digest(&data),
            data,
        })]))
        .unwrap();
    writer.write_msg(&Response::Ok).unwrap();
    writer.write_msg(&Response::Ok).unwrap();
    drop(writer);
    next_read();
    send.send(Vec::new()).unwrap(); // Interrupted before the next frame.
    next_read(); // The live reader retries, preserving its next reply.
    let before_header = std::time::Instant::now();
    send.send(wire[..5].to_vec()).unwrap();
    next_read(); // The frame header arrived; the payload is still withheld.
    let before_payload = std::time::Instant::now();
    send.send(wire[5..].to_vec()).unwrap();
    drop(send);
    let reply = rx.recv().unwrap().unwrap();
    assert!(reply.started_at >= before_header);
    assert!(reply.started_at <= before_payload);
    assert!(matches!(reply.value, Response::SmallBlocks(_)));
    reader.join().unwrap(); // The following reply and EOF are already queued.
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(std::io::sink()), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: None,
        label: "reply timing test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    let (keep_open, empty) = std::sync::mpsc::channel();
    let queued = conn.rx.replace(empty.into());
    assert!(
        conn.try_recv_with_arrival().is_none(),
        "empty reader must not block"
    );
    conn.rx = queued;
    drop(keep_open);
    let consumed_after = std::time::Instant::now();
    let (reply, waited) = conn.recv_with_wait().unwrap();
    assert!(matches!(reply, Response::Ok));
    assert_eq!(waited, std::time::Duration::ZERO);
    let (reply, arrived) = conn.try_recv_with_arrival().expect("arrived ACK").unwrap();
    assert!(matches!(reply, Response::Ok));
    assert!(arrived <= consumed_after, "queued ACK uses receipt time");
    assert!(
        conn.recv_with_wait().is_err(),
        "EOF remains a transport error"
    );
    assert!(conn.is_dead());
}

/// Taking a reply that has arrived never waits for one that has not. The
/// replies of requests sent without waiting come first, and are taken as
/// they arrive, so a worker that starts new requests while one is in flight
/// is not held up by it.
#[test]
fn try_recv_takes_arrived_deferred_replies_and_waits_for_none() {
    let (input, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let watchdog = peer.try_clone().unwrap();
    let (rx, reader) = spawn_reader(Box::new(input), 4);
    let mut peer = FrameWriter::new(peer, false);
    peer.write_msg(&hello_ok()).unwrap();
    assert!(matches!(
        rx.recv().unwrap().unwrap().value,
        Response::HelloOk { .. }
    ));
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(std::io::sink()), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "deferred reply test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    // Should a read wait after all, end it rather than the test run.
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if finished
            .recv_timeout(std::time::Duration::from_secs(20))
            .is_err()
        {
            let _ = watchdog.shutdown(std::net::Shutdown::Both);
        }
    });
    let stat = || Request::StatMany {
        paths: vec![b"file".to_vec()],
        sources: None,
        follow: false,
    };
    let pending = conn.send_pending(stat()).unwrap();
    conn.send_expecting_ok(stat(), "checked").unwrap();
    conn.send(stat()).unwrap();
    let next = |conn: &mut RemoteConn| {
        let started = std::time::Instant::now();
        let reply = conn.try_recv_with_arrival();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "waited for a reply"
        );
        reply.map(|reply| reply.unwrap().0)
    };
    let until = |conn: &mut RemoteConn, arrived: &dyn Fn(&RemoteConn) -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !arrived(conn) {
            assert!(next(conn).is_none());
            assert!(std::time::Instant::now() < deadline, "reply never arrived");
            std::thread::yield_now();
        }
    };
    assert!(next(&mut conn).is_none());
    assert!(!conn.reply_arrived(&pending));
    // The kept reply is taken as it arrives; the next is not there yet.
    peer.write_msg(&Response::Stats(vec![None])).unwrap();
    until(&mut conn, &|conn| conn.reply_arrived(&pending));
    assert!(next(&mut conn).is_none());
    // Then the one that must be Ok, and the reply asked for.
    peer.write_msg(&Response::Ok).unwrap();
    peer.write_msg(&Response::Stats(vec![None])).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let reply = loop {
        if let Some(reply) = next(&mut conn) {
            break reply;
        }
        assert!(std::time::Instant::now() < deadline, "reply never arrived");
        std::thread::yield_now();
    };
    assert!(matches!(reply, Response::Stats(ref entries) if entries.len() == 1));
    assert!(matches!(
        conn.take_reply(pending).unwrap(),
        Response::Stats(ref entries) if entries.len() == 1
    ));
    // A reply that must be Ok and is not fails the read that finds it.
    conn.send_expecting_ok(stat(), "checked").unwrap();
    peer.write_msg(&Response::Err("refused".into())).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let error = loop {
        match conn.try_recv_with_arrival() {
            Some(reply) => break reply.unwrap_err(),
            None => assert!(std::time::Instant::now() < deadline, "reply never arrived"),
        }
        std::thread::yield_now();
    };
    assert!(format!("{error:#}").contains("refused"), "{error:#}");
    drop(done);
    watchdog.join().unwrap();
    drop(peer);
    drop(conn);
}

#[test]
fn observation_frames_do_not_enter_the_data_queue_or_bypass_the_hello() {
    for accepted in [true, false] {
        let mut wire = Vec::new();
        let mut writer = FrameWriter::new(&mut wire, false);
        let hello = if accepted {
            hello_ok()
        } else {
            Response::Err("refused".into())
        };
        writer.write_msg(&hello).unwrap();
        for solicited in [false, false, true] {
            writer
                .write_msg(&Response::TransportStats(Box::new(TransportStatsReply {
                    tcp: None,
                    observation: Some(crate::transfer_observations::Registry::default().snapshot()),
                    solicited,
                })))
                .unwrap();
        }
        writer.write_msg(&Response::Ok).unwrap();
        drop(writer);
        let observation =
            std::sync::Arc::new(crate::transfer_observations::RemoteSample::default());
        let (rx, thread, _) = spawn_observed_reader(
            Box::new(std::io::Cursor::new(wire)),
            1,
            None,
            observation.clone(),
        )
        .unwrap();
        let first = rx.recv().unwrap().unwrap().value;
        assert_eq!(matches!(first, Response::HelloOk { .. }), accepted);
        if accepted {
            assert!(matches!(
                rx.recv().unwrap().unwrap().value,
                Response::TransportStats(_)
            ));
            assert!(matches!(rx.recv().unwrap().unwrap().value, Response::Ok));
            assert!(observation.latest.lock().unwrap().is_some());
        } else {
            assert!(rx.recv().is_err());
            assert!(observation.latest.lock().unwrap().is_none());
        }
        drop(rx);
        thread.join().unwrap();
    }
}

#[test]
fn client_handshake_limit_applies_before_reading_the_body() {
    let mut wire = Vec::new();
    FrameWriter::new(&mut wire, false).write_preamble().unwrap();
    wire.extend_from_slice(&((MAX_HANDSHAKE_FRAME + 1) as u32).to_le_bytes());
    let (rx, thread) = spawn_reader(Box::new(std::io::Cursor::new(wire)), 4);
    let error = rx.recv().unwrap().unwrap_err();
    assert!(error.to_string().contains("bad frame length"));
    assert!(rx.recv().is_err());
    thread.join().unwrap();
}

#[test]
fn client_handshake_limit_also_bounds_compressed_output() {
    let mut hello = hello_ok();
    if let Response::HelloOk { platform, .. } = &mut hello {
        *platform = "x".repeat(MAX_HANDSHAKE_FRAME + 1);
    }
    let payload = postcard::to_stdvec(&hello).unwrap();
    let body = zstd::bulk::compress(&payload, 1).unwrap();
    let mut wire = Vec::new();
    FrameWriter::new(&mut wire, false).write_preamble().unwrap();
    wire.extend_from_slice(&((body.len() + 1) as u32).to_le_bytes());
    wire.push(1);
    wire.extend_from_slice(&body);
    let (rx, thread) = spawn_reader(Box::new(std::io::Cursor::new(wire)), 4);
    assert!(rx
        .recv()
        .unwrap()
        .unwrap_err()
        .to_string()
        .contains("decompressed frame exceeds limit"));
    thread.join().unwrap();
}

#[test]
fn client_reader_requires_accepted_hello_before_large_data() {
    for accepted in [false, true] {
        let mut wire = Vec::new();
        let mut writer = FrameWriter::new(&mut wire, false);
        let hello = if accepted {
            hello_ok()
        } else {
            Response::Err("refused".into())
        };
        writer.write_msg(&hello).unwrap();
        writer
            .write_msg(&Response::Block {
                off: 0,
                hash: [0; 32],
                data: vec![7; 2 << 20].into(),
            })
            .unwrap();
        drop(writer);
        let (rx, thread) = spawn_reader(Box::new(std::io::Cursor::new(wire)), 4);
        let first = rx.recv().unwrap().unwrap().value;
        assert_eq!(matches!(first, Response::HelloOk { .. }), accepted);
        if accepted {
            assert!(
                matches!(rx.recv().unwrap().unwrap().value, Response::Block { data, .. } if data.len() == 2 << 20)
            );
        } else {
            assert!(rx.recv().is_err());
        }
        drop(rx);
        thread.join().unwrap();
    }
}

#[test]
fn remote_vector_replies_must_match_request_counts() {
    for count in [0, 1, 2] {
        let cases = [
            (
                Request::StatMany {
                    paths: vec![b"file".to_vec()],
                    sources: None,
                    follow: false,
                },
                Response::Stats(vec![None; count]),
            ),
            (
                Request::Apply {
                    ops: vec![Op::Unlink {
                        path: b"file".to_vec(),
                    }],
                },
                Response::Applied(vec![Ok(crate::proto::Applied::Done); count]),
            ),
        ];
        for (request, response) in cases {
            let mut conn = connection_replaying(&[response]);
            let result = conn.call(request);
            if count == 1 {
                assert!(result.is_ok());
            } else {
                assert!(result.unwrap_err().to_string().contains("reply count"));
            }
        }
    }
}

#[test]
fn advertised_addresses_that_lead_nowhere_remote_are_not_dialed() {
    for address in [
        "192.0.2.10",
        "10.1.2.3",
        "192.168.1.20",
        "100.64.0.1",
        "2001:db8::1",
        "fd00::1",
    ] {
        assert!(dials_advertised_address(address, false), "{address}");
    }
    for address in [
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:169.254.169.254",
        // Names would be looked up for the remote host.
        "localhost",
        "internal.example",
        "fe80::1%eth0",
    ] {
        assert!(!dials_advertised_address(address, false), "{address}");
    }
    // Loopback leads to the host itself when the host is this machine.
    assert!(dials_advertised_address("127.0.0.1", true));
    assert!(dials_advertised_address("::1", true));
    assert!(!dials_advertised_address("169.254.169.254", true));
    for host in [
        "localhost",
        "LOCALHOST.",
        "db.localhost",
        "127.0.0.1",
        "::1",
        "[::1]",
    ] {
        assert!(names_this_machine(host), "{host}");
    }
    for host in [
        "backup.example.net",
        "10.0.0.5",
        "localhost.example.net",
        "::ffff:10.0.0.5",
    ] {
        assert!(!names_this_machine(host), "{host}");
    }
}

/// A remote host that advertises loopback leads this machine to dial
/// itself; only the host's own name is tried.
#[test]
fn probes_skip_loopback_addresses_a_remote_host_advertises() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.host = "remote.invalid".into();
    let (mut candidates, _) = spec
        .route_candidates(vec![
            ("127.0.0.1".into(), 0),
            ("::ffff:127.0.0.1".into(), 0),
            ("localhost".into(), 0),
        ])
        .unwrap();
    // Only the SSH name can require resolution. Model a failed lookup
    // without consulting the machine's resolver.
    probe_reachable_with(&mut candidates, port, TCP_PROBE_FLOOR, |name, _| {
        assert_eq!(name, "remote.invalid");
        Vec::new()
    })
    .unwrap();
    assert_eq!(
        candidates
            .iter()
            .map(|candidate| (candidate.address.as_str(), candidate.source))
            .collect::<Vec<_>>(),
        [("remote.invalid", DataAddressSource::SshTarget)]
    );
    assert!(listener.accept().is_err(), "a loopback address was dialed");
    // Reached on this machine, its loopback address is the host's own.
    spec.host = "localhost".into();
    let probed = spec
        .probe_tcp_addresses(vec![("127.0.0.1".into(), 0)], port, TCP_PROBE_CEILING, None)
        .unwrap();
    assert!(probed
        .candidates
        .iter()
        .any(|candidate| candidate.address == "127.0.0.1" && candidate.reachable == Some(true)));
    // Through a proxy, `localhost` is the far side's own machine.
    let stand_in = crate::test_support::tempdir().unwrap();
    for (config, local) in [
        ("hostname localhost\nport 22\n", true),
        (
            "hostname localhost\nport 22\nproxyjump gw.example.net\n",
            false,
        ),
        (
            "hostname localhost\nport 22\nproxycommand nc %h %p\n",
            false,
        ),
    ] {
        let ssh = stand_in.path().join("ssh");
        crate::test_support::write_executable(
            &ssh,
            format!("#!/bin/sh\nprintf '{config}'\n"),
            0o700,
        );
        spec.rsh = vec![ssh.display().to_string()];
        spec.host = "relay-alias".into();
        let (candidates, _) = spec
            .route_candidates(vec![("127.0.0.1".into(), 0)])
            .unwrap();
        assert_eq!(
            candidates
                .iter()
                .any(|candidate| candidate.source == DataAddressSource::RemoteInterface),
            local,
            "{config}"
        );
    }
}

#[test]
fn ssh_destinations_say_when_a_proxy_reaches_the_host() {
    assert_eq!(
        parse_ssh_destination("user backup\nhostname 10.0.0.5\nport 2022\n"),
        Some(SshDestination {
            hostname: "10.0.0.5".into(),
            port: 2022,
            direct: true,
        })
    );
    for proxy in ["proxyjump gw.example.net", "proxycommand nc %h %p"] {
        assert_eq!(
            parse_ssh_destination(&format!("hostname localhost\n{proxy}\nport 22\n")),
            Some(SshDestination {
                hostname: "localhost".into(),
                port: 22,
                direct: false,
            })
        );
    }
    for none in ["proxyjump none", "proxycommand none"] {
        assert!(
            parse_ssh_destination(&format!("hostname localhost\n{none}\n"))
                .unwrap()
                .direct
        );
    }
    assert_eq!(parse_ssh_destination("port 22\n"), None);
}

#[test]
fn excessive_probe_candidates_fail_before_resolution() {
    let mut candidates: Vec<_> = (0..MAX_ADVERTISED_TCP_ADDRESSES + 2)
        .map(|_| TcpCandidate {
            address: "must-not-resolve.invalid".into(),
            speed_mbps: 0,
            source: DataAddressSource::RemoteInterface,
            reachable: None,
            selected: false,
            same_as_ssh_target: false,
        })
        .collect();
    assert!(probe_reachable(&mut candidates, 1, TCP_PROBE_CEILING)
        .unwrap_err()
        .to_string()
        .contains("too many"));
}

struct ExitObserved<R> {
    inner: R,
    dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

fn source_worker(roots: Vec<RegisteredSourceRoot>) -> ConnectionRole {
    ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    }
}

#[test]
fn local_workers_clone_the_control_descriptor_session_in_process() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    std::fs::create_dir(&selected).unwrap();
    let endpoint = Endpoint::local();
    let mut control = endpoint.connect_control(false).unwrap();
    let response = control
        .call(Request::RegisterSourceRoots {
            base: SourceRootBase::default(),
            selections: vec![SourceRootSelection {
                path: selected.as_os_str().as_bytes().to_vec(),
                follow_root: false,
            }],
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            shared_workers: 1,
            independent_handoff_workers: 0,
        })
        .unwrap();
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };

    // Once the socket name is gone, an empty session slot cannot claim the
    // ticket with SCM_RIGHTS. The endpoint clone still succeeds because it
    // reaches the control connection's process-local registry instead.
    std::fs::remove_file(roots[0].ticket.broker_path()).unwrap();
    endpoint
        .connect_with_role(false, source_worker(roots.clone()), false, None)
        .unwrap();
    let error = Endpoint::local()
        .connect_with_role(false, source_worker(roots), false, None)
        .err()
        .expect("a fresh local endpoint must not share another session");
    assert!(format!("{error:#}").contains("connect to descriptor broker"));
}

#[test]
fn local_source_worker_rejects_destination_mutation_requests() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    std::fs::create_dir(&selected).unwrap();
    let marker = selected.join("marker");
    std::fs::write(&marker, b"marker").unwrap();
    let endpoint = Endpoint::local();
    let mut control = endpoint.connect_control(false).unwrap();
    let response = control
        .call(Request::RegisterSourceRoots {
            base: SourceRootBase::default(),
            selections: vec![SourceRootSelection {
                path: selected.as_os_str().as_bytes().to_vec(),
                follow_root: false,
            }],
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            shared_workers: 1,
            independent_handoff_workers: 0,
        })
        .unwrap();
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    let source_marker = roots[0].selection.join(b"marker").unwrap();
    let mut source = endpoint
        .connect_with_role(false, source_worker(roots), false, None)
        .unwrap();

    let response = source
        .call(Request::ReadRange {
            path: b"contradictory-path".to_vec(),
            source: Some(source_marker.clone()),
            attempt: 0,
            off: 0,
            len: 6,
        })
        .unwrap();
    assert!(matches!(response, Response::Block { data, .. } if data == b"marker"));

    for reference in [Some(source_marker.clone()), None] {
        source
            .send(Request::ReadStream(ReadStreamRequest {
                path: marker.as_os_str().as_bytes().to_vec(),
                source: reference.clone(),
                attempt: 0,
                off: 0,
                end: 6,
                block: 512,
            }))
            .unwrap();
        assert!(matches!(source.recv().unwrap(), Response::Ok));
        let response = source.recv().unwrap();
        if reference.is_some() {
            assert!(matches!(response, Response::Block { data, .. } if data == b"marker"));
        } else {
            assert!(matches!(response, Response::EndpointError(_)));
        }
        assert!(matches!(source.recv().unwrap(), Response::ReadStreamDone));
        source.send(Request::ShrinkReadStream { end: 0 }).unwrap();
        source.send(Request::StopReadStream).unwrap();
        assert!(source.recv().is_err(), "Stop queued a second Done");
    }

    // One-way shrinking does not insert a response before the next block.
    // Preserve the original frame boundary even if the new limit cuts it.
    for end in [3, 0] {
        assert!(matches!(
            source
                .call(Request::ReadStream(ReadStreamRequest {
                    path: marker.as_os_str().as_bytes().to_vec(),
                    source: Some(source_marker.clone()),
                    attempt: 0,
                    off: 0,
                    end: 6,
                    block: 512,
                }))
                .unwrap(),
            Response::Ok
        ));
        let range = std::sync::Arc::new(std::sync::Mutex::new(crate::sched::RangeState {
            split: None,
            idx: 0,
            pos: 0,
            end,
        }));
        let mut announced = 6;
        assert!(
            crate::streaming::notify_shrunk_range(&range, &mut announced, &mut *source).unwrap()
        );
        assert_eq!(announced, end);
        assert!(
            !crate::streaming::notify_shrunk_range(&range, &mut announced, &mut *source).unwrap()
        );
        if end > 0 {
            assert!(
                matches!(source.recv().unwrap(), Response::Block { data, .. } if data == b"marker")
            );
        }
        assert!(matches!(source.recv().unwrap(), Response::ReadStreamDone));
        source.send(Request::StopReadStream).unwrap();
        // Invalid controls are ordinary replies outside stream mode on
        // both local and server connections, not local-only send errors.
        assert!(matches!(
            source.call(Request::ShrinkReadStream { end: 0 }).unwrap(),
            Response::Err(error) if error == "no read stream is active"
        ));
    }

    let response = source
        .call(Request::Apply {
            ops: vec![Op::Unlink {
                path: marker.as_os_str().as_bytes().to_vec(),
            }],
        })
        .unwrap();
    assert!(
        matches!(response, Response::Err(error) if error.contains("not valid on a source worker"))
    );
    assert_eq!(std::fs::read(&marker).unwrap(), b"marker");

    let response = source
        .call(Request::ListDir {
            directory: selected.as_os_str().as_bytes().to_vec(),
            confined_root: None,
            prefix: b"mar".to_vec(),
            limit: 10,
            symlink_policy: crate::proto::OperatorSymlinkPolicy::Refuse,
            detailed: false,
            follow_final_symlinks: true,
        })
        .unwrap();
    assert!(
        matches!(response, Response::Err(error) if error.contains("only on the control connection"))
    );

    let selection = [NativeRemoveSelection {
        path: b"marker".to_vec(),
        kind: NativeRemoveKind::File,
    }];
    let mut trace = |_| Ok(());
    let mut sink = |_| Ok(());
    let error = source
        .native_remove(
            Some(selected.as_os_str().as_bytes()),
            None,
            &selection,
            false,
            false,
            1,
            &mut trace,
            &mut sink,
        )
        .unwrap_err();
    assert!(error.to_string().contains("only on the control connection"));
    assert_eq!(std::fs::read(&marker).unwrap(), b"marker");

    // Match the remote server's non-control gate for destination workers
    // too; this direct trait method must not be a role bypass.
    let role = ConnectionRole::DestinationWorker {
        destination: None,
        copy_sources: Vec::new(),
    };
    let mut destination = LocalConn::new(&role, Default::default());
    let error = destination
        .native_remove(
            Some(selected.as_os_str().as_bytes()),
            None,
            &selection,
            false,
            false,
            1,
            &mut trace,
            &mut sink,
        )
        .unwrap_err();
    assert!(error.to_string().contains("only on the control connection"));
    assert_eq!(std::fs::read(&marker).unwrap(), b"marker");
}

impl<R: Read> Read for ExitObserved<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl<R> Drop for ExitObserved<R> {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn openssh_version_banners_parse_and_compare() {
    let parse = |banner: &str| parse_openssh_version(banner.as_bytes());
    assert_eq!(
        parse("OpenSSH_9.6p1 Ubuntu-3ubuntu13.19, OpenSSL 3.0.13 30 Jan 2024\n"),
        Some(OpenSshVersion { major: 9, minor: 6 })
    );
    assert_eq!(
        parse("OpenSSH_8.9p1, LibreSSL 3.3.6"),
        Some(CONSTRAINED_OPENSSH_MINIMUM)
    );
    assert_eq!(
        parse("OpenSSH_10.0p2"),
        Some(OpenSshVersion {
            major: 10,
            minor: 0
        })
    );
    assert_eq!(parse("Dropbear v2024.85"), None);
    assert_eq!(parse("OpenSSH_"), None);
    assert!(OpenSshVersion { major: 8, minor: 2 } < CONSTRAINED_OPENSSH_MINIMUM);
    assert!(
        OpenSshVersion {
            major: 8,
            minor: 10
        } > CONSTRAINED_OPENSSH_MINIMUM
    );
    assert!(OpenSshVersion { major: 9, minor: 0 } > CONSTRAINED_OPENSSH_MINIMUM);
    assert_eq!(CONSTRAINED_OPENSSH_MINIMUM.to_string(), "OpenSSH 8.9");
}

#[test]
fn ordinary_range_drain_consumes_errors_but_not_the_next_operation() {
    let mut conn = LocalConn::new(&ConnectionRole::Control, Default::default());
    conn.pending.extend([
        Response::Err("first failed write".into()),
        Response::Err("later failed write".into()),
        Response::Path(b"next operation".to_vec()),
    ]);
    let error = drain_range_replies(&mut conn, 2, "write").unwrap_err();
    assert!(error.to_string().contains("first failed write"));
    assert!(matches!(conn.recv().unwrap(), Response::Path(path) if path == b"next operation"));
    assert!(conn.pending.is_empty());
    conn.begin_streaming_writes().unwrap();
    let fence = conn.fence_streaming_writes();
    conn.finish_streaming_writes(0, fence).unwrap();
}

#[test]
fn range_drain_reports_acknowledgements_before_a_receive_failure() {
    let mut conn = LocalConn::new(&ConnectionRole::Control, Default::default());
    conn.pending
        .extend([Response::Err("failed write".into()), Response::Ok]);
    let mut acknowledged = Vec::new();
    // The third receive fails with no pending response. LocalConn does not
    // mark itself dead; draining must still stop at that transport error.
    assert!(drain_range_replies_with(
        &mut conn,
        ["first", "second", "third", "fourth"],
        "write",
        |item| acknowledged.push(item),
    )
    .is_err());
    assert_eq!(acknowledged, ["second"]);
    assert!(!conn.is_dead());
    assert!(conn.pending.is_empty());
}

#[test]
fn inactive_remote_stream_fence_does_not_write_or_take_the_reader() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountWrites(Arc<AtomicUsize>);
    impl Write for CountWrites {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let (_tx, rx) = std::sync::mpsc::channel();
    let writes = Arc::new(AtomicUsize::new(0));
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(CountWrites(writes.clone())), false),
        rx: Some(rx.into()),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: None,
        label: "inactive stream test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: true,
    };
    let fence = conn.fence_streaming_writes();
    assert!(fence.is_err());
    assert!(conn.finish_streaming_writes(0, fence).is_err());
    assert!(conn.rx.is_some());
    assert!(!conn.dead);
    // Drop normally sends Shutdown; that is outside the operation under test.
    assert_eq!(writes.load(Ordering::Relaxed), 0);
}

#[test]
fn unexpected_last_streaming_acknowledgment_marks_the_connection_dead() {
    let (mut conn, mut replies, mut requests) = connection_with_peer();
    conn.begin_streaming_writes().unwrap();
    for off in 0..2 {
        conn.send(Request::WriteRange {
            path: b"file".to_vec(),
            inplace: false,
            copy_id: [0; 16],
            attempt: 0,
            off,
            hash: [0; 32],
            data: vec![42].into(),
        })
        .unwrap();
        assert!(matches!(
            requests.read_msg::<Request>().unwrap(),
            Request::WriteRange { off: sent, .. } if sent == off
        ));
    }
    let fence = conn.fence_streaming_writes();
    assert!(matches!(
        requests.read_msg::<Request>().unwrap(),
        Request::WriteStreamFence
    ));
    replies.write_msg(&Response::Ok).unwrap();
    replies
        .write_msg(&Response::Path(b"unexpected".to_vec()))
        .unwrap();
    replies.write_msg(&Response::WriteStreamDone).unwrap();

    let err = conn.finish_streaming_writes(2, fence).unwrap_err();
    assert!(err
        .to_string()
        .contains("unexpected response to a streaming write"));
    assert!(conn.is_dead());
}

#[test]
fn remote_streaming_reuses_the_connection_reader_across_large_ranges() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const BLOCK: usize = 64 << 10;
    const BLOCKS: u64 = (17 << 20) / BLOCK as u64;
    let (client, server) = UnixStream::pair().unwrap();
    for socket in [&client, &server] {
        let deadline = Some(Duration::from_secs(5));
        socket.set_read_timeout(deadline).unwrap();
        socket.set_write_timeout(deadline).unwrap();
    }
    let peer = std::thread::spawn(move || {
        let mut reader = FrameReader::new(server.try_clone().unwrap());
        let mut writer = FrameWriter::new(server, false);
        writer.write_msg(&hello_ok()).unwrap();
        for round in 0..2 {
            for block in 0..BLOCKS {
                assert!(
                    matches!(reader.read_msg().unwrap(), Request::WriteRange { off, data, .. }
                    if off == block * BLOCK as u64 && data.len() == BLOCK)
                );
                let response = if round == 0 && block == 1 {
                    Response::EndpointError(WireError {
                        message: "disk full".into(),
                        io_kind: Some(WireIoKind::NoSpace),
                        raw_os_error: None,
                        condition_not_met: false,
                    })
                } else {
                    Response::Ok
                };
                writer.write_msg(&response).unwrap();
            }
            assert!(matches!(
                reader.read_msg().unwrap(),
                Request::WriteStreamFence
            ));
            writer.write_msg(&Response::WriteStreamDone).unwrap();
            assert!(matches!(
                reader.read_msg().unwrap(),
                Request::Canonicalize { .. }
            ));
            writer
                .write_msg(&Response::Path(b"next operation".to_vec()))
                .unwrap();
        }
    });
    let (rx, reader) = spawn_reader(Box::new(client.try_clone().unwrap()), 1);
    let reader_id = reader.thread().id();
    let collector = rx.write_replies.clone();
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(client), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "stream reply reader test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    assert!(matches!(conn.recv().unwrap(), Response::HelloOk { .. }));
    for round in 0..2 {
        conn.begin_streaming_writes().unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &collector,
            &conn.rx.as_ref().unwrap().write_replies
        ));
        let mut data = vec![42; BLOCK];
        for block in 0..BLOCKS {
            data = conn
                .send_recycling(Request::WriteRange {
                    path: b"file".to_vec(),
                    inplace: false,
                    copy_id: [0; 16],
                    attempt: 0,
                    off: block * BLOCK as u64,
                    hash: [0; 32],
                    data: data.into(),
                })
                .unwrap()
                .unwrap();
        }
        let fence = conn.fence_streaming_writes();
        let finished = conn.finish_streaming_writes(BLOCKS, fence);
        if round == 0 {
            assert!(finished.unwrap_err().to_string().contains("disk full"));
        } else {
            finished.unwrap();
        }
        assert!(!conn.is_dead());
        assert_eq!(conn.reader.as_ref().unwrap().thread().id(), reader_id);
        assert!(
            matches!(conn.call(Request::Canonicalize { path: b"file".to_vec() }).unwrap(), Response::Path(path) if path == b"next operation")
        );
    }
    peer.join().unwrap();
}

#[test]
fn an_old_client_is_not_retried() {
    let error: anyhow::Error = OpenSshVersionError("too old".to_owned()).into();
    assert!(is_non_retryable_connect_error(&error));
    assert!(is_non_retryable_connect_error(
        &error.context("connect to the coordinator")
    ));
    assert!(!is_non_retryable_connect_error(&anyhow!(
        "connection reset"
    )));
}

#[test]
fn only_ssh_named_programs_are_probed_for_a_version() {
    assert_eq!(openssh_version("fake-rsh"), None);
    assert_eq!(openssh_version("/definitely/missing/ssh"), None);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn kernel_tcp_stats_are_available_for_a_live_socket() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte).unwrap();
        socket.write_all(&byte).unwrap();
        tcp_socket_stats(&socket).unwrap()
    });
    let mut client = TcpStream::connect(address).unwrap();
    client.write_all(&[7]).unwrap();
    let mut byte = [0u8; 1];
    client.read_exact(&mut byte).unwrap();
    let client_stats = tcp_socket_stats(&client).unwrap();
    let server_stats = server.join().unwrap();
    assert_eq!(byte, [7]);
    assert!(
        client_stats.segments_sent.is_some_and(|value| value > 0)
            || client_stats.bytes_sent.is_some_and(|value| value > 0),
        "{client_stats:?}"
    );
    assert!(
        server_stats.segments_sent.is_some_and(|value| value > 0)
            || server_stats.bytes_sent.is_some_and(|value| value > 0),
        "{server_stats:?}"
    );
    // The byte went both ways. Linux counts the start and the end of each
    // direction as another.
    let delivered = client_stats.bytes_delivered.unwrap();
    assert!((1..=6).contains(&delivered), "{delivered}");
    #[cfg(target_os = "linux")]
    {
        assert!(client_stats.congestion_control.is_some());
        assert!(server_stats.congestion_control.is_some());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn explicit_tcp_congestion_is_set_before_connect_and_inherited_on_accept() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    assert_eq!(
        configure_tcp_congestion(&listener, Some("reno")).unwrap(),
        Some("reno".into())
    );
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        tcp_congestion_control(&socket).unwrap()
    });
    let client =
        connect_tcp_stream(&address, std::time::Duration::from_secs(1), Some("reno")).unwrap();
    assert_eq!(tcp_congestion_control(&client).unwrap(), "reno");
    assert_eq!(server.join().unwrap(), "reno");
}

#[cfg(target_os = "linux")]
#[test]
fn rejected_tcp_congestion_is_classified_separately() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let error = configure_tcp_congestion(&listener, Some("syq_missing_cc")).unwrap_err();
    assert!(is_tcp_congestion_error(&error));
    assert!(error.to_string().contains("kernel rejected"));
}

#[cfg(target_os = "linux")]
#[test]
fn connecting_socket_congestion_rejection_is_attributed_to_coordinator() {
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "remote.example".into(),
        port: None,
        rsh: vec!["ssh".into()],
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: None,
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let info = TcpInfo {
        pacing: None,
        reverse: None,
        addrs: vec!["127.0.0.1".into()],
        port: 9,
        key: None,
        token: Vec::new(),
        congestion_control: Some("syq_missing_cc".into()),
        failed: false,
        failure: None,
        next: Default::default(),
        tested: Default::default(),
        udp: None,
    };

    let error = spec
        .connect_tcp(
            &info,
            false,
            ConnectionRole::SourceWorker {
                roots: Vec::new(),
                send_budget: None,
            },
        )
        .expect_err("unregistered congestion control should fail locally");
    let message = format!("{error:#}");
    assert!(is_tcp_congestion_error(&error));
    assert!(message
        .contains("coordinator could not configure the connecting data socket to remote.example"));
}

#[test]
fn tcp_fallback_note_scopes_the_unused_override_to_ssh() {
    assert_eq!(tcp_congestion_fallback_note(None), "");
    assert_eq!(
        tcp_congestion_fallback_note(Some("reno")),
        "; requested congestion control reno is not used by the SSH fallback"
    );
}

#[test]
fn only_the_local_receiver_disables_requested_tcp_compression() {
    for local_process in [false, true] {
        for requested in [false, true] {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut id = [0; 4];
                socket.read_exact(&mut id).unwrap();
                let mut reader =
                    FrameReader::new(RecordReader::new(socket.try_clone().unwrap(), None));
                let Request::Hello { compress, .. } = reader.read_msg().unwrap() else {
                    panic!("expected Hello");
                };
                let mut writer = FrameWriter::new(RecordWriter::new(socket, None), false);
                writer.write_msg(&hello_ok()).unwrap();
                compress
            });
            let mut spec = RemoteSpec::local_receiver(false);
            // Even an explicit SSH endpoint on loopback is not the
            // in-process receiver and keeps the requested compression.
            spec.local_process = local_process;
            let info = TcpInfo {
                pacing: None,
                reverse: None,
                addrs: vec!["127.0.0.1".into()],
                port,
                key: None,
                token: Vec::new(),
                congestion_control: None,
                failed: false,
                failure: None,
                next: Default::default(),
                tested: Default::default(),
                udp: None,
            };
            let conn = spec
                .connect_tcp(&info, requested, ConnectionRole::Control)
                .unwrap()
                .unwrap();
            let expected = requested && !local_process;
            assert_eq!(conn.w.compress, expected);
            assert_eq!(server.join().unwrap(), expected);
        }
    }
}

/// The first round trip that a copy reports tells the distance for all its
/// connections, and each tells it to the server before its next request.
#[test]
fn a_distant_server_is_told_once_per_connection_that_it_is() {
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let far = |round_trip| {
        let (mut conn, mut replies, mut requests) = connection_with_peer();
        conn.w.compress = true;
        conn.set_round_trip(round_trip);
        for _ in 0..2 {
            conn.send_timing_ok(configure(), "configure").unwrap();
            replies.write_msg(&Response::Ok).unwrap();
        }
        let mut told = Vec::new();
        for _ in 0..if conn.w.link().is_far() { 3 } else { 2 } {
            let request = requests.read_msg::<Request>().unwrap();
            told.push(matches!(request, Request::IsFar));
        }
        told
    };
    use std::time::Duration;
    assert_eq!(far(Duration::from_millis(30)), [true, false, false]);
    assert_eq!(far(Duration::from_micros(300)), [false, false]);

    // A reply that took long changes nothing by itself: commands other than
    // copies time theirs as well.
    let (mut conn, mut replies, _requests) = connection_with_peer();
    let link = conn.w.link().clone();
    conn.send_timing_ok(configure(), "configure").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    replies.write_msg(&Response::Ok).unwrap();
    replies.write_msg(&Response::Stats(vec![])).unwrap();
    conn.call(Request::Shutdown).unwrap();
    assert!(!link.is_far());
    let round_trip = conn.take_timed_round_trip().unwrap();
    conn.set_round_trip(round_trip);
    assert!(link.is_far(), "for those that share it");
}

#[test]
fn rejected_worker_initialization_is_not_a_retryable_transport_error() {
    let error: anyhow::Error = WorkerInitializationError("destination changed".into()).into();
    assert!(is_worker_initialization_error(&error));
    assert!(!is_tcp_congestion_error(&error));
}

#[test]
fn hello_carries_destination_initialization_before_readiness() {
    let temp = crate::test_support::tempdir().unwrap();
    let descriptor_session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = descriptor_session
        .register(std::fs::File::open(temp.path()).unwrap())
        .unwrap();
    let destination = DestinationRoot {
        ticket,
        request_prefix: b"destination".to_vec(),
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let mut reader = FrameReader::new(socket.try_clone().unwrap());
        let hello = reader.read_msg::<Request>().unwrap();
        let Request::Hello {
            role:
                ConnectionRole::DestinationWorker {
                    destination: Some(destination),
                    copy_sources,
                },
            ..
        } = hello
        else {
            panic!("destination initialization was not carried in Hello");
        };
        assert!(copy_sources.is_empty());
        assert_eq!(destination.request_prefix, b"destination");

        let mut writer = FrameWriter::new(socket, false);
        writer
            .write_msg(&Response::HelloOk {
                descriptors: None,
                platform: crate::identity::platform(),
                supports_confined_socket_nodes: crate::identity::supports_confined_socket_nodes(),
                ssh_worker_ticket: None,
                udp: None,
            })
            .unwrap();
    });

    let socket = TcpStream::connect(address).unwrap();
    let (rx, reader) = spawn_reader(
        Box::new(socket.try_clone().unwrap()),
        crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    );
    let conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(socket), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "pipelined hello test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    let conn = hello(
        conn,
        false,
        Vec::new(),
        ConnectionRole::DestinationWorker {
            destination: Some(destination),
            copy_sources: Vec::new(),
        },
        None,
    )
    .unwrap();
    assert!(conn.peer.is_some());
    drop(conn);
    server.join().unwrap();
    descriptor_session.close();
}

#[test]
fn unexpected_hello_response_reports_version_skew_without_retry() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut reader = FrameReader::new(socket.try_clone().unwrap());
        assert!(matches!(
            reader.read_msg::<Request>().unwrap(),
            Request::Hello { .. }
        ));
        FrameWriter::new(socket, false)
            .write_msg(&Response::Ok)
            .unwrap();
    });

    let socket = TcpStream::connect(address).unwrap();
    let (rx, reader) = spawn_reader(
        Box::new(socket.try_clone().unwrap()),
        crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    );
    let conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(socket), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "version-skew test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    let error = hello(conn, false, Vec::new(), ConnectionRole::Control, None)
        .expect_err("an operation response is not a valid handshake");
    let message = format!("{error:#}");
    assert!(
        message.contains("unexpected handshake response"),
        "{message}"
    );
    assert!(
        message.contains("remote syq may be a different version"),
        "{message}"
    );
    assert!(is_non_retryable_connect_error(&error));
    server.join().unwrap();
}

#[test]
fn malformed_wire_preamble_is_non_retryable_and_refreshes_a_managed_helper() {
    let error = anyhow::Error::from(
        FrameReader::new(&[0u8; 16][..])
            .read_msg::<Response>()
            .unwrap_err(),
    );
    assert!(format!("{error:#}").starts_with(WIRE_PREAMBLE_PROTOCOL_ERROR));
    assert!(is_non_retryable_connect_error(&error));
    assert!(helper_needs_install(&error));
    let error = error.context("could not start the remote syq on host");
    assert!(is_non_retryable_connect_error(&error));
    assert!(helper_needs_install(&error));
}

#[test]
fn a_helper_exit_code_says_whether_to_install_or_retry() {
    let exited = |code| ConnectFailure::Exited(Some(code)).error(format!("exit {code}"));
    for code in [
        remote_helper::HELPER_MISSING_EXIT,
        remote_helper::HELPER_NOT_EXECUTABLE_EXIT,
    ] {
        assert!(helper_needs_install(&exited(code)));
        assert!(is_non_retryable_connect_error(&exited(code)));
    }
    assert!(!helper_needs_install(&exited(127)));
    assert!(is_non_retryable_connect_error(&exited(127)));
    assert!(!helper_needs_install(&exited(1)));
    assert!(!is_non_retryable_connect_error(&exited(1)));
    // The same text without the typed failure decides nothing.
    let text = anyhow!("host: remote syq exited (exit status: 127)");
    assert!(!helper_needs_install(&text));
    assert!(!is_non_retryable_connect_error(&text));
}

#[test]
fn ssh_exit_255_wins_over_a_missing_wire_preamble() {
    let child = Command::new("/bin/sh")
        .args(["-c", "exit 255"])
        .spawn_guarded()
        .unwrap();
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: Some(child.into()),
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(std::io::sink()), false),
        rx: None,
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: None,
        label: "retryable SSH test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    let missing = FrameReader::new(std::io::empty())
        .read_msg::<Response>()
        .unwrap_err();
    assert!(is_preamble_error(&missing));
    let error = conn.io_err(missing.into());
    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("exit status: 255"), "{diagnostic}");
    assert!(!diagnostic.contains(WIRE_PREAMBLE_PROTOCOL_ERROR));
    assert!(!is_non_retryable_connect_error(&error));
    assert!(!helper_needs_install(&error));
    assert!(is_ssh_connect_error(&error));
    conn.peer = Some(PeerInfo {
        descriptors: None,
        platform: crate::identity::platform(),
        supports_confined_socket_nodes: false,
        ssh_worker_ticket: None,
    });
    let later = conn.io_err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
    assert!(
        !is_ssh_connect_error(&later),
        "an established copy must not change authority"
    );
}

#[test]
fn dropping_a_pipe_connection_closes_stdin_before_waiting_for_the_peer() {
    // A peer that cannot parse Shutdown, such as an incompatible helper still
    // waiting for the rest of a frame, exits only when its input ends.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat >/dev/null"])
        .stdin(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: Some(child.into()),
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(stdin), false),
        rx: None,
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: None,
        label: "pipe teardown test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(conn);
        let _ = done.send(());
    });
    finished
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("dropping the connection waited for a peer whose input was still open");
}

#[test]
fn tuning_pipeline_drains_responses_while_sending_large_requests() {
    use std::os::unix::net::UnixStream;
    // Even a one-deep file pipeline must accommodate control batches.
    for (read_ahead, depth) in [(1, 4), (64, 64)] {
        let (coordinator, helper) = UnixStream::pair().unwrap();
        let timeout = std::time::Duration::from_secs(5);
        for socket in [&coordinator, &helper] {
            socket.set_read_timeout(Some(timeout)).unwrap();
            socket.set_write_timeout(Some(timeout)).unwrap();
        }
        let server = std::thread::spawn(move || {
            let mut requests = FrameReader::new(helper.try_clone().unwrap());
            let mut responses = FrameWriter::new(helper, false);
            responses.write_msg(&hello_ok()).unwrap();
            for _ in 0..depth {
                let Request::ReadRange { off, len, .. } = requests.read_msg().unwrap() else {
                    panic!("expected a range request");
                };
                responses
                    .write_msg(&Response::Block {
                        off,
                        hash: [0; 32],
                        data: vec![7; len as usize].into(),
                    })
                    .unwrap();
            }
        });
        let (responses, reader) =
            spawn_reader(Box::new(coordinator.try_clone().unwrap()), read_ahead);
        assert!(matches!(
            responses.recv_timeout(timeout).unwrap().unwrap().value,
            Response::HelloOk { .. }
        ));
        let mut requests = FrameWriter::new(coordinator, false);
        // Both directions exceed socket buffering. A reader queue stuck at
        // four responses deadlocks against a sequential helper while the
        // coordinator is still sending its 64 requests.
        for i in 0..depth {
            requests
                .write_msg(&Request::ReadRange {
                    path: vec![b'x'; 16 << 10],
                    source: None,
                    attempt: 0,
                    off: i as u64 * (64 << 10),
                    len: 64 << 10,
                })
                .unwrap();
        }
        for i in 0..depth {
            let response = responses
                .recv_timeout(timeout)
                .unwrap()
                .unwrap()
                .into_inner();
            assert!(matches!(response, Response::Block { off, data, .. }
                if off == i as u64 * (64 << 10) && data == vec![7; 64 << 10]));
        }
        drop(responses);
        drop(requests);
        server.join().unwrap();
        reader.join().unwrap();
    }
}

#[test]
fn a_full_reply_byte_limit_still_drains_replies_while_requests_are_sent() {
    use socket2::SockRef;
    // A sequential source answers each 512 KiB request with 2 MiB of file
    // data, over TCP with buffers far smaller than either. The coordinator
    // sends 16 requests before taking any reply. Its reader stops at 4 MiB
    // of queued replies, which leaves the source blocked writing the third,
    // no longer reading requests; the sends finish only because the reader
    // reads on while a request is being sent.
    const REQUESTS: usize = 16;
    let timeout = std::time::Duration::from_secs(10);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let small = |socket: &TcpStream| {
        socket.set_nodelay(true).unwrap();
        let socket = SockRef::from(socket);
        socket.set_send_buffer_size(64 << 10).unwrap();
        socket.set_recv_buffer_size(64 << 10).unwrap();
    };
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        small(&socket);
        socket.set_read_timeout(Some(timeout)).unwrap();
        socket.set_write_timeout(Some(timeout)).unwrap();
        let mut requests = FrameReader::new(socket.try_clone().unwrap());
        let mut responses = FrameWriter::new(socket, false);
        responses.write_msg(&hello_ok()).unwrap();
        for _ in 0..REQUESTS {
            let Request::ReadRange { off, len, .. } = requests.read_msg().unwrap() else {
                panic!("expected a range request");
            };
            responses
                .write_msg(&Response::Block {
                    off,
                    hash: [0; 32],
                    data: vec![7; len as usize].into(),
                })
                .unwrap();
        }
    });
    let socket = TcpStream::connect(address).unwrap();
    small(&socket);
    socket.set_read_timeout(Some(timeout)).unwrap();
    socket.set_write_timeout(Some(timeout)).unwrap();
    let (rx, reader, _) = spawn_observed_reader(
        Box::new(socket.try_clone().unwrap()),
        REQUESTS,
        Some(4 << 20),
        Default::default(),
    )
    .unwrap();
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(socket), false),
        rx: Some(rx),
        replies: REQUESTS,
        reader: Some(reader),
        label: "reply byte limit test".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    assert!(matches!(conn.recv().unwrap(), Response::HelloOk { .. }));
    for i in 0..REQUESTS {
        conn.send(Request::ReadRange {
            path: vec![b'x'; 512 << 10],
            source: None,
            attempt: 0,
            off: i as u64,
            len: 2 << 20,
        })
        .unwrap();
    }
    for i in 0..REQUESTS {
        assert!(
            matches!(conn.recv().unwrap(), Response::Block { off, data, .. }
            if off == i as u64 && data.len() == 2 << 20)
        );
    }
    server.join().unwrap();
    conn.dead = true;
}

#[test]
fn a_handshake_reply_carrying_data_counts_against_the_reply_byte_limit() {
    // A peer that answers the handshake with file data instead of HelloOk:
    // taking that reply must not release bytes that were never counted, and
    // the caller then rejects it as a handshake.
    let mut wire = Vec::new();
    FrameWriter::new(&mut wire, false)
        .write_msg(&Response::Block {
            off: 0,
            hash: [0; 32],
            data: vec![1].into(),
        })
        .unwrap();
    let (rx, reader, _) = spawn_observed_reader(
        Box::new(std::io::Cursor::new(wire)),
        16,
        Some(SOURCE_REPLY_BYTES),
        Default::default(),
    )
    .unwrap();
    reader.join().unwrap();
    // A failed count poisons the queue's lock, and dropping the queue would
    // then panic again while unwinding: keep the first failure.
    let rx = std::mem::ManuallyDrop::new(rx);
    let received = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rx.recv()));
    assert!(
        matches!(&received, Ok(Ok(Ok(reply))) if matches!(reply.value, Response::Block { .. })),
        "{received:?}"
    );
    assert_eq!(rx.queued_bytes(), 0);
    drop(std::mem::ManuallyDrop::into_inner(rx));
}

#[test]
fn a_reply_byte_limit_stops_the_reader_until_replies_are_taken() {
    // Without requests being sent, the reader stops once the queued replies
    // carry the limit, and reads on as they are taken.
    let mut wire = Vec::new();
    {
        let mut writer = FrameWriter::new(&mut wire, false);
        writer.write_msg(&hello_ok()).unwrap();
        for off in 0..8 {
            writer
                .write_msg(&Response::Block {
                    off,
                    hash: [0; 32],
                    data: vec![1; 1 << 20].into(),
                })
                .unwrap();
        }
    }
    let (rx, reader, _) = spawn_observed_reader(
        Box::new(std::io::Cursor::new(wire)),
        16,
        Some(2 << 20),
        Default::default(),
    )
    .unwrap();
    let timeout = std::time::Duration::from_secs(10);
    let take = |rx: &Replies| rx.recv_timeout(timeout).unwrap().unwrap().value;
    assert!(matches!(take(&rx), Response::HelloOk { .. }));
    // Two replies reach the limit; the reader waits before a third.
    let deadline = std::time::Instant::now() + timeout;
    while rx.queued_bytes() < 2 << 20 {
        assert!(
            std::time::Instant::now() < deadline,
            "the reader stalled early"
        );
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    // Both complete frames, including their encoded block headers, are held.
    assert!(((2 << 20)..(3 << 20)).contains(&rx.queued_bytes()));
    for off in 0..8 {
        assert!(matches!(take(&rx), Response::Block { off: got, .. } if got == off));
    }
    drop(rx);
    reader.join().unwrap();
}

#[test]
fn transport_stats_response_wait_has_a_deadline() {
    let (_sender, receiver) = std::sync::mpsc::sync_channel(1);
    let timeout = std::time::Duration::from_millis(20);
    let start = std::time::Instant::now();
    assert!(receive_transport_stats(&receiver.into(), timeout).is_none());
    assert!(start.elapsed() >= timeout);
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn repeatedly_retiring_timed_out_tcp_connections_joins_their_readers() {
    const CONNECTIONS: usize = 32;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..CONNECTIONS {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request_bytes = Vec::new();
            socket.read_to_end(&mut request_bytes).unwrap();
            assert!(!request_bytes.is_empty());
        }
    });

    for _ in 0..CONNECTIONS {
        let socket = TcpStream::connect(address).unwrap();
        let writer = socket.try_clone().unwrap();
        let tcp_socket = socket.try_clone().unwrap();
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let input = ExitObserved {
            inner: socket,
            dropped: dropped.clone(),
        };
        let (rx, reader) = spawn_reader(
            Box::new(input),
            crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        );
        let mut connection = RemoteConn {
            batch_receipts: Default::default(),
            deferred: Default::default(),
            transport_stop: None,
            observation: Default::default(),
            child: None,
            approved_login: None,
            worker_setup: None,
            w: FrameWriter::new(Box::new(writer), false),
            rx: Some(rx),
            replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
            reader: Some(reader),
            label: "test tcp".into(),
            dead: false,
            given_up: Default::default(),
            rpc_observation: None,
            write_stream: None,
            peer: None,
            early_udp: None,
            data_socket: Some(tcp_socket.into()),
            udp: None,
            named_socket: None,
            multiplexed_ssh: false,
            own_ssh: false,
            detached: false,
        };
        let timeout = std::time::Duration::from_millis(5);
        let start = std::time::Instant::now();
        let _ = connection.transport_stats_with_timeout(timeout);
        assert!(start.elapsed() >= timeout);
        drop(connection);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(std::sync::Arc::strong_count(&dropped), 1);
    }
    server.join().unwrap();
}

fn entry(path: &[u8]) -> Entry {
    Entry {
        path: path.to_vec(),
        kind: Kind::File,
        size: 0,
        mtime: 0,
        mtime_nsec: 0,
        mode: 0,
        uid: 0,
        gid: 0,
        rdev: 0,
        dev: 0,
        ino: 0,
        ctime: 0,
        atime: Default::default(),
        inode_metadata: None,
        nlink: 1,
        ctime_nsec: 0,
        link: None,
    }
}

#[test]
fn hostile_scan_cannot_deliver_excluded_entries_to_the_planner() {
    for (path, patterns, allowed) in [
        (b".env".as_slice(), vec![".env"], false),
        (
            b"ignored/keep/file",
            vec!["ignored/", "!ignored/keep/file"],
            false,
        ),
        (b"logs/keep/file", vec!["logs/*", "!logs/keep/"], true),
        (b"nested/.env", vec!["/.env"], true),
    ] {
        let mut wire = Vec::new();
        let mut writer = FrameWriter::new(&mut wire, false);
        writer.write_msg(&hello_ok()).unwrap();
        let mut root = entry(b"");
        root.kind = Kind::Dir;
        writer.write_msg(&Response::ScanBatch(vec![root])).unwrap();
        // No excluded ancestor is sent. Filtering must not depend on the
        // source's claimed tree order or on previous batches.
        writer
            .write_msg(&Response::ScanBatch(vec![entry(path)]))
            .unwrap();
        writer.write_msg(&Response::ScanDone).unwrap();
        drop(writer);
        let (rx, reader) = spawn_reader(Box::new(std::io::Cursor::new(wire)), 4);
        let mut remote = RemoteConn {
            batch_receipts: Default::default(),
            deferred: Default::default(),
            transport_stop: None,
            observation: Default::default(),
            child: None,
            approved_login: None,
            worker_setup: None,
            w: FrameWriter::new(Box::new(Vec::new()), false),
            rx: Some(rx),
            replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
            reader: Some(reader),
            label: "hostile source".into(),
            dead: false,
            given_up: Default::default(),
            rpc_observation: None,
            write_stream: None,
            peer: None,
            early_udp: None,
            data_socket: None,
            udp: None,
            named_socket: None,
            multiplexed_ssh: false,
            own_ssh: false,
            detached: false,
        };
        remote = receive_hello(remote, false).unwrap();
        let mut planned = Vec::new();
        let result = remote.scan(
            b"source",
            None,
            false,
            &patterns.into_iter().map(String::from).collect::<Vec<_>>(),
            false,
            &mut |entries| {
                planned.extend(entries.into_iter().map(|e| e.path));
                Ok(())
            },
            &mut |_| Ok(()),
            &mut |_| {},
        );
        assert_eq!(result.is_ok(), allowed, "{path:?}: {result:?}");
        assert_eq!(planned.contains(&path.to_vec()), allowed);
        if !allowed {
            assert!(format!("{:#}", result.unwrap_err()).contains("excluded path"));
        }
    }
}

#[test]
fn relay_scan_overlaps_ready_batches_in_order_with_bounded_storage() {
    use crate::scan::{AHEAD, FIRST_BATCH};
    let mut conn = connection_replaying(&[]);
    let (tx, rx) = std::sync::mpsc::channel();
    conn.rx = Some(Replies::new(rx, None));
    let budget = crate::wire_budget::Budget::with_limit(64 << 20);
    let send = |value: Response| {
        let wire = postcard::to_allocvec(&value).unwrap();
        let hold = crate::wire_budget::Hold::with_budget(budget.clone());
        let reply = crate::wire_budget::decode_with_hold(&wire, hold).unwrap();
        tx.send(Ok(ReceivedResponse::from_frame((
            reply,
            std::time::Instant::now(),
        ))))
        .unwrap();
    };
    let batch = |i: usize, n: usize, target: usize| {
        let mut entries: Vec<_> = (0..n)
            .map(|j| entry(format!("{i}/{j}").as_bytes()))
            .collect();
        if target > 0 {
            // A tree with deep directory names. Pad all but the first path
            // so their combined size estimate lands on either side of 1 MiB.
            let extra = target - entries.iter().map(Entry::size_hint).sum::<usize>();
            let pad = b"/prefix".repeat(150);
            for (j, e) in entries[1..].iter_mut().enumerate() {
                let len = extra / (n - 1) + usize::from(j < extra % (n - 1));
                e.path.extend_from_slice(&pad[pad.len() - len..]);
            }
            assert_eq!(entries.iter().map(Entry::size_hint).sum::<usize>(), target);
        }
        send(Response::ScanBatch(entries));
    };
    let mut root = entry(b"");
    root.kind = Kind::Dir;
    send(Response::ScanBatch(vec![root]));
    // A real, full compact frame must fit even with ordinary decoded
    // collection accounting. Fill the window and leave one more ready.
    let before = budget.used();
    batch(0, FIRST_BATCH, 0);
    let first = budget.used() - before;
    for i in 1..=AHEAD {
        batch(i, FIRST_BATCH, 0);
    }
    batch(AHEAD + 1, FIRST_BATCH + 1, 0);
    // Four batches fit exactly in the shared byte allowance. Once
    // the first goes to the planner, the fifth needs one more byte
    // than is free. Deliver the second before showing the fifth.
    let mib = 1 << 20;
    batch(AHEAD + 2, FIRST_BATCH, mib + 1);
    batch(AHEAD + 3, FIRST_BATCH, mib - 1);
    for i in 2..AHEAD {
        batch(AHEAD + 2 + i, FIRST_BATCH, mib);
    }
    batch(2 * AHEAD + 2, FIRST_BATCH, mib + 2);
    let queued = budget.used() - before;
    let shown = std::cell::Cell::new(0);
    let mut delivered = 0;
    let count = conn
        .scan_ahead(
            b"source",
            None,
            false,
            &[],
            false,
            &mut |entries| {
                if delivered == 0 {
                    assert!(entries[0].path.is_empty());
                    assert_eq!(shown.get(), 0);
                } else {
                    let i = delivered - 1;
                    assert_eq!(entries[0].path, format!("{i}/0").as_bytes());
                    assert_eq!(
                        shown.get(),
                        match i {
                            0 => AHEAD,
                            j if j <= AHEAD + 1 => AHEAD + 1,
                            j if j <= AHEAD + 3 => 2 * AHEAD + 1,
                            _ => 2 * AHEAD + 2,
                        }
                    );
                    if i == 2 * AHEAD + 2 {
                        // A quiet source need not send another reply for the last
                        // ready batch to reach the planner.
                        send(Response::ScanIgnoredCount(17));
                        send(Response::ScanDone);
                    }
                    if i == 0 {
                        // The remaining batches still hold their decoded memory.
                        assert_eq!(budget.used(), queued - first);
                    }
                }
                delivered += 1;
                Ok(())
            },
            Some(&mut |entries| {
                let i = shown.get();
                let k = if i <= AHEAD { i } else { i + 1 };
                assert_eq!(entries[0].path, format!("{k}/0").as_bytes());
                shown.set(i + 1);
            }),
            &mut |_| unreachable!(),
            &mut |_| unreachable!(),
        )
        .unwrap();
    assert_eq!(
        (delivered, shown.get(), count),
        (2 * AHEAD + 4, 2 * AHEAD + 2, 17)
    );
    assert_eq!(budget.used(), 0);
}

#[test]
fn remote_scan_returns_aggregate_ignores_without_path_batches() {
    for count in [0, 25_000] {
        let mut root = entry(b"");
        root.kind = Kind::Dir;
        let mut responses = vec![Response::ScanBatch(vec![root])];
        if count > 0 {
            responses.push(Response::ScanIgnoredCount(count));
        }
        responses.push(Response::ScanDone);
        let mut conn = connection_replaying(&responses);
        let actual = conn
            .scan(
                b"source",
                None,
                false,
                &["*.tmp".into()],
                false,
                &mut |_| Ok(()),
                &mut |_| panic!("ignored paths were not requested"),
                &mut |warning| panic!("{warning}"),
            )
            .unwrap();
        assert_eq!(actual, count);
    }
}

#[test]
fn remote_scan_paths_are_rooted_and_normalized() {
    let mut saw_root = false;
    validate_remote_scan_batch(&[entry(b""), entry(b"dir/file")], &mut saw_root, None).unwrap();
    assert!(saw_root);

    for bad in [
        &b"/absolute"[..],
        &b"../escape"[..],
        &b"dir/../escape"[..],
        &b"dir/./file"[..],
        &b"dir//file"[..],
        &b"dir/"[..],
        &b"nul\0byte"[..],
    ] {
        let mut saw_root = true;
        assert!(validate_remote_scan_batch(&[entry(bad)], &mut saw_root, None).is_err());
    }
}

#[test]
fn remote_scan_requires_exactly_one_leading_root() {
    let mut saw_root = false;
    assert!(validate_remote_scan_batch(&[entry(b"file")], &mut saw_root, None).is_err());

    let mut saw_root = true;
    assert!(validate_remote_scan_batch(&[entry(b"")], &mut saw_root, None).is_err());
}

#[test]
fn remote_download_report_rejects_an_oversized_line() {
    let mut input = b"syq-helper-manifest-begin\nsyq-helper-manifest-data:".to_vec();
    input.resize(input.len() + MAX_REPORT_LINE_BYTES + 16, b'x');
    let error = read_remote_download_report(&mut input.as_slice()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("line exceeded"), "{error}");
}

#[test]
fn capped_reads_keep_the_prefix_and_drain_the_rest() {
    let captured = read_capped(std::io::repeat(b'x').take(5000), 100).unwrap();
    assert_eq!(captured.bytes.len(), 100);
    assert!(captured.truncated);
    let captured = read_capped(&b"short"[..], 100).unwrap();
    assert_eq!(captured.bytes, b"short");
    assert!(!captured.truncated);
}

#[test]
fn captured_commands_bound_both_streams_and_feed_input() {
    let child = Command::new("sh")
        .arg("-c")
        .arg("cat >/dev/null; head -c 3000000 /dev/zero; echo boom >&2; exit 3")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let out = capture(child, Some(b"input")).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout.bytes.len(), MAX_BOOTSTRAP_OUTPUT_BYTES);
    assert!(out.stdout.truncated);
    assert_eq!(out.stderr.bytes, b"boom\n");
    assert!(!out.stderr.truncated);
    assert!(out.input_error.is_none());
}

#[test]
fn remote_download_report_frames_manifest_and_digest() {
    let digest = "a".repeat(64);
    let bytes = format!(
        "syq-helper-manifest-begin\nsyq-helper-manifest-data:{{\nsyq-helper-manifest-data:  \"schema\": 1\nsyq-helper-manifest-data:}}\nsyq-helper-manifest-end\nsyq-helper-sha256:{digest}\nsyq-helper-report-end\n"
    );
    let report = read_remote_download_report(&mut bytes.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(report.manifest, b"{\n  \"schema\": 1\n}\n");
    assert!(report.zstd_manifest.is_none());
    assert_eq!(report.sha256, digest);
}

#[test]
fn remote_download_report_frames_a_zstd_listing_after_the_manifest() {
    let digest = "a".repeat(64);
    let bytes = format!(
        "syq-helper-manifest-begin\nsyq-helper-manifest-data:{{\"main\": 1}}\nsyq-helper-manifest-end\nsyq-helper-zstd-manifest-begin\nsyq-helper-manifest-data:{{\"zstd\": 1}}\nsyq-helper-manifest-end\nsyq-helper-sha256:{digest}\nsyq-helper-report-end\n"
    );
    let report = read_remote_download_report(&mut bytes.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(report.manifest, b"{\"main\": 1}\n");
    assert_eq!(
        report.zstd_manifest.as_deref(),
        Some(&b"{\"zstd\": 1}\n"[..])
    );
    assert_eq!(report.sha256, digest);

    // An unterminated listing, or one in place of the main manifest, is refused.
    let error = read_remote_download_report(
        &mut b"syq-helper-manifest-begin\nsyq-helper-manifest-end\nsyq-helper-zstd-manifest-begin\nsyq-helper-manifest-data:{}\n".as_slice(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    let bytes = format!(
        "syq-helper-zstd-manifest-begin\nsyq-helper-manifest-data:{{}}\nsyq-helper-manifest-end\nsyq-helper-sha256:{digest}\nsyq-helper-report-end\n"
    );
    assert!(read_remote_download_report(&mut bytes.as_bytes())
        .unwrap()
        .is_none());
}

#[test]
fn remote_download_report_rejects_unterminated_manifest() {
    let error = read_remote_download_report(
        &mut b"syq-helper-manifest-begin\nsyq-helper-manifest-data:{\"schema\":1}\n".as_slice(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn remote_download_report_keeps_injected_markers_inside_the_manifest() {
    let spoofed = "a".repeat(64);
    let actual = "b".repeat(64);
    let bytes = format!(
        "syq-helper-manifest-begin\nsyq-helper-manifest-data:{{\"schema\":1}}\nsyq-helper-manifest-data:syq-helper-manifest-end\nsyq-helper-manifest-data:syq-helper-sha256:{spoofed}\nsyq-helper-manifest-end\nsyq-helper-sha256:{actual}\nsyq-helper-report-end\n"
    );
    let report = read_remote_download_report(&mut bytes.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(report.sha256, actual);
    assert!(report
        .manifest
        .windows(b"syq-helper-manifest-end".len())
        .any(|window| window == b"syq-helper-manifest-end"));
    assert!(report
        .manifest
        .windows(spoofed.len())
        .any(|window| { window == spoofed.as_bytes() }));
}

#[test]
fn remote_download_report_rejects_data_after_the_digest() {
    let digest = "a".repeat(64);
    let bytes = format!(
        "syq-helper-manifest-begin\nsyq-helper-manifest-data:{{}}\nsyq-helper-manifest-end\nsyq-helper-sha256:{digest}\nunexpected\nsyq-helper-report-end\n"
    );
    let error = read_remote_download_report(&mut bytes.as_bytes()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn ssh_inherits_host_key_policy() {
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "example".to_string(),
        port: None,
        rsh: vec!["ssh".to_string()],
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: None,
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let command = spec.ssh_command(SshConnection::Independent, false);
    assert!(!command
        .get_args()
        .any(|arg| arg.to_string_lossy().starts_with("StrictHostKeyChecking=")));

    let mut configured = spec;
    configured.rsh = vec![
        "ssh".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
    ];
    assert!(configured
        .ssh_command(SshConnection::Independent, false)
        .get_args()
        .any(|arg| arg == OsStr::new("StrictHostKeyChecking=yes")));
}

#[test]
fn worker_tcp_fallback_survives_broken_stderr() {
    if !crate::test_support::with_broken_stderr(
        "conn::tests::worker_tcp_fallback_survives_broken_stderr",
    ) {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let marker = temporary.path().join("ssh-attempted");
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "unused".into(),
        port: None,
        // The shell records that fallback was reached, then reports a
        // missing helper so no retry or real SSH connection is needed.
        rsh: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "touch {}; exit 127",
                shell_words::quote(marker.to_str().unwrap())
            ),
        ],
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: None,
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: std::sync::Arc::new(std::sync::Mutex::new(Some(TcpInfo {
            pacing: None,
            reverse: None,
            addrs: vec!["invalid address".into()], // Fail resolution without DNS or a socket.
            port: 0,
            key: None,
            token: Vec::new(),
            congestion_control: None,
            failed: false,
            failure: None,
            next: Default::default(),
            tested: Default::default(),
            udp: None,
        }))),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let endpoint = Endpoint::Remote(spec.clone());
    assert!(endpoint
        .connect_with_role(
            false,
            ConnectionRole::SourceWorker {
                roots: Vec::new(),
                send_budget: None
            },
            false,
            None
        )
        .is_err());
    assert!(marker.exists(), "worker never attempted SSH fallback");
    assert!(spec.tcp.lock().unwrap().as_ref().unwrap().failed);
}

#[test]
fn ssh_workers_reuse_the_private_control_socket_only_when_enabled() {
    let multiplexer = std::sync::Arc::new(SshMultiplexer::new().unwrap());
    let control_path = multiplexer.path.to_string_lossy().into_owned();
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "example".into(),
        port: None,
        rsh: vec!["ssh".into()],
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: Some(multiplexer),
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let args = |connection| {
        spec.ssh_command(connection, false)
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };

    let control = args(SshConnection::Control);
    assert!(control.iter().any(|arg| arg == "ControlMaster=yes"));
    assert!(control
        .windows(2)
        .any(|pair| pair[0] == "-S" && pair[1] == control_path));
    assert!(control.iter().any(|arg| arg == "ControlPersist=no"));

    let worker = args(spec.ssh_connection(true, false));
    assert!(worker.iter().any(|arg| arg == "ControlMaster=no"));
    assert!(worker.iter().any(|arg| arg == "ControlPath=none"));

    let first = args(spec.ssh_connection(true, true));
    assert!(first
        .windows(2)
        .any(|pair| pair[0] == "-S" && pair[1] == control_path));
    assert!(!first.iter().any(|arg| arg == "ControlPath=none"));
    assert_eq!(spec.ssh_connection(false, true), SshConnection::Control);
    // The first worker's preference is per call, not an opt-in for peers.
    assert_eq!(spec.ssh_connection(true, false), SshConnection::Independent);
    let mut custom = spec.clone();
    custom.ssh_multiplexer = None;
    assert_eq!(
        custom.ssh_connection(true, true),
        SshConnection::Independent
    );

    spec.set_ssh_multiplexing(true);
    let worker = args(spec.ssh_connection(true, false));
    assert!(worker.iter().any(|arg| arg == "ControlMaster=no"));
    assert!(worker
        .windows(2)
        .any(|pair| pair[0] == "-S" && pair[1] == control_path));
    assert!(!worker.iter().any(|arg| arg == "ControlPath=none"));

    let independent = args(SshConnection::Independent);
    assert!(independent.iter().any(|arg| arg == "ControlPath=none"));
}

/// An enrolled receiver's connections log in with the copy's entry key.
/// Each one names the copy's own control socket or none on its command
/// line, so this machine's configuration can never make one join, or
/// become, a master of its own, which would run the session as that
/// master's login instead of the entry key's.
#[test]
fn entry_key_connections_share_only_the_copys_own_connection() {
    let root = crate::test_support::tempdir().unwrap();
    let config = root.path().join("config");
    let configured = root.path().join("configured-master");
    std::fs::write(
        &config,
        format!(
            "Host *\n ControlMaster auto\n ControlPath {}\n ControlPersist yes\n",
            configured.display()
        ),
    )
    .unwrap();
    let multiplexer = SshMultiplexer::new().unwrap();
    let control_path = multiplexer.path.to_string_lossy().into_owned();
    let mut rsh = vec!["ssh".to_owned(), "-G".to_owned(), "-F".to_owned()];
    rsh.push(config.to_string_lossy().into_owned());
    // The receiver's command after its program.
    rsh.extend(
        shell_words::split(&crate::remote_to_remote::receiver_rsh(None))
            .unwrap()
            .into_iter()
            .skip(1),
    );
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "receiver.example".into(),
        port: None,
        rsh,
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: Some("signed".into()),
        helper_install: Default::default(),
        ssh_multiplexer: Some(std::sync::Arc::new(multiplexer)),
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let resolved = |connection| {
        let output = spec.ssh_command(connection, false).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let resolved = String::from_utf8(output.stdout).unwrap();
        let value = |name: &str| {
            resolved
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
                .map(str::to_owned)
        };
        (
            value("controlmaster"),
            value("controlpath"),
            value("controlpersist"),
        )
    };
    let path = Some(control_path.clone());
    assert_eq!(
        resolved(SshConnection::Control),
        (Some("true".into()), path.clone(), Some("no".into()))
    );
    assert_eq!(
        resolved(SshConnection::Worker),
        (Some("false".into()), path, Some("no".into()))
    );
    let (master, independent, _) = resolved(SshConnection::Independent);
    assert_eq!(master.as_deref(), Some("false"));
    // OpenSSH prints no `controlpath` for `none`.
    assert!(independent.is_none(), "{independent:?}");
}

#[test]
fn optional_ssh_upload_distinguishes_a_missing_receiver_from_a_rejection() {
    let failure = |kind| {
        Response::EndpointError(crate::fsops::wire_error(&std::io::Error::from(kind).into()))
    };
    for (response, retry) in [
        (failure(std::io::ErrorKind::NotFound), true),
        (failure(std::io::ErrorKind::PermissionDenied), false),
        (Response::Err("receiver not found".into()), false),
        (Response::Ok, false),
    ] {
        let error = receive_hello(connection_replaying(&[response]), true)
            .expect_err("worker could not start");
        assert!(is_worker_initialization_error(&error));
        assert_eq!(retry_upload_on_control(&error), retry, "{error:#}");
    }
}

#[test]
fn optional_ssh_upload_login_reuses_the_master_only_on_login_failure() {
    let temporary = crate::test_support::tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let log = temporary.path().join("attempts");
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    spec.ssh_multiplexer = Some(std::sync::Arc::new(SshMultiplexer::new().unwrap()));
    let endpoint = Endpoint::Remote(spec);
    assert!(endpoint.private_ssh_login().is_some());
    for (config, status, attempts) in [
        ("hostname peer", 255, "batch\nshared\n"),
        ("hostname peer", 127, "batch\n"),
        ("hostname peer\nproxyjump bastion", 255, "shared\n"),
        ("hostname peer\nproxycommand proxy", 255, "shared\n"),
        ("", 255, "shared\n"),
    ] {
        std::fs::write(&log, "").unwrap();
        crate::test_support::write_executable(
            &script,
            format!(
                r#"#!/bin/sh
if [ "$1" = -G ]; then
    # Match sessiontype exec only applies when the remote command is present.
    for arg do last=$arg; done
    case "$last" in *--server*) ;; *) exit 1 ;; esac
    [ "$2" = -o ] && [ "$3" = BatchMode=yes ] || exit 1
    echo '{config}'
    exit 0
fi
for arg do
    case "$arg" in
        -S) echo shared >> {log}; exit 127 ;;
        BatchMode=yes) echo batch >> {log} ;;
    esac
done
exit {status}
"#,
                log = shell_words::quote(log.to_str().unwrap()),
            ),
            0o700,
        );
        // The extra login may fail before the handshake (255). A helper
        // failure (127) must be reported without trying another channel.
        let result = endpoint.connect_upload_login(false, None, Vec::new(), &Default::default());
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), attempts);
    }
}

/// An ssh that says it would connect straight to `server`, or as `differs`
/// says for some of its arguments, and logs each time it is asked.
#[cfg(debug_assertions)]
fn ssh_with_configuration(
    directory: &std::path::Path,
    server: &std::net::TcpListener,
    differs: &str,
) -> String {
    std::env::set_var("SYQ_TEST_SSH_SCRIPT", "1");
    let script = directory.join("ssh");
    crate::test_support::write_executable(
        &script,
        format!(
            r#"#!/bin/sh
echo lookup >> {lookups}
{differs}
case "$*" in *ProxyCommand=*)
    echo 'proxycommand syq --ssh-connect'
    echo 'proxyusefdpass yes'
esac
echo 'hostname 127.0.0.1
port {port}
addressfamily any
canonicalizehostname false
checkhostip no
nohostauthenticationforlocalhost no
permitlocalcommand no
stricthostkeychecking accept-new
tcpkeepalive true
connectionattempts 1
connecttimeout none'
"#,
            lookups = shell_words::quote(directory.join("lookups").to_str().unwrap()),
            port = server.local_addr().unwrap().port(),
        ),
        0o700,
    );
    script.to_string_lossy().into_owned()
}

#[cfg(debug_assertions)]
#[test]
fn syq_connects_only_for_new_ssh_logins() {
    let temporary = crate::test_support::tempdir().unwrap();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![
        ssh_with_configuration(temporary.path(), &server, ""),
        "-o".into(),
        "ProxyUseFdpass=no".into(),
    ];
    let offered = |spec: &RemoteSpec, connection| {
        let mut login = spec.ssh_command(connection, false);
        login.arg("syq --server");
        let (command, offer) = spec.offer_connection(connection, &login, None)?;
        offer.map(|_| command)
    };
    let logins = [
        SshConnection::Control,
        SshConnection::Independent,
        SshConnection::OptionalUpload,
    ];
    // As for a copy that a server runs, or one to an enrolled receiver.
    spec.receiver_host = Some(std::sync::Arc::new(ReceiverHost {
        hostname: "example".into(),
        approving: None,
        proxied: false,
    }));
    assert!(logins.iter().all(|login| offered(&spec, *login).is_some()));
    spec.ssh_multiplexer = Some(std::sync::Arc::new(SshMultiplexer::new().unwrap()));
    for login in logins {
        let command = offered(&spec, login).unwrap();
        // ssh takes the first value, so these come before the user's own.
        let arguments: Vec<_> = command.get_args().map(|a| a.to_string_lossy()).collect();
        assert_eq!(arguments[..3], ["-o", "ProxyUseFdpass=yes", "-o"]);
        assert!(arguments[3].contains(crate::ssh_connect::FLAG));
        assert_eq!(arguments.last().unwrap(), "syq --server");
    }
    for session in [
        SshConnection::Worker,
        SshConnection::OptionalChannel,
        SshConnection::Trial,
    ] {
        assert!(offered(&spec, session).is_none(), "{session:?}");
    }
    // One that is only to try SSH must not log in if it gets no session.
    let trial = spec.ssh_command(SshConnection::Trial, false);
    let trial: Vec<_> = trial.get_args().map(|one| one.to_str().unwrap()).collect();
    assert_eq!(trial[..3], ["-q", "-o", "ProxyCommand=false"]);
    assert!(trial.contains(&"-S") && trial.contains(&"ControlMaster=no"));
    // The first control becomes the persistent master, which a later one
    // joins, and then needs no connection.
    let directory = crate::test_support::short_tempdir().unwrap();
    let base = directory.path().join("scope");
    crate::persistence::initialize_scope(&base).unwrap();
    let scope = crate::persistence::CheckedScope::check(&base).unwrap();
    spec.ssh_multiplexer = Some(std::sync::Arc::new(
        SshMultiplexer::persistent(&scope, None, "example", None, None).unwrap(),
    ));
    let control = spec.ssh_multiplexer.as_ref().unwrap().control_path();
    let becomes_master = || {
        let command = offered(&spec, SshConnection::Control)?;
        let arguments: Vec<_> = command.get_args().map(|a| a.to_string_lossy()).collect();
        let master = arguments.iter().find(|a| a.starts_with("ControlMaster="));
        Some(master.unwrap().to_string())
    };
    assert_eq!(becomes_master().unwrap(), "ControlMaster=yes");
    let master = std::os::unix::net::UnixListener::bind(control).unwrap();
    assert_eq!(becomes_master(), None);
    assert!(offered(&spec, SshConnection::Independent).is_some());
    // One that is gone must not keep the next one from its socket.
    drop(master);
    assert!(control.exists());
    assert_eq!(becomes_master().unwrap(), "ControlMaster=yes");
    assert!(!control.exists());
    // A server counts connections that do not log in.
    assert!(
        server.accept().is_err(),
        "no ssh has asked for any of these"
    );
}

/// A nice copy looks at the network interface on the way there.
#[cfg(debug_assertions)]
#[test]
fn a_login_knows_where_it_goes_if_it_goes_straight_there() {
    std::env::set_var("SYQ_TEST_PORT", "any");
    let temporary = crate::test_support::tempdir().unwrap();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let interface = |config: &str, prepares: bool| {
        let budget = std::sync::Arc::new(crate::bwlimit::transport::Budget::new(1 << 20));
        budget.start_gently();
        budget.wait(1, || false).unwrap();
        let mut spec = RemoteSpec::local_receiver(true);
        spec.local_process = false;
        spec.rsh = vec![ssh_with_configuration(temporary.path(), &server, config)];
        if prepares {
            let login = spec.ssh_command(SshConnection::Independent, false);
            spec.offer_connection(SshConnection::Independent, &login, None);
        }
        spec.tell_where_ssh_goes(&budget);
        while budget.sends_somewhere() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        budget.interface()
    };
    assert_eq!(interface("", true), Some(1));
    assert_eq!(interface("", false), None);
    assert_eq!(interface("echo 'proxyjump bastion'", true), None);
    assert_eq!(interface("echo 'bindaddress 10.0.0.2'", true), None);
    std::env::remove_var("SYQ_TEST_PORT");
}

#[cfg(debug_assertions)]
#[test]
fn ssh_connects_when_its_configuration_depends_on_the_login() {
    let temporary = crate::test_support::tempdir().unwrap();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let left_to_ssh = |script: &str| {
        let connections = crate::ssh_connect::Connections::default();
        let ssh = ssh_with_configuration(temporary.path(), &server, script);
        ["one", "proxied", "one"].map(|remote| {
            let mut login = Command::new(&ssh);
            login.args(["--", "example", remote]);
            connections.offer(&login, &[], None, &|| false).is_none()
        })
    };
    assert_eq!(left_to_ssh(""), [false; 3]);
    // As with `Match command`. After that ssh makes every later login.
    let by_command = "case \"$*\" in *proxied) echo 'proxyjump bastion' ;; esac";
    assert_eq!(left_to_ssh(by_command), [false, true, true]);
    // As with `Match exec`, for which ssh needs a shell.
    let by_shell = "[ -x \"$SHELL\" ] || exit 255";
    assert_eq!(left_to_ssh(by_shell), [true; 3]);
    // As with `IdentityAgent ~/${SHELL}`, which ssh prints with the path.
    let names_shell = "echo \"identityagent /home/alice/$SHELL\"";
    assert_eq!(left_to_ssh(names_shell), [true; 3]);
    // As with `-J none`, which ssh does not take next to a `ProxyCommand`.
    let refused = "case \"$*\" in *ProxyCommand=*) exit 255 ;; esac";
    assert_eq!(left_to_ssh(refused), [true; 3]);
    // As with an ssh that gets its own `ProxyCommand` first.
    let ignored = "echo 'proxycommand none'";
    assert_eq!(left_to_ssh(ignored), [true; 3]);
    // A preloaded library may give ssh its connections.
    std::env::set_var("LD_PRELOAD", "");
    assert_eq!(left_to_ssh(""), [true; 3]);
    std::env::remove_var("LD_PRELOAD");
}

/// ssh asks the user about the key once, and saves it for the next login.
#[cfg(debug_assertions)]
#[test]
fn ssh_connects_only_until_it_knows_the_hosts_key() {
    let temporary = crate::test_support::tempdir().unwrap();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let keys = temporary.path().join("known_hosts");
    let config = format!(
        "echo 'stricthostkeychecking ask'\necho 'userknownhostsfile {}'",
        keys.display()
    );
    let ssh = ssh_with_configuration(temporary.path(), &server, &config);
    let connections = crate::ssh_connect::Connections::default();
    let left_to_ssh = || {
        let mut login = Command::new(&ssh);
        login.args(["--", "example", "syq --server"]);
        let options = ["-o".into(), "ControlPersist=5".into()];
        let (command, offer) = connections
            .offer(&login, &options, None, &|| false)
            .unwrap();
        let arguments: Vec<_> = command.get_args().map(|a| a.to_str().unwrap()).collect();
        let (options, login) = arguments.split_at(arguments.len() - 3);
        assert!(options.ends_with(&["-o", "ControlPersist=5"]));
        assert_eq!(login, ["--", "example", "syq --server"]);
        assert_eq!(options.len() == 2, offer.is_none());
        offer.is_none()
    };
    assert!(left_to_ssh());
    assert!(left_to_ssh());
    let port = server.local_addr().unwrap().port();
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    std::fs::write(&keys, format!("[127.0.0.1]:{port} {key}\n")).unwrap();
    assert!(!left_to_ssh());
}

/// Copies show the other logins (`tests/local/ssh_connect.rs`).
#[cfg(debug_assertions)]
#[test]
fn a_separate_login_asks_for_signs_of_life_unless_the_user_has_chosen() {
    let temporary = crate::test_support::tempdir().unwrap();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = |config: &str, option: Option<&str>| {
        let mut spec = RemoteSpec::local_receiver(true);
        spec.local_process = false;
        spec.rsh = vec![ssh_with_configuration(temporary.path(), &server, config)];
        spec.rsh.extend(option.map(str::to_owned));
        spec
    };
    let added = |spec: &RemoteSpec, remote: &str| {
        let mut login = spec.ssh_command(SshConnection::Separate, false);
        login.arg(remote);
        let (command, _) = spec.offer_connection(SshConnection::Separate, &login, None)?;
        let arguments = command.get_args().map(|a| a.to_str().unwrap().to_owned());
        let added = command.get_args().len() - login.get_args().len();
        assert!(command.get_args().skip(added).eq(login.get_args()));
        Some(arguments.take(added).collect::<Vec<_>>())
    };
    let options = |config: &str, option| added(&endpoint(config, option), "syq --server");
    let unset = "echo 'serveraliveinterval 0'\necho 'serveralivecountmax 3'";
    // This asks for what is usual anyway. ssh would not tell, so it is not asked.
    for option in [
        "-oServerAliveInterval=0",
        "-4oserveralivecountmax 3",
        "-o=ServerAliveInterval=0",
        "-o \"ServerAliveInterval\" 0",
    ] {
        assert_eq!(options(unset, Some(option)), None, "{option}");
    }
    assert!(!temporary.path().join("lookups").exists());
    let asks = [
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=30",
    ];
    assert_eq!(options(unset, None).unwrap(), asks);
    // But this is only about the host on the way.
    let on_the_way = "-oProxyCommand=ssh -oServerAliveInterval=15 -W %h:%p bastion";
    assert_eq!(options(unset, Some(on_the_way)).unwrap(), asks);
    // Some builds of ssh ask by themselves in batch mode.
    let chosen = "echo 'serveraliveinterval 300'\necho 'serveralivecountmax 3'";
    assert_eq!(options(chosen, None), None);
    // One that does not say is left alone.
    assert_eq!(options("exit 255", None), None);
    // With `Match exec`, ssh needs a shell. But nobody asked for this command to
    // run, and either outcome counts.
    let ran = temporary.path().join("ran");
    let depends = |condition: &str, setting: &str| {
        let command = format!("\"$SHELL\" -c 'touch \"{}\"'", ran.display());
        let block = format!("if {condition} {command}; then {setting}; fi");
        format!("[ -x \"$SHELL\" ] || exit 255\n{block}\n{unset}")
    };
    for condition in ["", "!"] {
        let config = depends(condition, "echo 'proxyjump bastion'");
        assert_eq!(options(&config, None).unwrap(), asks);
        assert_eq!(options(&depends(condition, chosen), None), None);
    }
    assert!(!ran.exists());
    // A session of the user's asks nothing of the server. So ssh is only asked
    // how to connect, for one with a connection from syq and for one without.
    let ssh = &endpoint(&depends("", "true"), None).rsh[0];
    std::fs::remove_file(temporary.path().join("lookups")).unwrap();
    let patient = crate::ssh_connect::Connections::as_patient_as_ssh();
    let mut login = Command::new(ssh);
    login.args(["--", "example"]);
    assert!(patient.offer(&login, &[], None, &|| false).is_none());
    assert!(patient.by_itself(&login, &|| false).is_none());
    let lookups = std::fs::read_to_string(temporary.path().join("lookups")).unwrap();
    assert_eq!(lookups.lines().count(), 2);
    // As with `Match command`, each login has settings of its own.
    let differs = format!("case \"$*\" in *chosen) {chosen} ;; esac\n{unset}");
    let spec = endpoint(&differs, None);
    assert_eq!(added(&spec, "one").unwrap(), asks);
    assert_eq!(added(&spec, "chosen"), None);
    assert_eq!(added(&spec, "one").unwrap(), asks);
    // A session does as the first login, unless it asks anyway.
    let session = |options: &[&str]| {
        let mut session = Command::new("ssh");
        session.args(options).args(["--", "example", "syq"]);
        spec.connections.joining(&session).is_some()
    };
    assert!(session(&[]));
    assert!(!session(PERSISTENT_SSH_OPTIONS));
}

/// Each has settings of its own, such as the socket of its agent.
#[cfg(debug_assertions)]
#[test]
fn separate_logins_do_not_wait_for_each_others_configuration() {
    let temporary = crate::test_support::tempdir().unwrap();
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let released = temporary.path().join("released");
    let slow = format!(
        "case \"$*\" in *slow) while [ ! -e {} ]; do sleep 0.05; done ;; esac",
        shell_words::quote(released.to_str().unwrap())
    );
    let ssh = ssh_with_configuration(temporary.path(), &server, &slow);
    let connections = crate::ssh_connect::Connections::default();
    let offered = |remote: &str| {
        let mut login = Command::new(&ssh);
        login.args(["--", "example", remote]);
        let offered = connections.offer_separately(&login, &|| false);
        offered.is_some_and(|(_, offer)| offer.is_some())
    };
    std::thread::scope(|scope| {
        let first = scope.spawn(|| offered("slow"));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(offered("fast"));
        std::fs::write(&released, "").unwrap();
        assert!(first.join().unwrap());
    });
    connections.leave_to_ssh();
    assert!(!offered("fast"));
}

/// What an ssh's helper does with the offered socket.
#[cfg(debug_assertions)]
#[derive(Clone, Copy, PartialEq)]
enum Helper {
    Asks,
    AsksAndEnds,
    Fails,
}

/// Stands in for an ssh with such a helper, and tells whether it got a
/// connection and whether it had to be ended.
#[cfg(debug_assertions)]
fn serve_an_offer(server: &std::net::TcpListener, helper: Helper, cancelled: bool) -> (bool, bool) {
    let temporary = crate::test_support::tempdir().unwrap();
    let ssh = ssh_with_configuration(temporary.path(), server, "");
    let mut login = Command::new(&ssh);
    login.args(["--", "example", "syq --server"]);
    let connections = crate::ssh_connect::Connections::default();
    let (command, offer) = connections.offer(&login, &[], None, &|| false).unwrap();
    let offer = offer.unwrap();
    let fetch = command.get_args().nth(3).unwrap().to_str().unwrap();
    let socket = fetch.rsplit(' ').next().unwrap().to_owned();
    let (output, ssh_output) = std::os::unix::net::UnixStream::pair().unwrap();
    let ssh = std::thread::spawn(move || {
        let connections = (helper != Helper::Fails).then(|| {
            let syq = std::os::unix::net::UnixStream::connect(socket).unwrap();
            if helper == Helper::AsksAndEnds {
                return 0;
            }
            crate::descriptor_broker::receive_message(&syq, 1).map_or(0, |(_, found)| found.len())
        });
        drop(ssh_output);
        connections == Some(1)
    });
    if helper == Helper::AsksAndEnds {
        while !ssh.is_finished() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    let mut ended = false;
    let served = offer.serve(&output, &|| cancelled, || ended = true);
    assert_eq!(served.is_some(), !ended);
    (ssh.join().unwrap(), ended)
}

#[cfg(debug_assertions)]
#[test]
fn a_connection_is_made_only_for_an_ssh_that_asks_for_it() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    // A server counts connections that do not log in. The last one here is
    // for a copy that has ended.
    for (helper, cancelled) in [
        (Helper::Fails, false),
        (Helper::AsksAndEnds, false),
        (Helper::Asks, true),
    ] {
        assert_eq!(serve_an_offer(&server, helper, cancelled), (false, true));
        assert!(server.accept().is_err());
    }
    let served = serve_an_offer(&server, Helper::Asks, false);
    assert_eq!(served, (true, false));
    assert!(server.accept().is_ok());
}

/// How often such an ssh starts for one login: it asks for its connection if
/// `asks`, and has ended with `status` before syq could connect.
#[cfg(debug_assertions)]
fn starts(server: &std::net::TcpListener, asks: bool, status: i32, cancelled: bool) -> usize {
    let temporary = crate::test_support::tempdir().unwrap();
    let mut login = Command::new(ssh_with_configuration(temporary.path(), server, ""));
    login.args(["--", "example", "touch file"]);
    let connections = crate::ssh_connect::Connections::default();
    let offered = connections.offer(&login, &[], None, &|| false);
    let (mut starts, mut helper) = (0, None);
    let ssh: Result<_> = connections.start(offered, &mut login, &|| cancelled, |command| {
        starts += 1;
        let mut arguments = command
            .get_args()
            .map(|argument| argument.to_str().unwrap());
        let fetch = arguments.find(|argument| argument.contains(crate::ssh_connect::FLAG));
        if let Some(fetch) = fetch.filter(|_| asks) {
            let socket = fetch.rsplit(' ').next().unwrap();
            helper = Some(std::os::unix::net::UnixStream::connect(socket).unwrap());
        }
        let mut ssh = Command::new("sh")
            .args(["-c", &format!("exit {status}")])
            .stdout(Stdio::piped())
            .spawn_guarded()?;
        // It has ended once this is closed.
        std::io::copy(ssh.stdout.as_mut().unwrap(), &mut std::io::sink())?;
        std::thread::sleep(std::time::Duration::from_millis(50));
        Ok(ssh)
    });
    assert_eq!(ssh.unwrap().wait().unwrap().code(), Some(status));
    assert!(
        server.accept().is_err(),
        "a connection for an ssh that ended"
    );
    starts
}

/// It may have run its command, over a connection that was there already.
#[cfg(debug_assertions)]
#[test]
fn only_an_ssh_that_failed_without_a_connection_starts_again() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    for asks in [false, true] {
        assert_eq!(starts(&server, asks, 255, false), 2);
        assert_eq!(starts(&server, asks, 255, true), 1);
        assert_eq!(starts(&server, asks, 0, false), 1);
        assert_eq!(starts(&server, asks, 17, false), 1);
    }
}

#[test]
fn first_ssh_worker_retries_independently_after_mux_rejection() {
    let temporary = crate::test_support::tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let log = temporary.path().join("attempts");
    crate::test_support::write_executable(
            &script,
            format!(
                "#!/bin/sh\nfor arg do\n  if [ \"$arg\" = -S ]; then\n    echo shared >> {log}\n    exit 255\n  fi\ndone\necho independent >> {log}\nexit 127\n",
                log = shell_words::quote(log.to_str().unwrap()),
            ),
            0o700,
        );
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    spec.ssh_multiplexer = Some(std::sync::Arc::new(SshMultiplexer::new().unwrap()));
    let result = spec.connect_retried(
        false,
        true,
        ConnectionRole::SourceWorker {
            roots: Vec::new(),
            send_budget: None,
        },
        true,
        false,
        None,
    );
    assert!(result.is_err()); // The independent attempt reports a missing helper.
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "shared\nindependent\n"
    );
    // Another startup worker's per-call preference must not override a
    // rejection already observed by a peer sharing this control session.
    let peer = spec.clone();
    peer.set_ssh_multiplexing(true);
    assert_eq!(peer.ssh_connection(true, true), SshConnection::Independent);
    assert_eq!(peer.ssh_connection(true, false), SshConnection::Independent);
    assert_eq!(peer.ssh_connection(false, true), SshConnection::Control);
}

/// The server may allow one session for each login, and the last command's can
/// still be ending. An approved login is the only one there is.
#[test]
fn a_session_refused_on_an_approved_login_is_retried_while_that_is_there() {
    let temporary = crate::test_support::short_tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let log = temporary.path().join("attempts");
    crate::test_support::write_executable(
        &script,
        format!(
            "#!/bin/sh\necho attempt >> {log}\n[ \"$(wc -l < {log})\" -le 2 ] && exit 255\nexit 127\n",
            log = shell_words::quote(log.to_str().unwrap()),
        ),
        0o700,
    );
    let socket = temporary.path().join("login");
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    let attempts = |spec: &RemoteSpec, compress| {
        let _ = std::fs::remove_file(&log);
        let role = ConnectionRole::Control;
        let result = spec.connect_retried(compress, false, role, false, false, None);
        assert!(result.is_err());
        std::fs::read_to_string(&log).unwrap().lines().count()
    };
    // A login of the command's own is not tried again.
    assert_eq!(attempts(&spec, false), 1);
    spec.ssh_multiplexer = Some(std::sync::Arc::new(SshMultiplexer::approved(&socket, None)));
    assert_eq!(attempts(&spec, false), 1);
    let _login = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    // The third reaches a host without syq.
    assert_eq!(attempts(&spec, false), 3);
    // The session pool can have got the only session after it had none, so it is
    // asked before each further attempt.
    let pool = crate::session_pool::socket_path(&socket);
    let pool = std::os::unix::net::UnixListener::bind(pool).unwrap();
    let asked = std::thread::spawn(move || {
        for _ in 0..3 {
            drop(pool.accept().unwrap());
        }
    });
    spec.prime_pooled_control(true);
    assert_eq!(attempts(&spec, true), 3);
    asked.join().unwrap();
}

#[test]
fn a_receiver_with_full_session_slots_is_retried_on_the_fast_path() {
    let temporary = crate::test_support::tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let log = temporary.path().join("attempts");
    // The first two connections find the receiver's slots taken; the third
    // reaches a host without syq, which is not retried.
    crate::test_support::write_executable(
        &script,
        format!(
            "#!/bin/sh\necho attempt >> {log}\n[ \"$(wc -l < {log})\" -le 2 ] && exit {full}\nexit 127\n",
            log = shell_words::quote(log.to_str().unwrap()),
            full = crate::restricted::SESSIONS_FULL_EXIT,
        ),
        0o700,
    );
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    let worker = || ConnectionRole::SourceWorker {
        roots: Vec::new(),
        send_budget: None,
    };
    let refused = spec
        .connect_once(false, SshConnection::Independent, worker(), false, None)
        .err()
        .unwrap();
    assert!(crate::restricted::is_sessions_full(&refused), "{refused:#}");
    assert!(!is_non_retryable_connect_error(&refused), "{refused:#}");
    assert!(!helper_needs_install(&refused), "{refused:#}");
    let error = spec
        .connect_retried(false, true, worker(), false, false, None)
        .err()
        .unwrap();
    assert!(!crate::restricted::is_sessions_full(&error), "{error:#}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "attempt\nattempt\nattempt\n"
    );
}

/// A receiver of another syq build refuses with its own status, which the
/// client reports as that build refusal and does not retry.
#[test]
fn a_receiver_of_another_build_is_reported_as_that_and_not_retried() {
    let temporary = crate::test_support::tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let log = temporary.path().join("attempts");
    crate::test_support::write_executable(
        &script,
        format!(
            "#!/bin/sh\necho attempt >> {log}\nexit {other}\n",
            log = shell_words::quote(log.to_str().unwrap()),
            other = crate::restricted::OTHER_BUILD_EXIT,
        ),
        0o700,
    );
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    let worker = || ConnectionRole::SourceWorker {
        roots: Vec::new(),
        send_budget: None,
    };
    let error = spec
        .connect_retried(false, true, worker(), false, false, None)
        .err()
        .unwrap();
    assert!(crate::restricted::is_other_build(&error), "{error:#}");
    assert!(is_non_retryable_connect_error(&error), "{error:#}");
    assert!(!helper_needs_install(&error), "{error:#}");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "attempt\n");
}

#[test]
fn a_pool_appearing_after_priming_is_not_queried_during_connect() {
    use std::os::unix::net::UnixListener;
    let directory = crate::test_support::short_tempdir().unwrap();
    let scope = directory.path().join("scope");
    crate::persistence::initialize_scope(&scope).unwrap();
    let scope = crate::persistence::CheckedScope::check(&scope).unwrap();
    let multiplexer = SshMultiplexer::persistent(&scope, None, "example", None, None).unwrap();
    let socket = crate::session_pool::socket_path(&multiplexer.path);
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec!["ssh".into()];
    spec.ssh_multiplexer = Some(std::sync::Arc::new(multiplexer));

    // The pool is absent during the main-thread prime, then starts
    // before the parallel connect. The cloned spec must keep that miss.
    spec.prime_pooled_control(true);
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(spec.clone().take_pooled_control(true).is_none());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn persistent_reuse_uses_auto_master_and_never_shares_with_workers() {
    use std::os::unix::fs::PermissionsExt;
    let directory = crate::test_support::short_tempdir().unwrap();
    let base = directory.path().join("scope");
    crate::persistence::initialize_scope(&base).unwrap();
    let checked = crate::persistence::CheckedScope::check(&base).unwrap();
    // The socket name is stable per endpoint, and a dead leftover at the
    // path is cleared so a fresh master can bind.
    let probe = SshMultiplexer::persistent(&checked, Some("u"), "example", None, None).unwrap();
    std::fs::write(&probe.path, b"stale").unwrap();
    let multiplexer =
        SshMultiplexer::persistent(&checked, Some("u"), "example", None, None).unwrap();
    assert_eq!(probe.path, multiplexer.path);
    let alternate_port =
        SshMultiplexer::persistent(&checked, Some("u"), "example", Some(2222), None).unwrap();
    assert_ne!(multiplexer.path, alternate_port.path);
    assert!(!multiplexer.path.exists());
    assert_eq!(
        std::fs::metadata(&base).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let control_path = multiplexer.path.to_string_lossy().into_owned();
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: Some("u".into()),
        host: "example".into(),
        port: None,
        rsh: vec!["ssh".into()],
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: Some(std::sync::Arc::new(multiplexer)),
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let args = |connection| {
        spec.ssh_command(connection, false)
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    let control = args(SshConnection::Control);
    assert!(control.iter().any(|arg| arg == "ControlMaster=auto"));
    assert!(control
        .windows(2)
        .any(|pair| pair[0] == "-S" && pair[1] == control_path));
    assert!(control.iter().any(|arg| arg == "ControlPersist=300"));
    // If the server refuses a session, ssh makes a connection of its own.
    for login in [control, args(SshConnection::Worker)] {
        assert!(login.iter().any(|arg| arg == "ServerAliveInterval=15"));
    }
    // Worker data channels never ride a cross-run master, even when the
    // small-file path asks for in-run multiplexing.
    spec.set_ssh_multiplexing(true);
    let worker = args(spec.ssh_connection(true, false));
    assert!(worker.iter().any(|arg| arg == "ControlMaster=no"));
    assert!(worker.iter().any(|arg| arg == "ControlPath=none"));
    assert_eq!(spec.ssh_connection(true, true), SshConnection::Independent);
}

#[test]
fn approved_pool_attachment_preserves_the_master_and_never_creates_one() {
    let directory = crate::test_support::tempdir().unwrap();
    let control = directory.path().join("master");
    std::fs::write(&control, b"owned by the account keeper").unwrap();
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![
        "ssh".into(),
        "-F".into(),
        "/dev/null".into(),
        "-o".into(),
        "PubkeyAuthentication=no".into(),
        "-o".into(),
        "ProxyCommand=false".into(),
    ];
    spec.ssh_multiplexer = Some(std::sync::Arc::new(SshMultiplexer::approved(
        &control, None,
    )));
    let command = spec.ssh_command(SshConnection::Control, false);
    let args: Vec<_> = command.get_args().collect();
    assert!(args.iter().any(|arg| *arg == "ControlMaster=no"));
    assert!(!args
        .iter()
        .any(|arg| *arg == "ControlMaster=auto" || *arg == "ControlMaster=yes"));
    assert!(args.iter().any(|arg| *arg == "PubkeyAuthentication=no"));
    assert_eq!(
        std::fs::read(control).unwrap(),
        b"owned by the account keeper"
    );
    assert!(spec.pool_endpoint().ignore_ssh_config);
    assert!(!spec.ssh_multiplexer.as_ref().unwrap().automatic_receiving);
}

#[test]
fn verbose_ssh_is_limited_to_nonpersistent_unrestricted_helpers() {
    let mut spec = RemoteSpec::local_receiver(false);
    spec.rsh = vec!["ssh".into()];
    let verbose = |spec: &RemoteSpec, diagnostics| {
        spec.ssh_command(SshConnection::Control, diagnostics)
            .get_args()
            .any(|arg| arg == "-v")
    };
    assert!(verbose(&spec, true));
    assert!(!verbose(&spec, false)); // Bootstrap does not request verbosity.
    spec.restricted_grant = Some("test-authorization".into());
    assert!(!verbose(&spec, true));
    spec.restricted_grant = None;
    spec.ssh_multiplexer = Some(std::sync::Arc::new(SshMultiplexer {
        domain: None,
        directory: None,
        path: PathBuf::from("/tmp/syq-test-socket"),
        persistent: true,
        existing_only: false,
        approved_workers: None,
        idle_timeout: "300",
        automatic_receiving: false,
        session_pool: true,
        reuse_for_workers: AtomicBool::new(false),
        workers_rejected: AtomicBool::new(false),
        starting_master: AtomicBool::new(false),
        kept: None,
    }));
    assert!(!verbose(&spec, true));
    assert!(!spec
        .ssh_command(SshConnection::Independent, true)
        .get_args()
        .any(|arg| arg == "-v"));
}

/// A server may allow one session for each login. For a further session of
/// the same copy, ssh then logs in itself, but not for the first session on
/// another command's login, where syq does.
#[test]
fn only_a_session_on_another_commands_login_must_not_log_in() {
    let directory = crate::test_support::short_tempdir().unwrap();
    let kept = kept_login::KeptLogin::new(directory.path());
    let multiplexer = SshMultiplexer::private(directory.path(), Some(kept)).unwrap();
    let socket = multiplexer.path.clone();
    multiplexer
        .kept
        .as_ref()
        .unwrap()
        .take(Some("key".into()), &socket);
    let mut spec = RemoteSpec::new(None, "example".into(), None, vec!["ssh".into()]);
    spec.ssh_multiplexer = Some(std::sync::Arc::new(multiplexer));
    let has = |connection, option: &str| {
        spec.ssh_command(connection, false)
            .get_args()
            .any(|argument| argument == option)
    };
    assert!(has(SshConnection::Control, "ControlMaster=yes"));
    let _login = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    for (connection, strict) in [
        (SshConnection::Control, false),
        (SshConnection::Worker, false),
        (SshConnection::TakenControl, true),
        (SshConnection::Trial, true),
    ] {
        assert!(has(connection, "ControlMaster=no"), "{connection:?}");
        assert_eq!(
            has(connection, "ProxyCommand=false"),
            strict,
            "{connection:?}"
        );
    }
    assert!(socket.exists());
}

#[test]
fn only_the_files_of_i_and_f_are_named_from_the_root() {
    let words = |command: &str| shell_words::split(command).unwrap();
    let absolute = |options: &str, directory: &str| {
        shell_words::join(absolute_ssh_files(
            &words(options),
            std::path::Path::new(directory),
        ))
    };
    for (options, expected) in [
        ("-i key", "-i /d/key"),
        ("-ikey -p 22 -Fconfig", "-i/d/key -p 22 -F/d/config"),
        ("-4Ai ../key -F ./config", "-4Ai /d/../key -F /d/./config"),
        ("-l -i -i key", "-l -i -i /d/key"),
    ] {
        assert_eq!(absolute(options, "/d"), expected);
    }
    for unchanged in [
        "-i /key -i ~/key -i %d/key -i none -F none",
        "-o IdentityFile=key -oIdentityFile=key",
        "-o IdentityAgent=SSH_AUTH_SOCK -o SecurityKeyProvider=internal",
        "-I opensc-pkcs11.so -E log -A",
        "-i '' -F ''",
        "-i",
    ] {
        assert_eq!(words(&absolute(unchanged, "/d")), words(unchanged));
    }
    assert_eq!(absolute("-i key", "/a b"), "-i '/a b/key'");
    // ssh would expand the directory's name, but nothing for `-F`.
    assert_eq!(absolute("-i key", "/100%"), "-i key");
    assert_eq!(absolute("-F conf", "/100%"), "-F '/100%/conf'");
    assert_eq!(absolute("-F '~/conf'", "/d"), "-F '/d/~/conf'");
}

#[test]
fn persistent_control_path_is_one_byte_exact_openssh_argument() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let path = PathBuf::from(std::ffi::OsString::from_vec(
        b"/tmp/scope with space/%h/non-utf8-\xff/socket".to_vec(),
    ));
    let multiplexer = SshMultiplexer {
        domain: None,
        directory: None,
        path,
        persistent: true,
        existing_only: false,
        approved_workers: None,
        idle_timeout: "300",
        automatic_receiving: false,
        session_pool: true,
        reuse_for_workers: AtomicBool::new(false),
        workers_rejected: AtomicBool::new(false),
        starting_master: AtomicBool::new(false),
        kept: None,
    };
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "example".into(),
        port: None,
        rsh: vec!["ssh".into()],
        syq_path: None,
        bootstrap_helper: false,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: Some(std::sync::Arc::new(multiplexer)),
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };

    let command = spec.ssh_command(SshConnection::Control, false);
    let args: Vec<_> = command.get_args().collect();
    let control_index = args
        .iter()
        .position(|arg| *arg == OsStr::new("-S"))
        .unwrap();
    assert_eq!(
        args[control_index + 1].as_bytes(),
        b"/tmp/scope with space/%%h/non-utf8-\xff/socket"
    );
}

#[test]
fn probe_reachable_probes_each_socket_address_once() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let via_localhost = ("localhost", port)
        .to_socket_addrs()
        .map(|mut it| it.any(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST))
        .unwrap_or(false);
    listener.set_nonblocking(true).unwrap();
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let acceptor = std::thread::spawn(move || {
        let mut accepted = 0;
        loop {
            match listener.accept() {
                Ok((_, peer)) => {
                    accepted += 1;
                    let _ = accepted_tx.send(peer);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    match stop_rx.recv_timeout(std::time::Duration::from_millis(1)) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        _ => break,
                    }
                }
                Err(error) => panic!("accept probe: {error}"),
            }
        }
        accepted
    });
    let candidate = |address: &str| TcpCandidate {
        address: address.to_string(),
        // Equal known speeds make every candidate relevant, so probing waits
        // for them all instead of returning after the first reachable one.
        speed_mbps: 1,
        source: DataAddressSource::RemoteInterface,
        reachable: None,
        selected: false,
        same_as_ssh_target: false,
    };
    let mut candidates = vec![
        candidate("127.0.0.1"),
        candidate("localhost"),
        candidate("127.0.0.1"),
    ];
    let probed = probe_reachable(&mut candidates, port, TCP_PROBE_CEILING);
    // Queue a marker after the probes, then wait until the acceptor reaches
    // it. Stopping after the first acceptance could miss a duplicate probe
    // whose completed connection was not yet ready to accept.
    let drained = (|| -> anyhow::Result<()> {
        let marker = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            std::time::Duration::from_secs(60),
        )?;
        let marker_peer = marker.local_addr()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            anyhow::ensure!(!remaining.is_zero(), "marker connection was not accepted");
            match accepted_rx.recv_timeout(remaining.min(std::time::Duration::from_secs(1))) {
                Ok(peer) if peer == marker_peer => return Ok(()),
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    eprintln!("waiting for probe acceptor to reach marker {marker_peer}");
                }
                Err(error) => return Err(error.into()),
            }
        }
    })();
    drop(stop_tx);
    let accepted = acceptor.join().unwrap();
    probed.unwrap();
    drained.unwrap();
    assert_eq!(candidates[0].reachable, Some(true));
    assert_eq!(candidates[2].reachable, Some(true));
    assert_eq!(candidates[1].reachable, Some(via_localhost));
    assert_eq!(accepted, 2);
}

/// Replay socket-probe completions in a fixed order without depending on the
/// host firewall or scheduler to produce a slow/unreachable address.
fn replay_probe_results(
    speeds: &[u32],
    owners: &[&[usize]],
    results: &[(usize, bool)],
) -> Vec<Option<bool>> {
    let results = results.iter().map(|&(target, accepted)| match accepted {
        true => Found::Tcp(target, ProbeAnswer::Accepted),
        false => Found::Tcp(target, ProbeAnswer::Failed),
    });
    replay_with_silent(speeds, owners, &vec![false; owners.len()], results)
}

/// The same with those that were `silent` before, and any other results.
fn replay_with_silent(
    speeds: &[u32],
    owners: &[&[usize]],
    silent: &[bool],
    results: impl IntoIterator<Item = Found>,
) -> Vec<Option<bool>> {
    let mut candidates: Vec<_> = speeds
        .iter()
        .map(|&speed_mbps| TcpCandidate {
            address: "fixture".into(),
            speed_mbps,
            source: DataAddressSource::RemoteInterface,
            reachable: None,
            selected: false,
            same_as_ssh_target: false,
        })
        .collect();
    let mut remaining = vec![0; candidates.len()];
    let targets: Vec<_> = owners
        .iter()
        .map(|indices| {
            for &i in *indices {
                remaining[i] += 1;
            }
            ("127.0.0.1:1".parse().unwrap(), indices.to_vec())
        })
        .collect();
    let (tx, rx) = std::sync::mpsc::channel();
    results.into_iter().for_each(|it| tx.send(it).unwrap());
    drop(tx);
    collect_probe_results(
        &mut candidates,
        &targets,
        remaining,
        silent,
        rx,
        std::time::Instant::now() + std::time::Duration::from_secs(1),
    );
    candidates.iter().map(|c| c.reachable).collect()
}

/// It may answer only after the copy has gone on.
#[cfg(target_os = "linux")]
#[test]
fn an_address_that_answers_again_is_waited_for_again() {
    let cache = crate::test_support::tempdir().unwrap();
    let look_up = || Memory::for_test(cache.path(), "box");
    let (silent, address, _queued) = silent_listener();
    let (late, port) = (address.ip(), address.port());
    let other = std::net::IpAddr::from([127, 0, 0, 2]);
    let _listener = std::net::TcpListener::bind((other, port)).unwrap();
    look_up().note_answers(&[other], &[late]);
    let candidate = |address: std::net::IpAddr| TcpCandidate {
        address: address.to_string(),
        ..local_candidate()
    };
    let candidates = vec![candidate(late), candidate(other)];
    let wait = std::time::Duration::from_secs(20);
    let probed = probe_candidates(candidates, port, wait, true, None, &look_up()).unwrap();
    let reachable = probed.candidates.iter().map(|it| it.reachable);
    assert_eq!(reachable.collect::<Vec<_>>(), [None, Some(true)]);
    assert_eq!(probed.unanswered_after, None);
    assert!(look_up().is_silent(late));
    // Now it takes connections. The system asks again after a second.
    let _taken = silent.accept().unwrap();
    let deadline = std::time::Instant::now() + 3 * wait;
    while look_up().is_silent(late) {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn silent_addresses_are_waited_for_until_another_one_answers() {
    let accepted = |target| Found::Tcp(target, ProbeAnswer::Accepted);
    let refused = |target| Found::Tcp(target, ProbeAnswer::Failed);
    let (yes, no) = (Some(true), Some(false));
    let (first, none) = ([true, false, false], [false; 3]);
    let (unknown, known, private) = ([0, 0, 0], [1000, 1000, 0], [1000, 0, 0]);
    let owners: [&[usize]; 3] = [&[0], &[1], &[2]];
    // The first two are of one name.
    let name: [&[usize]; 3] = [&[0], &[0], &[1]];
    // What comes after the last one that matters is not read any more.
    for (owners, speeds, silent, results, reachable) in [
        (
            owners,
            &unknown[..],
            first,
            vec![accepted(1), accepted(0)],
            vec![None, yes, None],
        ),
        (
            owners,
            &unknown,
            none,
            vec![accepted(1), accepted(0)],
            vec![yes, yes, None],
        ),
        (
            owners,
            &unknown,
            first,
            vec![refused(1), refused(2), accepted(0)],
            vec![yes, no, no],
        ),
        // One that is quicker than the others still counts.
        (
            owners,
            &unknown,
            first,
            vec![accepted(0), accepted(1)],
            vec![yes, None, None],
        ),
        (
            owners,
            &known,
            first,
            vec![accepted(1), accepted(0)],
            vec![None, yes, None],
        ),
        (
            owners,
            &known,
            none,
            vec![accepted(1), accepted(0)],
            vec![yes, yes, None],
        ),
        // Only the server knows how fast its links are.
        (
            owners,
            &private,
            first,
            vec![accepted(1), accepted(0)],
            vec![None, yes, None],
        ),
        (
            owners,
            &private,
            none,
            vec![accepted(1), accepted(0)],
            vec![yes, yes, None],
        ),
        (
            owners,
            &private,
            none,
            vec![refused(0), accepted(1), accepted(2)],
            vec![no, yes, None],
        ),
        // One of its addresses is left.
        (
            name,
            &[0, 0],
            first,
            vec![accepted(2), refused(1), accepted(0)],
            vec![None, yes],
        ),
        (
            name,
            &[0, 0],
            first,
            vec![accepted(2), accepted(1), accepted(0)],
            vec![yes, yes],
        ),
        // UDP gets through before TCP does, or later.
        (
            owners,
            &unknown,
            none,
            vec![Found::Udp, accepted(0)],
            vec![None, None, None],
        ),
        (
            owners,
            &unknown,
            none,
            vec![accepted(1), Found::Udp, accepted(0)],
            vec![yes, yes, None],
        ),
    ] {
        let case = format!("{owners:?} {speeds:?} {silent:?} {results:?}");
        let found = replay_with_silent(speeds, &owners, &silent, results);
        assert_eq!(found, reachable, "{case}");
    }
}

#[test]
fn unknown_speed_probe_stops_after_priority_route_is_settled() {
    assert_eq!(
        replay_probe_results(&[0, 0], &[&[0], &[1]], &[(0, true), (1, false)]),
        [Some(true), None],
    );
    // A higher-priority refusal permits the next reachable address to win.
    assert_eq!(
        replay_probe_results(
            &[0, 0, 0],
            &[&[0], &[1], &[2]],
            &[(1, true), (0, false), (2, false)],
        ),
        [Some(false), Some(true), None],
    );
    // Failed name resolution must not hold up the next usable address.
    assert_eq!(
        replay_probe_results(&[0, 0, 0], &[&[1], &[2]], &[(0, true), (1, false)]),
        [Some(false), Some(true), None],
    );
}

#[test]
fn unknown_speed_probe_waits_for_higher_priority_dual_stack_candidate() {
    // The lower-priority address succeeds before the preferred candidate's
    // second family. Its first family's failure is not a complete refusal.
    assert_eq!(
        replay_probe_results(
            &[0, 0, 0],
            &[&[0], &[0], &[1], &[2]],
            &[(0, false), (2, true), (1, true), (3, false)],
        ),
        [Some(true), Some(true), None],
    );
}

#[test]
fn known_speed_probe_keeps_waiting_for_multipath_candidates() {
    for speeds in [[0, 10000], [1000, 10000], [10000, 10000]] {
        assert_eq!(
            replay_probe_results(&speeds, &[&[0], &[1]], &[(0, true), (1, true)]),
            [Some(true), Some(true)],
        );
    }
}

#[test]
fn known_speed_probe_skips_only_ineligible_candidates() {
    // An unresolved higher-priority unknown-speed address cannot displace a
    // reachable known-speed path. Nor can an interface below half its speed.
    assert_eq!(
        replay_probe_results(
            &[0, 1000, 100],
            &[&[0], &[1], &[2]],
            &[(1, true), (0, true), (2, true)],
        ),
        [None, Some(true), None],
    );
    // The threshold moves only after the faster path actually connects.
    assert_eq!(
        replay_probe_results(
            &[1000, 10000, 500],
            &[&[0], &[1], &[2]],
            &[(0, true), (1, true), (2, true)],
        ),
        [Some(true), Some(true), None],
    );
    // A failed faster candidate must not hide a usable slower one.
    assert_eq!(
        replay_probe_results(&[10000, 1000], &[&[0], &[1]], &[(0, false), (1, true)]),
        [Some(false), Some(true)],
    );
}

#[test]
fn known_speed_probe_preserves_half_speed_boundary_without_overflow() {
    for (fast, slow, should_wait) in [
        (1000, 500, true),
        (1001, 500, false),
        (u32::MAX, u32::MAX / 2, false),
        (u32::MAX, u32::MAX / 2 + 1, true),
    ] {
        assert_eq!(
            replay_probe_results(&[fast, slow], &[&[0], &[1]], &[(0, true), (1, true)]),
            [Some(true), should_wait.then_some(true)],
        );
    }
}

#[test]
fn unsuccessful_probe_finishes_every_candidate_before_fallback() {
    assert_eq!(
        replay_probe_results(&[0, 0], &[&[0], &[1]], &[(1, false), (0, false)]),
        [Some(false), Some(false)],
    );
}

#[test]
fn overlay_addresses_are_recognized_in_both_families() {
    assert!(is_overlay_address("100.101.102.103"));
    assert!(is_overlay_address("fd7a:115c:a1e0::1234"));
    assert!(!is_overlay_address("100.1.2.3"));
    assert!(!is_overlay_address("fdaa:0:1:a7b::2"));
    assert!(!is_overlay_address("192.168.1.2"));
    assert!(!is_overlay_address("gpu01.example.net"));
}

fn preamble() -> Vec<u8> {
    let mut preamble = Vec::new();
    let mut writer = FrameWriter::new(&mut preamble, false);
    writer.write_preamble().unwrap();
    drop(writer);
    preamble
}

/// Each write of a connection can take a packet of its own.
#[test]
fn held_requests_go_together_once_one_is_waited_for() {
    /// Answers all requests of a write.
    struct Peer {
        writes: std::sync::Arc<AtomicUsize>,
        replies: std::sync::mpsc::Sender<Vec<u8>>,
    }
    impl Write for Peer {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            let requests = [&preamble(), data].concat();
            let mut requests = FrameReader::new(&requests[..]);
            let mut replies = Vec::new();
            while requests.read_msg::<Request>().is_ok() {
                FrameWriter::with_preamble_written(&mut replies, false).write_msg(&Response::Ok)?;
            }
            self.replies.send(replies).unwrap();
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let held = std::time::Duration::from_secs(1);
    let copy = std::sync::Arc::new(crate::sched::Sched::new(64, 128));
    for paces in [false, true] {
        let (replies, input) = std::sync::mpsc::channel();
        let mut hello = Vec::new();
        let mut writer = FrameWriter::new(&mut hello, false);
        writer.write_msg(&hello_ok()).unwrap();
        drop(writer);
        replies.send(hello).unwrap();
        let written = std::sync::Arc::new(AtomicUsize::new(0));
        let writes = || written.load(Ordering::SeqCst);
        // The replies end with it.
        let peer = Peer {
            writes: written.clone(),
            replies,
        };
        let mut conn = connection_replaying(&[]);
        let (rx, reader) = spawn_reader(Box::new(Received(input, Default::default())), 4);
        rx.recv().unwrap().unwrap();
        (conn.rx, conn.reader) = (Some(rx), Some(reader));
        conn.w = FrameWriter::with_preamble_written(Box::new(peer), false);
        conn.dead = false;
        conn.hold_requests();
        conn.send_timing_ok(Request::ReceiverUser, "timed").unwrap();
        let pending = conn.send_pending(Request::ReceiverUser).unwrap();
        std::thread::sleep(held);
        // There can be no reply yet.
        assert_eq!((conn.timed_round_trip(), writes()), (None, 0));
        assert_eq!(conn.released(), None);
        if paces {
            let budget = std::sync::Arc::new(crate::bwlimit::transport::Budget::new(1 << 30));
            conn.pace_outgoing(budget, std::sync::Arc::downgrade(&copy))
                .unwrap();
            assert_eq!(writes(), 1);
        }
        conn.take_reply(pending).unwrap();
        assert_eq!(writes(), 1);
        assert!(conn.released().is_some());
        // Only from when they went out.
        let round_trip = conn.timed_round_trip().unwrap();
        assert!(round_trip < held, "{paces}: {round_trip:?}");
        // Others go at once again.
        if !paces {
            conn.send(Request::ReceiverUser).unwrap();
            assert_eq!(writes(), 2);
            conn.recv().unwrap();
        }
    }
}

/// What comes through a channel.
struct Received(std::sync::mpsc::Receiver<Vec<u8>>, std::io::Cursor<Vec<u8>>);

impl Read for Received {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.1.position() == self.1.get_ref().len() as u64 {
            match self.0.recv() {
                Ok(more) => self.1 = std::io::Cursor::new(more),
                Err(_) => return Ok(0),
            }
        }
        self.1.read(out)
    }
}

/// A connection whose peer sends these replies and is gone, whatever it is
/// asked.
pub(crate) fn connection_replaying(responses: &[Response]) -> RemoteConn {
    let mut bytes = Vec::new();
    let mut writer = FrameWriter::new(&mut bytes, false);
    writer.write_msg(&hello_ok()).unwrap();
    for response in responses {
        writer.write_msg(response).unwrap();
    }
    drop(writer);
    let (rx, reader) = spawn_reader(Box::new(std::io::Cursor::new(bytes)), 4);
    let conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(std::io::sink()), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "hostile vector reply".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: None,
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    receive_hello(conn, false).unwrap()
}

#[test]
fn data_connections_ask_for_signs_of_life() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    set_up_data_connection(&stream).unwrap();
    assert!(stream.nodelay().unwrap());
    let socket = socket2::SockRef::from(&stream);
    assert!(socket.keepalive().unwrap());
    let (first, then) = (
        socket.tcp_keepalive_time().unwrap(),
        socket.tcp_keepalive_interval().unwrap(),
    );
    assert_eq!(
        (first, then),
        (QUIET_FOR, std::time::Duration::from_secs(7))
    );
    // The system gives up after a quarter of an hour.
    let gives_up = first + then * socket.tcp_keepalive_retries().unwrap();
    let quarter = std::time::Duration::from_secs(15 * 60);
    assert!(
        gives_up >= quarter && gives_up < quarter + then,
        "{gives_up:?}"
    );
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let mut seconds: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&seconds) as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                tcp_socket::TCP_RXT_MINIMUM_TIMEOUT,
                &mut seconds as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!((result, seconds), (0, 300));
    }
}

#[test]
fn a_connection_names_those_that_were_given_up_before_its_next_request() {
    let shared = Default::default();
    let connect = |number| {
        let mut conn = connection_replaying(&[]);
        conn.given_up = given_up::Membership::new(&shared);
        conn.given_up.set_number(number);
        let (sent, output) = std::io::pipe().unwrap();
        conn.w = FrameWriter::new(Box::new(output), false);
        (conn, FrameReader::new(sent))
    };
    let named_before_next = |conn: &mut RemoteConn, sent: &mut FrameReader<_>| {
        conn.send(Request::TransportStats).unwrap();
        let mut named = Vec::new();
        loop {
            match sent.read_msg::<Request>().unwrap() {
                Request::GaveUp(numbers) => named.push(numbers),
                Request::TransportStats => return named,
                other => panic!("{other:?}"),
            }
        }
    };
    let (mut control, mut from_control) = connect(None);
    let (mut lost, _) = connect(Some(5));
    let (mut other, mut from_other) = connect(Some(6));
    assert!(named_before_next(&mut other, &mut from_other).is_empty());
    lost.lost(&anyhow!("no route"));
    assert_eq!(named_before_next(&mut other, &mut from_other), [[5]]);
    assert!(named_before_next(&mut other, &mut from_other).is_empty());
    assert_eq!(named_before_next(&mut control, &mut from_control), [[5]]);

    // A worker needs both of its connections. One that it closes itself has
    // left nothing undone.
    let mut source = connection_replaying(&[]);
    source.set_partner(other.replaced());
    source.end_early();
    assert!(named_before_next(&mut control, &mut from_control).is_empty());
    source.lost(&anyhow!("no route"));
    source.lost(&anyhow!("no route"));
    assert_eq!(named_before_next(&mut control, &mut from_control), [[6]]);
    // The copy ends with its control, so nobody takes over from that.
    assert!(control.replaced().is_none());
}

/// Scans of named sources of this machine come from what was looked up when
/// they were queued, unless they are scanned in another way.
#[test]
fn queued_named_sources_are_scanned_as_they_were_found() {
    let temporary = crate::test_support::tempdir().unwrap();
    let paths = ["directory", "file", "other"].map(|name| temporary.path().join(name));
    std::fs::create_dir(&paths[0]).unwrap();
    for path in [&paths[0].join("in"), &paths[1], &paths[2]] {
        std::fs::write(path, b"1").unwrap();
    }
    let mut conn = LocalConn::new(&ConnectionRole::Control, Default::default());
    let paths = [&*paths[0], &*paths[1], &*paths[2]];
    let request = crate::test_support::register_source_roots(&paths, 0);
    let Response::SourceRootsRegistered(roots) = conn.call(request).unwrap() else {
        panic!("the sources were not registered");
    };
    let sources: Vec<_> = roots.into_iter().map(|root| root.selection).collect();
    let scan = |conn: &mut LocalConn, source: &RegisteredPath, ignore: &[String]| {
        let mut found = Vec::new();
        let mut sink = |batch: Vec<Entry>| {
            found.extend(batch.into_iter().map(|entry| (entry.path, entry.size)));
            Ok(())
        };
        let scanned = conn.scan(
            b"",
            Some(source),
            false,
            ignore,
            false,
            &mut sink,
            &mut |_| Ok(()),
            &mut |warning| panic!("{warning}"),
        );
        scanned.unwrap();
        found
    };
    let named = |source: &RegisteredPath| (Vec::new(), Some(source.clone()));
    let queued = || sources.iter().map(named).collect::<Vec<_>>();
    conn.queue_scans(queued(), (&[], false)).unwrap();
    std::fs::write(paths[1], b"changed").unwrap();
    assert_eq!(scan(&mut conn, &sources[0], &[])[1], (b"in".to_vec(), 1));
    assert_eq!(scan(&mut conn, &sources[1], &[]), [(Vec::new(), 1)]);
    // It has been taken, so another scan finds what is there now.
    assert_eq!(scan(&mut conn, &sources[1], &[]), [(Vec::new(), 7)]);
    // Other patterns, and a source that is not next, take a scan of their own.
    // The queued ones stay.
    conn.queue_scans(vec![named(&sources[1])], (&[], false))
        .unwrap();
    std::fs::write(paths[1], b"again").unwrap();
    assert_eq!(
        scan(&mut conn, &sources[1], &["x".into()]),
        [(Vec::new(), 5)]
    );
    assert_eq!(scan(&mut conn, &sources[2], &[]), [(Vec::new(), 1)]);
    assert_eq!(scan(&mut conn, &sources[1], &[]), [(Vec::new(), 7)]);
    // A scan that failed leaves nothing to the next.
    conn.queue_scans(queued(), (&[], false)).unwrap();
    let failed = conn.scan(
        b"",
        Some(&sources[0]),
        false,
        &[],
        false,
        &mut |_| anyhow::bail!("full"),
        &mut |_| Ok(()),
        &mut |warning| panic!("{warning}"),
    );
    assert!(failed.is_err() && conn.named.is_none());
    assert_eq!(scan(&mut conn, &sources[1], &[]), [(Vec::new(), 5)]);
}

/// The scan sent along with a registration is the next one of that source.
#[test]
fn a_registered_scan_is_taken_by_the_next_scan_of_its_source() {
    let temporary = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(temporary.path()).unwrap())
        .unwrap();
    let source = RegisteredPath::new(ticket.root_id(), b"source".to_vec()).unwrap();
    let other = RegisteredPath::new(ticket.root_id(), b"other".to_vec()).unwrap();
    for (registered, scanned, follow_root, expected) in [
        (true, &source, true, true),
        (true, &other, true, false),
        (true, &source, false, false),
        // It belongs to no source until the registration has succeeded.
        (false, &source, true, false),
    ] {
        let mut conn = connection_replaying(&[
            Response::Ok,
            Response::ScanBatch(vec![entry(b"")]),
            Response::ScanDone,
        ]);
        let sent = conn.requests_sent().unwrap();
        let registration = conn.send_pending(Request::TransportStats).unwrap();
        conn.scan_registered(
            vec![(b"root".to_vec(), Default::default())],
            true,
            &[],
            None,
        )
        .unwrap();
        // Its reply comes first, and the scan waits behind it.
        assert!(matches!(conn.take_reply(registration), Ok(Response::Ok)));
        if registered {
            conn.registered_scans_are_of(vec![source.clone()]);
        }
        assert!(conn.send(Request::TransportStats).is_err());
        let result = conn.scan(
            b"root",
            Some(scanned),
            follow_root,
            &[],
            false,
            &mut |_| Ok(()),
            &mut |_| Ok(()),
            &mut |warning| panic!("{warning}"),
        );
        assert_eq!(result.is_ok(), expected);
        assert_eq!(conn.requests_sent(), Some(sent + 2));
    }
}

/// The contents that come with a listing are kept if they were asked for and
/// are no more than that.
#[test]
fn a_listing_brings_only_the_contents_that_were_asked_for() {
    let temporary = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(temporary.path()).unwrap())
        .unwrap();
    let source = RegisteredPath::new(ticket.root_id(), b"source".to_vec()).unwrap();
    let mut with_attributes = entry(b"file");
    with_attributes.inode_metadata = Some(Box::new(crate::inode_metadata::InodeMetadata {
        xattrs: Some(crate::inode_metadata::ExtendedAttributes {
            privileged: false,
            values: vec![(b"user.x".to_vec(), vec![b'x'; 100])],
        }),
        ..Default::default()
    }));
    let contents = |path: &[u8], bytes: usize, source: Option<Entry>| {
        let block = crate::proto::SmallBlock {
            source,
            data: vec![1; bytes],
            hash: [0; 32],
        };
        Response::ScanContents(vec![(0, path.to_vec(), block)])
    };
    let listing = || Response::ScanBatch(vec![entry(b"")]);
    for (asked, replies, kept) in [
        (Some(20), vec![contents(b"file", 20, None), listing()], true),
        (
            Some(20),
            vec![contents(b"file", 21, None), listing()],
            false,
        ),
        (
            Some(20),
            vec![contents(b"file", 20, Some(with_attributes)), listing()],
            false,
        ),
        (
            Some(20),
            vec![contents(b"../file", 20, None), listing()],
            false,
        ),
        (
            Some(20),
            vec![listing(), contents(b"file", 20, None)],
            false,
        ),
        (
            Some(20),
            vec![contents(b"a", 5, None), contents(b"b", 5, None), listing()],
            false,
        ),
        (None, vec![contents(b"file", 20, None), listing()], false),
    ] {
        let described = format!("{asked:?} {replies:?}");
        let mut conn = connection_replaying(&[replies, vec![Response::ScanDone]].concat());
        let store = ListedContents::default();
        let asked = asked.map(|bytes| {
            let wanted = crate::proto::ContentsAhead {
                bytes,
                after_pause: 0,
                since: None,
                largest: u64::MAX,
                only_sources: false,
                one_link: false,
            };
            (wanted, store.clone())
        });
        conn.scan_registered(
            vec![(b"root".to_vec(), Default::default())],
            true,
            &[],
            asked,
        )
        .unwrap();
        conn.registered_scans_are_of(vec![source.clone()]);
        let result = conn.scan(
            b"root",
            Some(&source),
            true,
            &[],
            false,
            &mut |_| Ok(()),
            &mut |_| Ok(()),
            &mut |warning| panic!("{warning}"),
        );
        assert_eq!(result.is_ok(), kept, "{described}");
        if kept {
            assert_eq!(
                store.lock().unwrap()[&source.join(b"file").unwrap()].data,
                [1; 20]
            );
        }
    }
}

/// The first reply to the scan can be awaited before it is taken.
#[test]
fn the_answer_of_a_registered_scan_is_awaited_only_once() {
    let temporary = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(temporary.path()).unwrap())
        .unwrap();
    let source = RegisteredPath::new(ticket.root_id(), b"source".to_vec()).unwrap();
    for refused in [false, true] {
        let mut conn = connection_replaying(&match refused {
            false => vec![Response::ScanBatch(vec![entry(b"")]), Response::ScanDone],
            true => vec![Response::Err("replaced".into())],
        });
        // There is none to wait for yet.
        conn.await_registered_scan().unwrap();
        conn.scan_registered(
            vec![(b"root".to_vec(), Default::default())],
            false,
            &[],
            None,
        )
        .unwrap();
        conn.registered_scans_are_of(vec![source.clone()]);
        let awaited = conn.await_registered_scan();
        assert_eq!(awaited.is_err(), refused);
        if refused {
            assert!(awaited.unwrap_err().to_string().contains("replaced"));
            continue;
        }
        conn.await_registered_scan().unwrap();
        let mut entries = 0;
        let mut sink = |batch: Vec<Entry>| {
            entries += batch.len();
            Ok(())
        };
        conn.scan(
            b"root",
            Some(&source),
            false,
            &[],
            false,
            &mut sink,
            &mut |_| Ok(()),
            &mut |warning| panic!("{warning}"),
        )
        .unwrap();
        assert_eq!(entries, 1);
    }
}

/// Those of several sources come before the listing of the last one, each with the
/// source that it belongs to.
#[test]
fn contents_of_several_sources_come_with_the_last_listing() {
    let temporary = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(temporary.path()).unwrap())
        .unwrap();
    let source = |name: &[u8]| RegisteredPath::new(ticket.root_id(), name.to_vec()).unwrap();
    let sources = [source(b"first"), source(b"second")];
    let contents = |indexes: &[u32]| {
        let file = |&index: &u32| {
            let block = crate::proto::SmallBlock {
                source: None,
                data: vec![index as u8; 5],
                hash: [0; 32],
            };
            (index, b"same name".to_vec(), block)
        };
        Response::ScanContents(indexes.iter().map(file).collect())
    };
    let listing = || Response::ScanBatch(vec![entry(b"")]);
    let done = || Response::ScanDone;
    for (replies, scans) in [
        (
            vec![listing(), done(), contents(&[0, 1]), listing(), done()],
            2,
        ),
        (
            vec![contents(&[0]), listing(), done(), listing(), done()],
            0,
        ),
        (
            vec![listing(), done(), contents(&[2]), listing(), done()],
            1,
        ),
        (
            vec![listing(), done(), contents(&[0, 1, 1]), listing(), done()],
            1,
        ),
    ] {
        let described = format!("{replies:?}");
        let mut conn = connection_replaying(&replies);
        let store = ListedContents::default();
        let wanted = crate::proto::ContentsAhead {
            bytes: 10,
            after_pause: 0,
            since: None,
            largest: u64::MAX,
            only_sources: false,
            one_link: false,
        };
        let roots = [b"first" as &[u8], b"second"].map(|root| (root.to_vec(), Default::default()));
        conn.scan_registered(roots.to_vec(), false, &[], Some((wanted, store.clone())))
            .unwrap();
        conn.registered_scans_are_of(sources.to_vec());
        let scanned = sources.iter().take_while(|source| {
            conn.scan(
                source.relative(),
                Some(source),
                false,
                &[],
                false,
                &mut |_| Ok(()),
                &mut |_| Ok(()),
                &mut |warning| panic!("{warning}"),
            )
            .is_ok()
        });
        assert_eq!(scanned.count(), scans, "{described}");
        let store = store.lock().unwrap();
        for (index, source) in sources.iter().enumerate().filter(|_| scans == 2) {
            let kept = &store[&source.join(b"same name").unwrap()];
            assert_eq!(kept.data, [index as u8; 5]);
        }
        assert_eq!(store.len(), if scans == 2 { 2 } else { 0 }, "{described}");
    }
}

#[test]
fn queued_scans_keep_stream_validation_and_registered_roots_separate() {
    let temporary = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(temporary.path()).unwrap())
        .unwrap();
    let first = RegisteredPath::new(ticket.root_id(), b"first".to_vec()).unwrap();
    let second = RegisteredPath::new(ticket.root_id(), b"second".to_vec()).unwrap();
    let mut responses = vec![Response::ScanBatch(vec![entry(b"")])];
    for _ in 0..10 {
        responses.push(Response::ScanBatch(vec![entry(b"nested")]));
    }
    responses.extend([
        Response::ScanDone,
        Response::ScanBatch(vec![entry(b"missing-root")]),
        Response::ScanDone,
    ]);
    let mut conn = connection_replaying(&responses);
    let sent = conn.requests_sent().unwrap();
    let roots = vec![
        (b"one".to_vec(), Some(first.clone())),
        (b"two".to_vec(), Some(second.clone())),
    ];
    conn.queue_scans(roots, (&[], false)).unwrap();
    assert_eq!(conn.requests_sent(), Some(sent + 1));
    let mut scan = |root: &[u8], source: &RegisteredPath| {
        let mut entries = 0;
        conn.scan(
            root,
            Some(source),
            false,
            &[],
            false,
            &mut |batch| {
                entries += batch.len();
                Ok(())
            },
            &mut |_| Ok(()),
            &mut |_| {},
        )
        .map(|_| entries)
    };
    assert!(scan(b"one", &second)
        .unwrap_err()
        .to_string()
        .contains("queued selection"));
    assert_eq!(scan(b"one", &first).unwrap(), 11);
    let error = scan(b"two", &second).unwrap_err();
    assert!(
        error.to_string().contains("unsafe remote scan"),
        "{error:#}"
    );
    assert_eq!(conn.requests_sent(), Some(sent + 1));
}

#[test]
fn fragmented_metadata_replies_preserve_counts_and_errors() {
    let request = || Request::StatMany {
        paths: vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()],
        sources: None,
        follow: false,
    };
    let mut conn = connection_replaying(&[
        Response::StatsMore(vec![None]),
        Response::StatsMore(vec![None]),
        Response::Stats(vec![None]),
    ]);
    assert!(
        matches!(conn.call(request()).unwrap(), Response::Stats(entries) if entries.len() == 3)
    );
    // What could not be looked at is told with the last part, and counts in all of them.
    let unread = |entries| Response::stats(entries, vec![(1, "why".into())]);
    let parts = [Response::StatsMore(vec![None; 2]), unread(vec![None])];
    let mut conn = connection_replaying(&parts);
    assert!(
        matches!(conn.call(request()).unwrap(), Response::StatsUnread { entries, unread }
            if entries.len() == 3 && unread[0].0 == 1)
    );
    for replies in [
        vec![unread(vec![None; 2])],
        vec![Response::StatsMore(vec![None]), unread(vec![None; 3])],
        vec![Response::StatsMore(vec![])],
        vec![Response::StatsMore(vec![None; 3])],
        vec![
            Response::StatsMore(vec![None]),
            Response::Stats(vec![None; 3]),
        ],
        vec![Response::StatsMore(vec![None]), Response::Stats(vec![])],
        vec![Response::StatsMore(vec![None]), Response::Ok],
        vec![Response::StatsMore(vec![None])],
    ] {
        assert!(connection_replaying(&replies).call(request()).is_err());
    }
    let mut conn = connection_replaying(&[
        Response::StatsMore(vec![None]),
        Response::Err("read ACL failed".into()),
    ]);
    assert!(
        matches!(conn.call(request()).unwrap(), Response::Err(error) if error == "read ACL failed")
    );
    assert!(connection_replaying(&[Response::StatsMore(vec![None])])
        .call(Request::Shutdown)
        .is_err());
}

#[test]
fn transfer_setup_returns_the_control_round_trip_once() {
    let policy = crate::hashing::HashPolicy::default();
    for (configure, reply) in [
        (
            Request::ConfigureTransferHashing(policy),
            Response::Configured(Default::default()),
        ),
        (Request::ConfigureTransferHashing(policy), Response::Ok),
        // A copy with a fixed worker count sends this one.
        (Request::ConfigureHashing(policy), Response::Ok),
    ] {
        let mut conn = connection_replaying(&[reply, Response::Ok]);
        conn.send_expecting_ok(configure, "configure").unwrap();
        assert!(matches!(
            conn.call(Request::Shutdown).unwrap(),
            Response::Ok
        ));
        assert!(conn.take_timed_round_trip().is_some());
        assert_eq!(conn.take_timed_round_trip(), None);
    }
}

#[test]
fn setup_capacity_belongs_only_to_the_configuration_reply() {
    use crate::resources::Capacity;
    let configure = || Request::ConfigureTransferHashing(crate::hashing::HashPolicy::default());
    assert!(configure().control_only());
    let limited = Capacity::estimate(384 << 20, u64::MAX);
    let mut conn = connection_replaying(&[
        Response::Configured(limited),
        Response::Ok,
        Response::Stats(vec![]),
        Response::Ok,
        Response::Ok,
    ]);
    conn.send_expecting_ok(configure(), "configure").unwrap();
    conn.send_timing_ok(Request::Shutdown, "timed").unwrap();
    assert_eq!(conn.capacity(), Capacity::default());
    assert!(matches!(
        conn.call(Request::Shutdown).unwrap(),
        Response::Stats(_)
    ));
    assert!(conn.take_timed_round_trip().is_some());
    assert_eq!(conn.capacity(), limited);
    conn.send_expecting_ok(configure(), "again").unwrap();
    assert!(matches!(
        conn.call(Request::Shutdown).unwrap(),
        Response::Ok
    ));
    assert_eq!(conn.capacity(), Capacity::default());

    let mut conn = connection_replaying(&[
        Response::Configured(limited),
        Response::Err("cannot configure".into()),
        Response::Ok,
    ]);
    conn.send_expecting_ok(Request::Shutdown, "ordinary")
        .unwrap();
    conn.send_expecting_ok(configure(), "hashing").unwrap();
    for _ in 0..2 {
        let err = conn.call(Request::Shutdown).unwrap_err();
        assert_eq!(format!("{err:#}"), "hashing: cannot configure");
        assert_eq!(conn.capacity(), Capacity::default());
    }
}

#[test]
fn deferred_replies_are_checked_before_the_next_and_a_failure_sticks() {
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let mut conn = connection_replaying(&[Response::Ok, Response::Ok, Response::Stats(vec![])]);
    conn.send_expecting_ok(configure(), "first").unwrap();
    conn.send_expecting_ok(configure(), "second").unwrap();
    assert!(matches!(
        conn.call(Request::Shutdown).unwrap(),
        Response::Stats(_)
    ));

    let mut conn = connection_replaying(&[
        Response::Ok,
        Response::Err("cannot preserve".into()),
        Response::Ok,
        Response::Ok,
    ]);
    conn.send_expecting_ok(configure(), "first").unwrap();
    conn.send_expecting_ok(configure(), "second").unwrap();
    conn.send_expecting_ok(configure(), "third").unwrap();
    for _ in 0..2 {
        let error = conn.call(Request::Shutdown).unwrap_err();
        assert!(is_deferred_request_error(&error));
        assert_eq!(format!("{error:#}"), "second: cannot preserve");
    }
}

#[test]
fn a_failed_write_leaves_earlier_replies_to_be_taken() {
    let configure = || Request::ConfigureHashing(Default::default());
    let mut conn = connection_replaying(&[Response::Ok, Response::Err("second".into())]);
    let pending = conn.send_pending(configure()).unwrap();
    conn.send(configure()).unwrap();

    // The third request runs out of room on the first write.
    conn.w = FrameWriter::with_preamble_written(Box::new(std::io::Cursor::new([0u8; 1])), false);
    assert!(conn.send(configure()).is_err());
    assert!(conn.is_dead());
    assert!(matches!(conn.take_reply(pending).unwrap(), Response::Ok));
    assert!(matches!(conn.recv().unwrap(), Response::Err(error) if error == "second"));
    assert!(conn.send(configure()).is_err());
}

#[test]
fn pending_replies_are_kept_while_later_replies_are_returned() {
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let stat = |count| Request::StatMany {
        paths: vec![b"x".to_vec(); count],
        sources: None,
        follow: false,
    };
    let mut conn = connection_replaying(&[
        Response::StatsMore(vec![None]),
        Response::Stats(vec![None]),
        Response::Ok,
        Response::Err("first".into()),
        Response::Err("second".into()),
        Response::Err("own".into()),
    ]);
    let fragmented = conn.send_pending(stat(2)).unwrap();
    conn.send_expecting_ok(configure(), "configure").unwrap();
    let first = conn.send_pending(Request::Shutdown).unwrap();
    let second = conn.send_pending(Request::Shutdown).unwrap();
    // A reply taken out of order keeps the ones before it for later.
    assert!(matches!(
        conn.take_reply(second).unwrap(),
        Response::Err(error) if error == "second"
    ));
    assert!(matches!(
        conn.call(Request::Shutdown).unwrap(),
        Response::Err(error) if error == "own"
    ));
    assert!(matches!(
        conn.take_reply(fragmented).unwrap(),
        Response::Stats(entries) if entries.len() == 2
    ));
    assert!(matches!(
        conn.take_reply(first).unwrap(),
        Response::Err(error) if error == "first"
    ));

    // A kept reply must still match its request's entry count.
    let mut conn = connection_replaying(&[Response::Stats(vec![None])]);
    let short = conn.send_pending(stat(2)).unwrap();
    assert!(conn.take_reply(short).is_err());

    // A reply kept before a failed deferred request is still returned; one
    // sent after it reports that failure.
    let mut conn = connection_replaying(&[
        Response::Err("before".into()),
        Response::Err("cannot preserve".into()),
        Response::Ok,
    ]);
    let before = conn.send_pending(Request::Shutdown).unwrap();
    conn.send_expecting_ok(configure(), "configure").unwrap();
    let after = conn.send_pending(Request::Shutdown).unwrap();
    let error = conn.take_reply(after).unwrap_err();
    assert!(is_deferred_request_error(&error));
    assert_eq!(format!("{error:#}"), "configure: cannot preserve");
    assert!(matches!(
        conn.take_reply(before).unwrap(),
        Response::Err(error) if error == "before"
    ));
}

/// Later sessions of a run skip `uname`, but the session pool's key must not
/// change after a handshake: the next command asks the pool before it has one.
#[test]
fn only_sessions_within_a_run_use_the_handshake_platform() {
    let spec = RemoteSpec {
        file_path: None,
        local_process: false,
        user: None,
        host: "remote.example".into(),
        port: None,
        rsh: vec!["ssh".into()],
        syq_path: None,
        bootstrap_helper: true,
        restricted_grant: None,
        helper_install: Default::default(),
        ssh_multiplexer: None,
        no_udp_option: None,
        early_udp: Default::default(),
        quiet: false,
        pacing: Default::default(),
        tcp: Default::default(),
        diagnostics: Default::default(),
        primed_control: Default::default(),
        receiver_host: None,
        connections: Default::default(),
        given_up: Default::default(),
        link: Default::default(),
        read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
    };
    let server = ["--server".to_string()];
    let before = spec.pool_endpoint().program;
    assert_eq!(spec.session_command_for(&server, true), before);
    spec.diagnostics.lock().unwrap().peer = Some(PeerInfo {
        descriptors: None,
        platform: "linux-aarch64".into(),
        supports_confined_socket_nodes: true,
        ssh_worker_ticket: None,
    });
    assert_eq!(spec.pool_endpoint().program, before);
    assert!(before.contains("uname"));
    let session = spec.session_command_for(&server, true);
    assert!(session.contains("target=linux-aarch64") && !session.contains("uname"));
    // Development builds keep asking the host.
    assert_eq!(spec.session_command_for(&server, false), before);
}

#[test]
fn transport_paced_receive_stops_when_scheduler_aborts() {
    let mut connection = connection_replaying(&[]);
    // A stalled SSH client must be terminated too; otherwise Drop waits for it
    // while the source is still filling a bandwidth-limited response frame.
    connection.child = Some(
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_guarded()
            .unwrap()
            .into(),
    );

    // Leave the channel open without completing a frame: a throttled source
    // may take minutes to finish one. Abort must not wait for that frame.
    let (_sender, receiver) = std::sync::mpsc::sync_channel(1);
    connection.rx = Some(receiver.into());
    let scheduler = std::sync::Arc::new(crate::sched::Sched::new(4 << 20, 32 << 20));
    connection.transport_stop = Some(PacedCopy {
        scheduler: std::sync::Arc::downgrade(&scheduler),
        is_capped: true,
    });
    let receiving = std::thread::spawn(move || connection.recv());
    std::thread::sleep(std::time::Duration::from_millis(20));
    scheduler.abort();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !receiving.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(receiving.is_finished(), "receive ignored scheduler abort");
    assert!(receiving.join().unwrap().is_err());
}

/// A control connection paced only while it carried file data
/// carries the rest of a restricted destination's copy as before: unpaced,
/// and reading its replies after a failure cancels the copy, as finishing
/// the destination's results does.
#[test]
fn a_control_connection_paced_for_files_is_unpaced_after_them() {
    let mut connection = connection_replaying(&[Response::Ok]);
    let scheduler = std::sync::Arc::new(crate::sched::Sched::new(4 << 20, 32 << 20));
    // One byte a second: a paced send would wait, or fail once cancelled.
    let budget = std::sync::Arc::new(crate::bwlimit::transport::Budget::new(1));
    let pacing = connection
        .pace_outgoing(budget, std::sync::Arc::downgrade(&scheduler))
        .unwrap();
    assert!(connection.transport_paced());
    connection.end_outgoing_pacing(pacing);
    assert!(!connection.transport_paced());
    scheduler.abort();
    let started = std::time::Instant::now();
    connection.send(Request::FinishDestinationResults).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert!(matches!(connection.recv().unwrap(), Response::Ok));
}

#[test]
fn ssh_remote_shells_share_connections_unless_they_configure_sharing() {
    let words = |command: &str| shell_words::split(command).unwrap();
    for shared in [
        "ssh",
        "/usr/bin/ssh -p 2222 -i key",
        "ssh -J jump -F config -o ServerAliveInterval=5",
        "ssh -4Cv",
        "ssh -oUser=alice",
        "ssh -o 'ProxyCommand ssh -W %h:%p gateway'",
    ] {
        assert!(shareable_ssh_options(&words(shared)).is_some(), "{shared}");
    }
    for own in [
        "ssh -M",
        "ssh -4M",
        "ssh -S /tmp/socket",
        "ssh -Snone",
        "ssh -O check",
        "ssh -o ControlMaster=auto",
        "ssh -ocontrolpath=/tmp/socket",
        "ssh -o 'ControlPersist 10'",
        "ssh -o ' ControlPath=none'",
        "ssh -o '\"ControlMaster\" auto'",
        "tsh ssh",
        "ssh host",
        "ssh -- -p",
        "ssh -p",
    ] {
        assert!(shareable_ssh_options(&words(own)).is_none(), "{own}");
    }
    assert_eq!(
        shareable_ssh_options(&words("ssh -p 2222")).unwrap(),
        SshSharing {
            options: &words("-p 2222"),
            persist: true,
            keep: true
        }
    );
    // A debug log level shares connections only within the run.
    for verbose in [
        "ssh -v",
        "ssh -4vC",
        "ssh -o LogLevel=DEBUG2",
        "ssh -o 'LogLevel verbose'",
    ] {
        assert!(
            !shareable_ssh_options(&words(verbose)).unwrap().persist,
            "{verbose}"
        );
    }
    assert!(
        shareable_ssh_options(&words("ssh -o LogLevel=QUIET"))
            .unwrap()
            .persist
    );
    // A login can go on to the next command unless it leaves debug output or
    // port or tunnel forwards behind.
    for (command, keep) in [
        ("ssh -p 2222", true),
        ("ssh -4A", true),
        ("ssh -o ForwardAgent=yes", true),
        ("ssh -v", false),
        ("ssh -Av", false),
        ("ssh -E /tmp/log", false),
        ("ssh -o LogLevel=DEBUG", false),
        ("ssh -A -R 8080:localhost:80", false),
        (
            "ssh -o ForwardAgent=yes -o LocalForward=8080:localhost:80",
            false,
        ),
        ("ssh -o Tunnel=yes", false),
        ("ssh -o ClearAllForwardings=no", false),
        ("ssh -o '\"RemoteForward\" 8080 localhost:80'", false),
    ] {
        let words = words(command);
        assert_eq!(
            shareable_ssh_options(&words).unwrap().keep,
            keep,
            "{command}"
        );
    }
    // A connection kept after the run forwards nothing, so a command that
    // asks for agent, port or tunnel forwarding gets it only within its own
    // run.
    for forwarding in [
        "ssh -A",
        "ssh -4AC",
        "ssh -L 8080:localhost:80",
        "ssh -R8080:localhost:80",
        "ssh -D 1080",
        "ssh -o ForwardAgent=yes",
        "ssh -o 'ForwardAgent /run/agent.sock'",
        "ssh -oforwardagent=YES",
        "ssh -o LocalForward=8080:localhost:80",
        "ssh -o 'RemoteForward 8080 localhost:80'",
        "ssh -o DynamicForward=1080",
        "ssh -o ClearAllForwardings=no",
        "ssh -w 0:0",
        "ssh -4w0",
        "ssh -o Tunnel=yes",
        "ssh -o 'Tunnel point-to-point'",
        // OpenSSH reads quoted keywords, which count as forwarding here.
        "ssh -o '\"ForwardAgent\" yes'",
        "ssh -o '\"ClearAllForwardings\" no'",
        "ssh -o 'Forward\"Agent\" yes'",
        "ssh -o '\"ForwardAgent\"=yes'",
        // Any other quoted value is an agent's path, or an OpenSSH error.
        "ssh -o 'ForwardAgent \"n o\"'",
        "ssh -o \"ForwardAgent \\\"n'o\\\"\"",
        "ssh -o \"ForwardAgent='n\\\"o'\"",
        "ssh -o \"ForwardAgent=n'o\"",
    ] {
        assert!(
            !shareable_ssh_options(&words(forwarding)).unwrap().persist,
            "{forwarding}"
        );
    }
    for forwarding_nothing in [
        "ssh -a",
        "ssh -o ForwardAgent=no",
        "ssh -o 'ForwardAgent No'",
        "ssh -o ClearAllForwardings=yes",
        // A plain word in one pair of quotes means what it says.
        "ssh -o 'ClearAllForwardings \"yes\"'",
        "ssh -o \"ClearAllForwardings 'yes'\"",
        "ssh -o \"ForwardAgent='no'\"",
        "ssh -o Tunnel=no",
        "ssh -p 2222 -i Akey",
        "ssh -o 'ProxyCommand ssh -W \"%h:%p\" gateway'",
    ] {
        assert!(
            shareable_ssh_options(&words(forwarding_nothing))
                .unwrap()
                .persist,
            "{forwarding_nothing}"
        );
    }
}

#[test]
fn only_connections_kept_after_the_command_forward_nothing() {
    let directory = crate::test_support::short_tempdir().unwrap();
    let base = directory.path().join("scope");
    crate::persistence::initialize_scope(&base).unwrap();
    let checked = crate::persistence::CheckedScope::check(&base).unwrap();
    let spec = |multiplexer: Option<SshMultiplexer>| {
        let mut spec = RemoteSpec::local_receiver(false);
        spec.local_process = false;
        spec.rsh = vec!["ssh".into(), "-o".into(), "ServerAliveInterval=7".into()];
        spec.ssh_multiplexer = multiplexer.map(std::sync::Arc::new);
        spec
    };
    let args = |spec: &RemoteSpec, connection| {
        spec.ssh_command(connection, false)
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    let forwards_nothing = |args: &[String]| {
        args.windows(4)
            .any(|words| words == ["-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"])
    };

    // The master that persistence keeps, and a session that joins it: a
    // forwarded agent would stay usable on the server until `persist off`.
    let persistent = spec(Some(
        SshMultiplexer::persistent(&checked, None, "example", None, None).unwrap(),
    ));
    let control = args(&persistent, SshConnection::Control);
    assert!(control.iter().any(|arg| arg == "ControlPersist=300"));
    assert!(forwards_nothing(&control), "{control:?}");
    // The command's own options still come first.
    assert_eq!(&control[..2], ["-o", "ServerAliveInterval=7"]);
    let joining = args(&persistent, SshConnection::Worker);
    assert!(joining.iter().any(|arg| arg == "ControlMaster=no"));
    assert!(forwards_nothing(&joining), "{joining:?}");

    // Connections that end with the command follow the SSH configuration,
    // as plain ssh does.
    let independent = args(&persistent, SshConnection::Independent);
    assert!(!forwards_nothing(&independent), "{independent:?}");
    let per_run = spec(Some(SshMultiplexer::new().unwrap()));
    for connection in [
        SshConnection::Control,
        SshConnection::Worker,
        SshConnection::Independent,
    ] {
        let per_run = args(&per_run, connection);
        assert!(!forwards_nothing(&per_run), "{per_run:?}");
    }
    let unshared = args(&spec(None), SshConnection::Control);
    assert!(!forwards_nothing(&unshared), "{unshared:?}");
}

#[test]
fn persistent_ssh_options_resolve_relative_file_paths() {
    let words = |command: &str| shell_words::split(command).unwrap();
    let directory = std::path::Path::new("/project");
    let resolve = |command: &str| {
        persistent_ssh_options(&words(command), Some(directory)).map(|o| {
            assert_eq!(o.directory, None, "{command}");
            o.options.join(" ")
        })
    };
    // Options that name no local file do not depend on the directory.
    assert_eq!(
        resolve("-p 2222 -J jump -o ServerAliveInterval=5").unwrap(),
        "-p 2222 -J jump -o ServerAliveInterval=5"
    );
    assert_eq!(
        persistent_ssh_options(&words("-p 2222"), None)
            .unwrap()
            .options,
        ["-p", "2222"]
    );
    for (given, key) in [
        ("-issh-key", "-i/project/ssh-key"),
        ("-4i key", "-4i /project/key"),
        ("-o IdentityFile=key", "-o IdentityFile=/project/key"),
        (
            "-o 'UserKnownHostsFile a /etc/b'",
            "-o UserKnownHostsFile=/project/a /etc/b",
        ),
        ("-i ~/.ssh/id", "-i ~/.ssh/id"),
        (
            "-o IdentityAgent=$SSH_AUTH_SOCK",
            "-o IdentityAgent=$SSH_AUTH_SOCK",
        ),
    ] {
        assert_eq!(resolve(given).unwrap(), key, "{given}");
    }
    // Without a directory a relative path cannot be keyed.
    assert!(persistent_ssh_options(&words("-i key"), None).is_none());
    // A configuration file is keyed by its path, like the default config;
    // a relative path names a different file in each directory.
    for (given, key) in [
        ("-F ssh.conf", "-F /project/ssh.conf"),
        ("-F /etc/shared.conf", "-F /etc/shared.conf"),
    ] {
        assert_eq!(resolve(given).unwrap(), key, "{given}");
    }
    // A local command can refer to the directory in any way, so it ties the
    // connection to the directory itself.
    for command in [
        "-o ProxyCommand=./proxy",
        "-o 'ProxyCommand ssh -W %h:%p jump'",
        "-o 'localcommand=make sync'",
        "-o KnownHostsCommand=./hosts",
    ] {
        let options = persistent_ssh_options(&words(command), Some(directory)).unwrap();
        assert_eq!(options.directory.as_deref(), Some("/project"), "{command}");
        assert!(
            persistent_ssh_options(&words(command), None).is_none(),
            "{command}"
        );
    }
}

#[test]
fn batch_acknowledgments_reach_progress_before_the_worker_consumes_them() {
    use crate::tune::Meter;
    use std::sync::atomic::Ordering::Relaxed;
    let (client, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let (rx, reader, batch_receipts) = spawn_observed_reader(
        Box::new(client.try_clone().unwrap()),
        4,
        None,
        Default::default(),
    )
    .unwrap();
    let mut replies = FrameWriter::new(peer.try_clone().unwrap(), false);
    replies.write_msg(&hello_ok()).unwrap();
    let mut requests = FrameReader::new(peer);
    let mut conn = RemoteConn {
        batch_receipts,
        deferred: Default::default(),
        transport_stop: None,
        rpc_observation: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(client.try_clone().unwrap()), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "batch progress test".into(),
        dead: false,
        given_up: Default::default(),
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: Some(client),
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
        write_stream: None,
    };
    assert!(matches!(conn.recv().unwrap(), Response::HelloOk { .. }));
    let progress = crate::progress::Progress::new(false, false, None);
    let scope = conn.track_small_batches(progress.clone()).unwrap().unwrap();
    for size in [16, 32] {
        conn.send(batch_progress::test_request(&[size])).unwrap();
        assert!(matches!(
            requests.read_msg::<Request>().unwrap(),
            Request::PutSmallBatch(_)
        ));
    }
    assert_eq!(Meter::bytes(&*progress), 0);
    // An unsolicited telemetry reply must not consume a batch's receipt slot.
    replies
        .write_msg(&Response::TransportStats(Box::new(TransportStatsReply {
            tcp: None,
            observation: None,
            solicited: false,
        })))
        .unwrap();
    for _ in 0..2 {
        replies
            .write_msg(&Response::PublishedBatch(vec![Ok(None)]))
            .unwrap();
        // Wait for the real reader, holding the result without running the
        // worker's receive/accounting function. No timing sleeps are needed.
        let response = conn
            .rx
            .as_ref()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert!(matches!(response.value, Response::PublishedBatch(_)));
    }
    assert_eq!(progress.bytes_done.load(Relaxed), 48);
    assert_eq!(Meter::bytes(&*progress), 48);
    assert_eq!(Meter::files(&*progress), 2);
    assert_eq!(progress.files_done.load(Relaxed), 0);
    scope.consume().unwrap(); // The worker accepts only the first result before interruption.
    drop(scope);
    assert_eq!(progress.bytes_done.load(Relaxed), 16);
    drop(replies);
    drop(requests);
    drop(conn);
}

#[test]
fn local_worker_initialization_preserves_descriptor_exhaustion() {
    let error = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EMFILE)).context(
        WorkerInitializationError("initialize local source worker".into()),
    );
    assert!(is_worker_initialization_error(&error));
    assert!(crate::resources::exhausted(&error));
    let rejection: anyhow::Error = WorkerInitializationError("destination changed".into()).into();
    assert!(is_worker_initialization_error(&rejection));
    assert!(!crate::resources::exhausted(&rejection));
}

#[test]
fn ssh_target_name_marks_the_advertised_addresses_it_resolved_to() {
    let candidate = |address: &str, source| TcpCandidate {
        address: address.into(),
        speed_mbps: 0,
        source,
        reachable: None,
        selected: false,
        same_as_ssh_target: false,
    };
    let v4 = SocketAddr::from(([192, 0, 2, 5], 47600));
    let v6 = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 5], 47600));
    let other = SocketAddr::from(([10, 0, 0, 5], 47600));
    let mut candidates = vec![
        candidate("10.0.0.5", DataAddressSource::RemoteInterface),
        candidate("backup", DataAddressSource::SshTarget),
        candidate("192.0.2.5", DataAddressSource::RemoteInterface),
    ];
    mark_ssh_target_addresses(&mut candidates, &[vec![other], vec![v4], vec![v4]]);
    let marks = |candidates: &[TcpCandidate]| {
        candidates
            .iter()
            .map(|candidate| candidate.same_as_ssh_target)
            .collect::<Vec<_>>()
    };
    assert_eq!(marks(&candidates), [false, true, true]);
    // A name leading to an address nobody advertised keeps its own line.
    mark_ssh_target_addresses(&mut candidates, &[vec![other], vec![v4, v6], vec![v4]]);
    assert_eq!(marks(&candidates), [false, false, true]);
    // One that resolved to nothing matches nothing.
    mark_ssh_target_addresses(&mut candidates, &[vec![other], vec![], vec![v4]]);
    assert_eq!(marks(&candidates), [false, false, false]);
}

#[test]
fn tcp_candidates_keep_the_return_connection_encoding() {
    // As builds before same_as_ssh_target sent and expect a candidate.
    let old = r#"{"address":"192.0.2.5","speed_mbps":0,"source":"SshTarget","reachable":true,"selected":true}"#;
    let candidate: TcpCandidate = serde_json::from_str(old).unwrap();
    assert!(!candidate.same_as_ssh_target);
    assert_eq!(serde_json::to_string(&candidate).unwrap(), old);
}

#[test]
fn ending_worker_setups_ends_a_login_in_progress_and_later_retry_waits() {
    let temporary = crate::test_support::tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let started_file = temporary.path().join("started");
    crate::test_support::write_executable(
        &script,
        format!(
            "#!/bin/sh\necho $$ > {started}.tmp\nmv {started}.tmp {started}\nexec sleep 30\n",
            started = shell_words::quote(started_file.to_str().unwrap()),
        ),
        0o700,
    );
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    let setups = std::sync::Arc::new(WorkerSetups::default());
    setups.set_patience(std::time::Duration::from_millis(200));
    let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    setups.set_ended({
        let ended = ended.clone();
        move || ended.load(std::sync::atomic::Ordering::SeqCst)
    });
    let canceller = {
        let (setups, started_file, ended) = (setups.clone(), started_file.clone(), ended.clone());
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !started_file.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended.store(true, std::sync::atomic::Ordering::SeqCst);
            setups.cancel();
        })
    };
    let started = std::time::Instant::now();
    let result = spec.connect_retried(
        false,
        true,
        ConnectionRole::SourceWorker {
            roots: Vec::new(),
            send_budget: None,
        },
        false,
        false,
        Some(&setups),
    );
    canceller.join().unwrap();
    let Err(error) = result else {
        panic!("a login that never finishes connected");
    };
    assert!(error.is::<SetupCancelled>(), "{error:#}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "waited {:?} for the cancelled login",
        started.elapsed()
    );
    // The connection reaped its login process before returning.
    let pid: libc::pid_t = std::fs::read_to_string(&started_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "login {pid} survived");

    // Later setups neither wait before a retry nor start another login.
    let started = std::time::Instant::now();
    assert!(setups.sleep(std::time::Duration::from_secs(30)).is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    std::fs::remove_file(&started_file).unwrap();
    let result = spec.connect_retried(
        false,
        true,
        ConnectionRole::SourceWorker {
            roots: Vec::new(),
            send_budget: None,
        },
        false,
        false,
        Some(&setups),
    );
    assert!(result.is_err_and(|error| error.is::<SetupCancelled>()));
    assert!(!started_file.exists(), "a cancelled setup started a login");

    // Work queued again after a moment that looked like the end needs its
    // connections: once the copy no longer says it has ended, waits and
    // logins go ahead again, and ending the copy ends them once more.
    ended.store(false, std::sync::atomic::Ordering::SeqCst);
    let started = std::time::Instant::now();
    assert!(setups.sleep(std::time::Duration::from_millis(200)).is_ok());
    assert!(started.elapsed() >= std::time::Duration::from_millis(200));
    let canceller = {
        let (setups, started_file, ended) = (setups.clone(), started_file.clone(), ended.clone());
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !started_file.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended.store(true, std::sync::atomic::Ordering::SeqCst);
            setups.cancel();
        })
    };
    let result = spec.connect_retried(
        false,
        true,
        ConnectionRole::SourceWorker {
            roots: Vec::new(),
            send_budget: None,
        },
        false,
        false,
        Some(&setups),
    );
    canceller.join().unwrap();
    assert!(started_file.exists(), "the login did not start again");
    assert!(result.is_err_and(|error| error.is::<SetupCancelled>()));
}

/// sshd penalizes an address whose connections close before they
/// authenticate, so ending a copy must not kill a login that can still finish.
#[test]
fn a_login_under_way_when_the_copy_ends_still_authenticates() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = |name: &str| temporary.path().join(name);
    // The login finishes only once the copy has ended.
    crate::test_support::write_executable(
        &path("ssh"),
        "#!/bin/sh\ncd \"${0%/*}\"\ntrap 'touch killed; exit 143' TERM\ntouch started\n\
         until [ -e ended ]; do sleep 0.02; done\ntouch authenticated\n",
        0o700,
    );
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![path("ssh").to_string_lossy().into_owned()];
    let setups = std::sync::Arc::new(WorkerSetups::default());
    let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // The longest wait, so that a busy machine has time for the login.
    setups.set_round_trip(std::time::Duration::from_secs(1));
    setups.set_ended({
        let ended = ended.clone();
        move || ended.load(std::sync::atomic::Ordering::SeqCst)
    });
    let ending = {
        let (setups, started, marker) = (setups.clone(), path("started"), path("ended"));
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !started.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended.store(true, std::sync::atomic::Ordering::SeqCst);
            // Every worker that leaves says again that the copy has ended.
            setups.cancel();
            setups.cancel();
            std::fs::write(marker, "").unwrap();
        })
    };
    let result = spec.connect_retried(
        false,
        true,
        ConnectionRole::SourceWorker {
            roots: Vec::new(),
            send_budget: None,
        },
        false,
        false,
        Some(&setups),
    );
    ending.join().unwrap();
    assert!(result.is_err_and(|error| error.is::<SetupCancelled>()));
    assert!(path("authenticated").exists());
    assert!(!path("killed").exists());
}

#[test]
fn a_copy_waits_for_logins_for_a_time_that_suits_its_link() {
    let ms = std::time::Duration::from_millis;
    for (round_trip, patience) in [
        (ms(0), ms(5000)),
        (ms(30), ms(5600)),
        (ms(250), ms(10_000)),
        (ms(60_000), ms(10_000)),
    ] {
        assert_eq!(login_patience(round_trip), patience, "{round_trip:?}");
    }
}

/// A copy can end just as a login starts, and a worker can leave its login to
/// a thread that nothing joins. Closing the setups accounts for both.
#[test]
fn closing_a_copys_setups_ends_a_login_left_behind() {
    let setups = std::sync::Arc::new(WorkerSetups::default());
    let patience = std::time::Duration::from_millis(200);
    setups.set_patience(patience);
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn_guarded()
        .unwrap();
    let pid = child.id();
    let login = setups.begin().unwrap();
    // Even one that takes longer to start than the wait for it is not
    // forgotten, and gets as much time as any other from then on.
    let setups_for_start = setups.clone();
    let starting = std::thread::spawn(move || {
        let state = setups_for_start.state.lock().unwrap();
        let state = setups_for_start
            .wake
            .wait_while(state, |state| state.ending_rounds == 0)
            .unwrap();
        drop(state);
        login.started(pid, false);
        login
    });
    let started = std::time::Instant::now();
    drop(CloseSetups(setups.clone()));
    assert!(started.elapsed() >= patience * 2);
    // Stop watching the process before reaping it.
    drop(starting.join().unwrap());
    let status = child.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGTERM)
    );
    // A copy that has returned starts no login.
    assert!(setups
        .begin()
        .is_err_and(|error| error.is::<SetupCancelled>()));
}

/// OpenSSH gives a session's pipes to the process that has the login. That keeps
/// them for as long as it waits for the server to open the session, even if the ssh
/// that asked for it has ended.
#[test]
fn a_copy_does_not_wait_for_a_session_whose_output_stays_open() {
    // The server has not said anything yet, or not all of its hello.
    for said in ["", "SYQWIRE"] {
        let directory = crate::test_support::tempdir().unwrap();
        let there = directory.path().join("there");
        let ssh = directory.path().join("ssh");
        let quoted = shell_words::quote(there.to_str().unwrap()).into_owned();
        let script = format!(
            "#!/bin/sh\nprintf '{said}'\nwhile [ -e {quoted} ]; do sleep 0.1; done &\necho > {quoted}\nwait\n"
        );
        crate::test_support::write_executable(&ssh, script, 0o755);
        std::fs::write(&there, "").unwrap();
        let ssh = vec![ssh.to_str().unwrap().into()];
        let spec = RemoteSpec::new(None, "example".into(), None, ssh);
        let setups = std::sync::Arc::new(WorkerSetups::default());
        let (copy, role) = (setups.clone(), ConnectionRole::Control);
        let opening = std::thread::spawn(move || {
            let trial = SshConnection::Trial;
            spec.connect_once(false, trial, role, false, Some(&copy))
                .map(drop)
                .unwrap_err()
        });
        while std::fs::read(&there).unwrap().is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // It has read that by now, and goes on waiting.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let started = std::time::Instant::now();
        drop(CloseSetups(setups));
        opening.join().unwrap();
        let took = started.elapsed();
        assert!(took < login_patience(std::time::Duration::ZERO), "{said}");
        std::fs::remove_file(there).unwrap();
    }
}

/// The copy can seem to have ended, and go on with its session.
#[test]
fn only_a_copy_that_has_returned_gives_up_on_its_session() {
    for returned in [false, true] {
        let copy = std::sync::Arc::new(WorkerSetups::default());
        copy.set_ended(|| true);
        copy.closed.store(returned, Ordering::SeqCst);
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 0.2; printf hello"])
            .stdout(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let is_open = Default::default();
        let mut answer = kept_login::Answer {
            output: child.stdout.take().unwrap(),
            by: None,
            opening: Some(kept_login::Opening {
                copy,
                is_open,
                by: None,
            }),
        };
        let mut said = String::new();
        let read = answer.read_to_string(&mut said);
        assert_eq!((read.is_err(), said.is_empty()), (returned, returned));
        child.wait().unwrap();
    }
}

#[test]
fn a_connection_that_was_ended_sends_nothing_more() {
    let (mut conn, _replies, mut requests) = connection_with_peer();
    conn.udp = Some(Replaceable::new_for_test());
    // Nobody ends one whose worker has not said that it can go on without it.
    conn.udp.as_ref().unwrap().end();
    conn.send(Request::TransportStats).unwrap();
    let request = requests.read_msg().unwrap();
    assert!(matches!(request, Request::TransportStats));
    conn.udp.as_ref().unwrap().can_end(true);
    conn.udp.as_ref().unwrap().end();
    assert!(conn.send(Request::TransportStats).is_err());
    assert!(conn.is_dead());
    drop(conn);
    let end = requests.read_msg::<Request>().unwrap_err();
    assert_eq!(end.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// If only the answer were lost, the receiver would answer otherwise the next time.
#[test]
fn a_connection_that_changes_a_file_for_good_cannot_be_ended() {
    let (path, copy_id) = (b"file".to_vec(), [0; 16]);
    let condition = crate::proto::TargetCondition::Any;
    for request in [
        Request::Apply { ops: Vec::new() },
        Request::FinishBasis {
            expected_hash: None,
            path: path.clone(),
            copy_id,
            meta: Default::default(),
            flags: 0,
            condition,
        },
        Request::Finalize {
            expected_hash: None,
            path,
            inplace: false,
            copy_id,
            meta: Default::default(),
            flags: 0,
            scanned: Default::default(),
            condition,
            earlier_partials: false,
        },
        Request::PublishSnapshots(Vec::new()),
        Request::PutSmallBatch(Vec::new()),
        Request::PatchSmallBatch(Vec::new()),
    ] {
        let name = format!("{request:?}");
        let (mut conn, _replies, _requests) = connection_with_peer();
        conn.udp = Some(Replaceable::new_for_test());
        let is_ended = |conn: &RemoteConn| conn.udp.as_ref().unwrap().was_ended();
        conn.udp.as_ref().unwrap().can_end(true);
        conn.send(request).unwrap();
        conn.udp.as_ref().unwrap().end();
        assert!(!is_ended(&conn), "{name}");
        // It can be again once its worker says so.
        conn.udp.as_ref().unwrap().can_end(true);
        conn.send(Request::TransportStats).unwrap();
        conn.udp.as_ref().unwrap().end();
        assert!(is_ended(&conn), "{name}");
    }
}

/// The server does not mind when a session on a login that is there ends.
#[test]
fn closing_a_copys_setups_ends_a_session_at_once() {
    let setups = std::sync::Arc::new(WorkerSetups::default());
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdout(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let session = setups.begin().unwrap();
    session.started_session(child.id());
    let (over, is_over) = std::sync::mpsc::channel();
    setups.at_end(move || over.send(()).unwrap());
    let opening = std::thread::spawn(move || {
        // Nothing comes before it ends.
        assert_eq!(output.read(&mut [0]).unwrap(), 0);
        // Stop watching the process before reaping it.
        drop(session);
        child.wait().unwrap()
    });
    let started = std::time::Instant::now();
    drop(CloseSetups(setups));
    assert!(started.elapsed() < login_patience(std::time::Duration::ZERO));
    is_over.try_recv().unwrap();
    let status = opening.join().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGTERM)
    );
}

#[test]
fn route_probes_wait_a_few_ssh_round_trips_within_fixed_bounds() {
    let ms = std::time::Duration::from_millis;
    // Unmeasured: the old fixed wait.
    assert_eq!(tcp_probe_wait(None), TCP_PROBE_CEILING);
    assert_eq!(TCP_PROBE_CEILING, ms(1000));
    // A LAN round trip waits the floor.
    assert_eq!(
        tcp_probe_wait(Some(std::time::Duration::from_micros(300))),
        ms(200)
    );
    // Three round trips plus 100 ms in between.
    assert_eq!(tcp_probe_wait(Some(ms(50))), ms(250));
    assert_eq!(tcp_probe_wait(Some(ms(100))), ms(400));
    // A very slow route waits no longer than before.
    assert_eq!(tcp_probe_wait(Some(ms(400))), TCP_PROBE_CEILING);
    assert_eq!(
        tcp_probe_wait(Some(std::time::Duration::MAX)),
        TCP_PROBE_CEILING
    );
}

/// A listener whose accept queue is full makes Linux drop new connection
/// attempts without answering, as a firewall that silently drops packets
/// does. Returns it with its address and the connection that fills the queue.
#[cfg(target_os = "linux")]
fn silent_listener() -> (socket2::Socket, SocketAddr, TcpStream) {
    use socket2::{Domain, Socket, Type};
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    listener
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    listener.listen(0).unwrap();
    let address = listener.local_addr().unwrap().as_socket().unwrap();
    let queued = TcpStream::connect_timeout(&address, std::time::Duration::from_secs(10)).unwrap();
    // Let the listener queue the completed connection.
    std::thread::sleep(std::time::Duration::from_millis(100));
    (listener, address, queued)
}

#[cfg(target_os = "linux")]
fn local_candidate() -> TcpCandidate {
    TcpCandidate {
        address: "127.0.0.1".into(),
        speed_mbps: 0,
        source: DataAddressSource::RemoteInterface,
        reachable: None,
        selected: false,
        same_as_ssh_target: false,
    }
}

#[test]
fn route_probes_tell_who_accepts_from_who_refuses() {
    let wait = std::time::Duration::from_secs(20);
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let Ok(listener) = std::net::TcpListener::bind(address) else {
            continue; // Without IPv6.
        };
        let address = listener.local_addr().unwrap();
        for again in [false, true] {
            assert_eq!(probe_address(address, wait, again).0, ProbeAnswer::Accepted);
        }
        drop(listener);
        for again in [false, true] {
            assert_eq!(probe_address(address, wait, again).0, ProbeAnswer::Failed);
        }
    }
}

/// As if the first request had been lost.
#[cfg(target_os = "linux")]
#[test]
fn route_probes_ask_again_when_a_packet_was_lost() {
    let (_silent, silent, _queued) = silent_listener();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap();
    for (again, wait, expected) in [
        (true, 3000, (ProbeAnswer::Accepted, 2)),
        (false, 300, (ProbeAnswer::NoAnswer, 1)),
    ] {
        let mut asked = 0;
        let answer = probe_with(std::time::Duration::from_millis(wait), again, || {
            asked += 1;
            begin_to_connect(if asked == 1 { silent } else { open })
        });
        assert_eq!((answer.0, asked), expected);
    }
}

/// Probes give up on an address that never answers after their bound, not the
/// old fixed second.
#[cfg(target_os = "linux")]
#[test]
fn route_probes_give_up_on_a_silent_address_after_their_bound() {
    let (listener, address, _queued) = silent_listener();
    let mut candidates = vec![local_candidate()];
    let wait = std::time::Duration::from_millis(200);
    let started = std::time::Instant::now();
    let unanswered = probe_reachable(&mut candidates, address.port(), wait).unwrap();
    let elapsed = started.elapsed();
    assert!(unanswered);
    assert_ne!(candidates[0].reachable, Some(true));
    assert!(elapsed >= wait, "{elapsed:?}");
    assert!(
        elapsed < std::time::Duration::from_millis(700),
        "{elapsed:?}"
    );
    drop(listener);
}

/// The next one need not wait again.
#[test]
fn a_copy_that_ends_before_the_probes_do_remembers_that_no_answer_came_in_time() {
    let cache = crate::test_support::tempdir().unwrap();
    let look_up = |of| Memory::for_test(cache.path(), of);
    let ends = |of, answers_by| {
        let (_probing, over) = std::sync::mpsc::channel::<()>();
        PendingTcpSetup {
            pacing: None,
            reverse: None,
            port: 1,
            key: None,
            token: Vec::new(),
            congestion_control: None,
            remote_congestion_control: None,
            probe: std::thread::spawn(move || {
                let _ = over.recv();
                bail!("the copy is over")
            }),
            memory: look_up(of),
            over_udp: Default::default(),
            answers_by,
            usual_wait: TCP_PROBE_CEILING,
            _lookup: None,
        }
        .remember();
    };
    let now = std::time::Instant::now();
    let later = now + std::time::Duration::from_secs(60);
    ends("box", later);
    assert!(!look_up("box").is_port_late());
    ends("box", now);
    // Larger copies wait as long as before.
    assert!(look_up("box").is_port_late() && !look_up("box").is_port_blocked());
    look_up("box").port_answered();
    assert!(!look_up("box").is_port_late());
    // Once it is late, that says little of one that has answered before.
    ends("box", now);
    assert!(look_up("box").may_port_answer() && !look_up("box").is_port_late());
}

/// From a firewall that drops packets, to an open port, to one behind a relay
/// that takes longer than the short wait.
#[test]
fn a_blocked_data_port_is_remembered_until_an_address_answers() {
    let cache = crate::test_support::tempdir().unwrap();
    let spec = RemoteSpec::new(None, "example".into(), None, vec!["ssh".into()]);
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let look_up = || Memory::for_test(cache.path(), "example");
    let usual_wait = std::time::Duration::from_secs(1);
    let finish = |answers: bool| {
        let candidate = TcpCandidate {
            address: "127.0.0.1".into(),
            speed_mbps: 0,
            source: DataAddressSource::RemoteInterface,
            reachable: Some(answers),
            selected: false,
            same_as_ssh_target: false,
        };
        let probed = ProbedRoutes {
            candidates: vec![candidate],
            tested: Default::default(),
            unanswered_after: (!answers).then_some(std::time::Duration::from_millis(200)),
            tried_udp: None,
            slow_udp: false,
            udp: None,
        };
        spec.finish_tcp_setup(PendingTcpSetup {
            pacing: None,
            reverse: None,
            port,
            key: None,
            token: Vec::new(),
            congestion_control: None,
            remote_congestion_control: None,
            probe: std::thread::spawn(move || Ok(probed)),
            memory: look_up(),
            over_udp: Default::default(),
            answers_by: std::time::Instant::now(),
            usual_wait,
            _lookup: None,
        })
        .is_ok()
    };
    assert!(!finish(false));
    assert!(look_up().is_port_blocked());
    assert!(finish(true));
    assert!(!look_up().is_port_blocked());

    assert!(!finish(false));
    assert!(look_up().is_port_blocked());
    // It goes over SSH as well, but by now the address answers.
    assert!(!finish(false));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while look_up().is_port_blocked() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(server.accept().is_ok());
}

/// A resolver that does not answer for the SSH target's name holds the
/// probes no longer than the longest probe wait, and the advertised
/// literal is still probed and found.
#[test]
fn a_silent_resolver_does_not_hold_up_route_probes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let candidate = |address: &str, source| TcpCandidate {
        address: address.into(),
        speed_mbps: 0,
        source,
        reachable: None,
        selected: false,
        same_as_ssh_target: false,
    };
    let mut candidates = vec![
        candidate("127.0.0.1", DataAddressSource::RemoteInterface),
        candidate("ssh-target.invalid", DataAddressSource::SshTarget),
    ];
    let wait = std::time::Duration::from_millis(200);
    let started = std::time::Instant::now();
    probe_reachable_with(&mut candidates, port, wait, |_, _| {
        std::thread::sleep(std::time::Duration::from_secs(30));
        Vec::new()
    })
    .unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(candidates[0].reachable, Some(true));
    assert_ne!(candidates[1].reachable, Some(true));
}

#[test]
fn a_kept_reply_reports_when_it_arrived_rather_than_when_it_was_taken() {
    let mut conn = connection_replaying(&[Response::Ok, Response::Err("later".into())]);
    let kept = conn.send_pending(Request::Shutdown).unwrap();
    // The later request's reply follows the kept one, so the kept one has
    // arrived once the later call returns.
    assert!(matches!(
        conn.call(Request::Shutdown).unwrap(),
        Response::Err(error) if error == "later"
    ));
    let answered = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let (reply, arrived) = conn.take_reply_with_arrival(kept).unwrap();
    assert!(matches!(reply, Response::Ok));
    assert!(arrived <= answered);
}

#[test]
fn the_background_notice_names_what_keeps_running_and_how_to_stop_it() {
    assert_eq!(
        background_notice("server", true, true, true, "syq persist off"),
        "persistence keeps these running in the background: the SSH connection to server, a ready syq session there, and receiving through it. `syq persist off` stops them."
    );
    assert_eq!(
        background_notice("server", true, true, false, "syq persist off"),
        "persistence keeps these running in the background: the SSH connection to server and a ready syq session there. `syq persist off` stops them."
    );
    assert_eq!(
        background_notice("server", true, false, false, "syq persist off"),
        "persistence keeps this running in the background: the SSH connection to server. `syq persist off` stops it."
    );
    assert_eq!(
        background_notice(
            "user@server",
            false,
            false,
            true,
            "syq persist off --pscope /run/scope"
        ),
        "persistence keeps this running in the background: receiving through user@server. `syq persist off --pscope /run/scope` stops it."
    );
}

#[test]
fn a_receiver_that_refused_the_copy_is_reported_once_without_retrying() {
    let temporary = crate::test_support::tempdir().unwrap();
    let script = temporary.path().join("ssh");
    let log = temporary.path().join("attempts");
    // The receiver prints its reason itself and exits before its preamble.
    crate::test_support::write_executable(
        &script,
        format!(
            "#!/bin/sh\necho attempt >> {log}\nexit {refused}\n",
            log = shell_words::quote(log.to_str().unwrap()),
            refused = crate::restricted::REFUSED_EXIT,
        ),
        0o700,
    );
    let mut spec = RemoteSpec::local_receiver(true);
    spec.local_process = false;
    spec.rsh = vec![script.to_string_lossy().into_owned()];
    let error = spec
        .connect_retried(false, true, ConnectionRole::Control, false, false, None)
        .err()
        .unwrap();
    assert!(error.is::<crate::restricted::CopyRefused>(), "{error:#}");
    let message = format!("{error:#}");
    assert!(message.contains("refused the copy"), "{message}");
    assert!(!message.contains("preamble"), "{message}");
    assert!(!helper_needs_install(&error), "{message}");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "attempt\n");
}

#[test]
fn a_local_scan_without_a_registered_source_is_refused() {
    let tree = crate::test_support::tempdir().unwrap();
    std::fs::write(tree.path().join("file"), b"data").unwrap();
    let mut conn = LocalConn::new(&ConnectionRole::Control, Default::default());
    let mut entries = 0;
    let error = conn
        .scan(
            tree.path().as_os_str().as_bytes(),
            None,
            false,
            &[],
            false,
            &mut |batch| {
                entries += batch.len();
                Ok(())
            },
            &mut |_| Ok(()),
            &mut |_| {},
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("neither a registered source nor a destination root"),
        "{error:#}"
    );
    assert_eq!(entries, 0);
}

/// Answers count that nobody waits for, such as those to streamed writes, and
/// silence after the last one does not, however long the connection is open.
#[test]
fn a_connection_has_worked_from_its_first_answer_to_its_last() {
    use std::time::Duration;
    let (mut conn, mut replies, requests) = connection_with_peer();
    conn.begin_streaming_writes().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert!(conn.worked_for().is_zero());
    replies.write_msg(&Response::Ok).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while conn.worked_for().is_zero() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    let worked = conn.worked_for();
    assert!(worked >= Duration::from_millis(50));
    std::thread::sleep(Duration::from_millis(50));
    drop((replies, requests));
    conn.reader.take().unwrap().join().unwrap();
    assert_eq!(conn.worked_for(), worked);

    // Nothing was wrong with one that the network has lost.
    let is_lost = std::sync::Arc::<std::sync::atomic::AtomicBool>::default();
    conn.observation.is_lost.set(is_lost.clone()).unwrap();
    assert_eq!(conn.worked_for(), worked);
    is_lost.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(conn.worked_for(), Duration::MAX);
}

/// A connection over a socket pair whose peer the test plays: the replies
/// it writes and the requests it reads.
fn connection_with_peer() -> (
    RemoteConn,
    FrameWriter<std::os::unix::net::UnixStream>,
    FrameReader<std::os::unix::net::UnixStream>,
) {
    let (client, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let observation = std::sync::Arc::<crate::transfer_observations::RemoteSample>::default();
    let (rx, reader, batch_receipts) = spawn_observed_reader(
        Box::new(client.try_clone().unwrap()),
        4,
        Some(1 << 20),
        observation.clone(),
    )
    .unwrap();
    let mut replies = FrameWriter::new(peer.try_clone().unwrap(), false);
    replies.write_msg(&hello_ok()).unwrap();
    let conn = RemoteConn {
        batch_receipts,
        deferred: Default::default(),
        transport_stop: None,
        rpc_observation: None,
        observation,
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(client.try_clone().unwrap()), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "peer test".into(),
        dead: false,
        given_up: Default::default(),
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: Some(client),
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
        write_stream: None,
    };
    let conn = receive_hello(conn, true).unwrap();
    (conn, replies, FrameReader::new(peer))
}

/// A connection that is lost still tells which streamed writes are certain.
#[test]
fn a_lost_connection_tells_how_many_streamed_writes_were_answered() {
    for (answers, written) in [("", 0), ("++", 2), ("+-+", 1), ("-+", 0)] {
        let (mut conn, mut replies, requests) = connection_with_peer();
        conn.begin_streaming_writes().unwrap();
        for answer in answers.chars() {
            let failed = || Response::Err("no space".into());
            let answer = if answer == '+' {
                Response::Ok
            } else {
                failed()
            };
            replies.write_msg(&answer).unwrap();
        }
        drop((replies, requests));
        conn.reader.take().unwrap().join().unwrap();
        let fence = conn.fence_streaming_writes();
        conn.finish_streaming_writes(4, fence).unwrap_err();
        assert!(conn.is_dead(), "{answers}");
        assert_eq!(conn.streamed_writes(), written, "{answers}");
    }
}

#[test]
fn a_timed_request_is_not_waited_for_and_reports_its_round_trip_once_read() {
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let (mut conn, mut replies, mut requests) = connection_with_peer();
    // Nothing answers yet: sending must not wait, and no time is known.
    let before_send = std::time::Instant::now();
    assert_eq!(conn.send_timing_ok(configure(), "configure").unwrap(), None);
    assert!(matches!(
        requests.read_msg::<Request>().unwrap(),
        Request::ConfigureHashing(_)
    ));
    assert_eq!(conn.take_timed_round_trip(), None);
    let wait = std::time::Duration::from_millis(40);
    std::thread::sleep(wait);
    replies.write_msg(&Response::Ok).unwrap();
    // A reply with file data behind it shows, without reading either, when
    // the reader has taken both.
    let data = vec![42; 16];
    replies
        .write_msg(&Response::Block {
            off: 0,
            hash: crate::fsops::content_digest(&data),
            data: data.into(),
        })
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while conn.rx.as_ref().unwrap().queued_bytes() == 0 {
        assert!(std::time::Instant::now() < deadline, "the reply never came");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let arrived_within = before_send.elapsed();
    // The time ends when the reply arrives, however much later it is read.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let seen = conn.timed_round_trip();
    let round_trip = conn
        .take_timed_round_trip()
        .expect("the arrived reply is read without a later one");
    assert_eq!(seen, Some(round_trip), "it is still there to take");
    assert!(round_trip >= wait, "{round_trip:?}");
    assert!(
        round_trip <= arrived_within,
        "{round_trip:?} includes the time until the reply was read"
    );
    assert_eq!(conn.take_timed_round_trip(), None, "reported once");
    assert!(matches!(conn.recv().unwrap(), Response::Block { .. }));

    // A later reply is read behind it as usual.
    assert_eq!(conn.send_timing_ok(configure(), "configure").unwrap(), None);
    replies.write_msg(&Response::Ok).unwrap();
    replies.write_msg(&Response::Stats(vec![])).unwrap();
    assert!(matches!(
        conn.call(Request::Shutdown).unwrap(),
        Response::Stats(_)
    ));
    assert!(conn.take_timed_round_trip().is_some());
}

#[test]
fn taking_a_round_trip_reads_no_reply_behind_the_timed_one() {
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let (mut conn, mut replies, _requests) = connection_with_peer();
    conn.send_timing_ok(configure(), "configure").unwrap();
    let later = conn.send_pending(Request::Shutdown).unwrap();
    replies.write_msg(&Response::Ok).unwrap();
    replies.write_msg(&Response::Stats(vec![])).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while conn.take_timed_round_trip().is_none() {
        assert!(std::time::Instant::now() < deadline, "the reply never came");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // Its caller takes the later reply, with any error it carries.
    assert!(!conn.reply_arrived(&later));
    assert_eq!(conn.take_timed_round_trip(), None);
    assert!(!conn.reply_arrived(&later));
    assert!(matches!(
        conn.take_reply(later).unwrap(),
        Response::Stats(_)
    ));
}

#[test]
fn a_refused_timed_request_fails_the_next_reply_read() {
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let (mut conn, mut replies, _requests) = connection_with_peer();
    conn.send_timing_ok(configure(), "configure hashing")
        .unwrap();
    replies
        .write_msg(&Response::Err("hash policy differs".into()))
        .unwrap();
    replies.write_msg(&Response::Stats(vec![])).unwrap();
    for _ in 0..2 {
        let error = conn.call(Request::Shutdown).unwrap_err();
        assert!(is_deferred_request_error(&error));
        assert_eq!(
            format!("{error:#}"),
            "configure hashing: hash policy differs"
        );
    }
}

#[test]
fn small_batches_start_without_waiting_for_a_configuration_reply() {
    use crate::tune::Meter;
    let configure = || Request::ConfigureHashing(crate::hashing::HashPolicy::default());
    let (mut conn, mut replies, mut requests) = connection_with_peer();
    conn.send_timing_ok(configure(), "configure").unwrap();
    let progress = crate::progress::Progress::new(false, false, None);
    // The configuration is unanswered: tracking must not wait for it.
    let scope = conn.track_small_batches(progress.clone()).unwrap().unwrap();
    conn.send(batch_progress::test_request(&[16])).unwrap();
    assert!(matches!(
        requests.read_msg::<Request>().unwrap(),
        Request::ConfigureHashing(_)
    ));
    assert!(matches!(
        requests.read_msg::<Request>().unwrap(),
        Request::PutSmallBatch(_)
    ));
    // Its `Ok` is not the batch's receipt.
    replies.write_msg(&Response::Ok).unwrap();
    replies
        .write_msg(&Response::PublishedBatch(vec![Ok(None)]))
        .unwrap();
    assert!(matches!(conn.recv().unwrap(), Response::PublishedBatch(_)));
    assert_eq!(scope.received_count(), 1);
    assert_eq!(Meter::bytes(&*progress), 16);
    scope.consume().unwrap();
    assert!(conn.take_timed_round_trip().is_some());

    // A reply the caller will take is still read before batches start.
    let (mut conn, mut replies, _requests) = connection_with_peer();
    let pending = conn.send_pending(Request::Shutdown).unwrap();
    replies.write_msg(&Response::Stats(vec![])).unwrap();
    let _scope = conn.track_small_batches(progress).unwrap().unwrap();
    assert!(conn.reply_arrived(&pending));
}

/// A peer that fails may have stopped to read before. Requests for digests can
/// then be stuck on their way, which must not keep the failure from being told.
#[test]
fn a_failed_tree_read_does_not_wait_for_its_requests() {
    use crate::diff::{OnRequest, Tree, Wanted, LOCAL_WINDOW};
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let watchdog = peer.try_clone().unwrap();
    let (rx, reader) = spawn_reader(Box::new(socket.try_clone().unwrap()), 4);
    let mut peer = FrameWriter::new(peer, false);
    peer.write_msg(&hello_ok()).unwrap();
    assert!(matches!(
        rx.recv().unwrap().unwrap().value,
        Response::HelloOk { .. }
    ));
    let mut conn = RemoteConn {
        batch_receipts: Default::default(),
        deferred: Default::default(),
        transport_stop: None,
        observation: Default::default(),
        child: None,
        approved_login: None,
        worker_setup: None,
        w: FrameWriter::new(Box::new(socket.try_clone().unwrap()), false),
        rx: Some(rx),
        replies: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        reader: Some(reader),
        label: "peer".into(),
        dead: false,
        given_up: Default::default(),
        rpc_observation: None,
        write_stream: None,
        peer: None,
        early_udp: None,
        data_socket: None,
        udp: None,
        named_socket: Some(socket),
        multiplexed_ssh: false,
        own_ssh: false,
        detached: false,
    };
    let root = crate::test_support::tempdir().unwrap();
    let (_ops, sources, _session) = crate::fsops::registered_source_worker(&[root.path()]);
    let tree = Tree {
        source: sources[0].clone(),
        mapped: None,
        path: b"tree".to_vec(),
        directory: true,
        ignore: Vec::new(),
        where_expression: None,
        expression_now: 0,
        digest: Some(crate::hashing::HashAlgorithm::Blake3),
        on_request: Some(OnRequest {
            window: LOCAL_WINDOW,
            unasked: 0,
        }),
    };
    // Should this hang after all, end it rather than the test run.
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let hung = std::thread::spawn(move || {
        let wait = std::time::Duration::from_secs(20);
        let hung = finished.recv_timeout(wait) == Err(std::sync::mpsc::RecvTimeoutError::Timeout);
        let _ = watchdog.shutdown(std::net::Shutdown::Both);
        hung
    });
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let asking = asked.clone();
    let failing = std::thread::spawn(move || {
        // Once no more requests fit in the socket.
        let mut before = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let now = asked.load(Ordering::Relaxed);
            if now > 0 && now == before {
                break;
            }
            before = now;
        }
        peer.write_msg(&Response::Err("disk on fire".into()))
            .unwrap();
        peer
    });
    let mut wants = move |_| {
        asking.fetch_add(1, Ordering::Relaxed);
        Ok(Wanted::Rows(vec![true; 1000]))
    };
    let error = conn.read_tree(tree, &mut wants, &mut |_| Ok(()));
    let error = format!("{:#}", error.unwrap_err());
    done.send(()).unwrap();
    assert!(!hung.join().unwrap(), "waited for the requests");
    assert_eq!(error, "peer: scan: disk on fire");
    assert!(conn.is_dead());
    drop(failing.join().unwrap());
}
