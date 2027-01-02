use crate::fsops;

fn metadata_writer() -> super::ObservedWriter<Vec<u8>> {
    use crate::proto::FrameWriter;
    let registry = std::sync::Arc::new(crate::transfer_observations::Registry::default());
    super::ObservedWriter {
        inner: FrameWriter::new(Vec::new(), false),
        actor: registry.actor("server"),
        registry,
        last: std::time::Instant::now(),
        enabled: false,
        socket: None,
        source_authority: None,
        destination_results: None,
        refused: false,
    }
}

fn long_link_entries(count: usize) -> Vec<crate::proto::Entry> {
    // Make the long names in memory so the temporary filesystem's path
    // and symlink limits do not determine the size of the test messages.
    let tree = crate::test_support::tempdir().unwrap();
    let link = tree.path().join("link");
    std::os::unix::fs::symlink("file", &link).unwrap();
    let entry = fsops::entry_from_meta(vec![], &link, &link.symlink_metadata().unwrap());
    let mut entry = entry.unwrap();
    entry.link = Some(b"dir/".repeat(464));
    let prefix = "dir/".repeat(511);
    let path = |i| format!("{prefix}{i:04}").into_bytes();
    let entries = (0..count)
        .map(|i| crate::proto::Entry {
            path: path(i),
            ..entry.clone()
        })
        .collect::<Vec<_>>();
    assert_eq!(entries[0].size_hint(), 4096);

    entries
}

#[test]
fn ordinary_scans_split_long_names_and_link_targets_in_order() {
    use crate::proto::{FrameReader, Response};
    use crate::scan::Batching;

    let entries = long_link_entries(2304);
    let mut writer = metadata_writer();
    writer
        .write_scan_batch(entries.clone(), Batching::Normal, &mut Vec::new())
        .unwrap();
    let data = writer.inner.into_inner().unwrap();
    let mut reader = FrameReader::new(data.as_slice());
    for expected in entries.chunks(1536) {
        let Response::ScanBatch(actual) = reader.read_msg::<Response>().unwrap() else {
            panic!("expected scan batch");
        };
        assert_eq!(actual.len(), expected.len());
        for (got, want) in actual.iter().zip(expected) {
            assert_eq!(got.path, want.path);
            assert_eq!(got.link, want.link);
        }
    }
    assert_eq!(
        reader.read_msg::<Response>().unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn compact_scans_fill_short_parts_across_batch_boundaries() {
    use crate::proto::{FrameReader, Response};
    use crate::scan::{Batching, FIRST_BATCH};

    // A one-byte difference can push one or two original batches over
    // the relay allowance. The split must carry across the 1,000th entry.
    let mut entries = long_link_entries(2 * FIRST_BATCH);
    for (bytes, count) in [
        (2097, 1000),
        (2098, 999),
        (2099, 999),
        (4194, 500),
        (4195, 499),
    ] {
        for (i, entry) in entries.iter_mut().enumerate() {
            entry.path = format!("f{i:06}").into_bytes();
            entry.link = Some(vec![b'x'; bytes - entry.path.len() - 192]);
            assert_eq!(entry.size_hint(), bytes);
        }
        let mut writer = metadata_writer();
        let mut tail = Vec::new();
        for batch in entries.chunks(FIRST_BATCH) {
            writer
                .write_scan_batch(batch.to_vec(), Batching::Compact, &mut tail)
                .unwrap();
        }
        assert!(tail.len() <= count);
        writer.flush_scan_tail(&mut tail).unwrap();
        let data = writer.inner.into_inner().unwrap();
        let mut reader = FrameReader::new(data.as_slice());
        for expected in entries.chunks(count) {
            let Response::ScanBatch(got) = reader.read_msg::<Response>().unwrap() else {
                panic!("expected scan batch");
            };
            assert!(got
                .iter()
                .map(|e| (&e.path, &e.link))
                .eq(expected.iter().map(|e| (&e.path, &e.link))));
        }
        assert_eq!(
            reader.read_msg::<Response>().unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
}

#[test]
fn long_ignored_names_arrive_in_order_before_the_count() {
    use crate::proto::{FrameReader, Response};
    let names = long_link_entries(3200)
        .into_iter()
        .map(|e| e.path)
        .collect::<Vec<_>>();
    let mut writer = metadata_writer();
    writer.write_ignored_paths(names.clone()).unwrap();
    writer
        .write_owned(Response::ScanIgnoredCount(names.len() as u64))
        .unwrap();
    let data = writer.inner.into_inner().unwrap();
    let mut reader = FrameReader::new(data.as_slice());
    let mut received = Vec::new();
    let mut parts = 0;
    let count = loop {
        match reader.read_msg::<Response>().unwrap() {
            Response::ScanIgnored(paths) => {
                parts += 1;
                received.extend(paths);
            }
            Response::ScanIgnoredCount(count) => break count,
            _ => panic!("expected ignored paths followed by the count"),
        }
    };
    assert_eq!(count, names.len() as u64);
    assert_eq!(parts, 2);
    assert_eq!(received, names);
}

#[test]
fn metadata_fit_uses_the_encoded_frame_boundary() {
    use crate::proto::{Response, SizeHint};
    let mut reply = Response::ScanBatch(long_link_entries(2048));
    let limit = reply.frame_limit();
    // Extend existing targets evenly. They already use two length bytes,
    // so each extra target byte adds exactly one byte to the frame.
    let extra = limit - 1 - postcard::to_allocvec(&reply).unwrap().len();
    for size in [limit - 1, limit, limit + 1] {
        let Response::ScanBatch(entries) = &mut reply else {
            unreachable!()
        };
        let count = entries.len();
        if size < limit {
            for (i, entry) in entries.iter_mut().enumerate() {
                let target = entry.link.as_mut().unwrap();
                target.resize(
                    target.len() + extra / count + usize::from(i < extra % count),
                    b'x',
                );
            }
        } else {
            entries[0].link.as_mut().unwrap().push(b'x');
        }
        assert_eq!(postcard::to_allocvec(&reply).unwrap().len(), size);
        assert_eq!(reply.oversized_metadata().unwrap(), size >= limit);
    }
}

#[test]
fn ordinary_destination_replies_defer_only_when_the_encoded_list_will_not_fit() {
    use crate::proto::{FrameReader, Response};

    let mut writer = metadata_writer();
    // Above the 6 MiB estimate, but still small enough for a single reply.
    let plan = |entries: Vec<crate::proto::Entry>| Response::BatchPlan {
        directories: Vec::new(),
        others: Some(entries.into_iter().map(Some).collect()),
    };
    writer.write_reply(plan(long_link_entries(1800))).unwrap();
    let entries = long_link_entries(2304);
    writer.write_reply(plan(entries.clone())).unwrap();
    // A reply to another request can be ahead of the follow-up stats.
    writer.write_reply(Response::Stats(vec![None])).unwrap();
    let mut stats = entries.iter().cloned().map(Some).collect::<Vec<_>>();
    stats.push(None);
    writer.write_reply(Response::Stats(stats)).unwrap();

    let data = writer.inner.into_inner().unwrap();
    let mut reader = FrameReader::new(data.as_slice());
    let mut read = || reader.read_msg::<Response>().unwrap();
    assert!(matches!(read(), Response::BatchPlan { others: Some(v), .. } if v.len() == 1800));
    assert!(matches!(read(), Response::BatchPlanDeferred));
    assert!(matches!(read(), Response::Stats(v) if matches!(v.as_slice(), [None])));
    let Response::StatsMore(mut first) = read() else {
        panic!("expected first stats")
    };
    let Response::Stats(last) = read() else {
        panic!("expected final stats")
    };
    first.extend(last);
    assert_eq!(first.len(), entries.len() + 1);
    assert!(first.pop().unwrap().is_none());
    for (item, expected) in first.into_iter().zip(&entries) {
        let got = item.unwrap();
        assert_eq!(got.path, expected.path);
        assert_eq!(got.link, expected.link);
    }
}

/// One place that can't be looked at changes nothing about how large an answer can be.
/// What failed counts as well.
#[test]
fn a_large_answer_with_something_unread_is_deferred_or_sent_in_parts() {
    use crate::proto::{FrameReader, Response};

    let error = |index, text: &str| (index, text.into());
    let plan = |entries: Vec<crate::proto::Entry>, unread| {
        let others = entries.into_iter().map(Some).collect();
        Response::batch_plan(Vec::new(), Some(others), unread)
    };
    let few = |index| vec![error(index, "why")];
    let many = |bytes: usize| -> Vec<_> {
        let errors = (0..1000).map(|index| error(index, &"x".repeat(bytes / 1000)));
        errors.collect()
    };
    let entries = long_link_entries(2304);
    let stats = |unread| {
        let mut stats: Vec<_> = entries.iter().cloned().map(Some).collect();
        stats.push(None);
        Response::stats(stats, unread)
    };
    let mut writer = metadata_writer();
    for reply in [
        plan(long_link_entries(1800), few(7)),
        plan(entries.clone(), few(7)),
        plan(long_link_entries(1000), many(5 << 20)),
        stats(few(2304)),
        stats(many(5 << 20)),
    ] {
        writer.write_reply(reply).unwrap();
    }
    let data = writer.inner.into_inner().unwrap();
    let mut reader = FrameReader::new(data.as_slice());
    let mut read = || reader.read_msg::<Response>().unwrap();
    assert!(
        matches!(read(), Response::BatchPlanUnread { others: Some(v), unread, .. }
        if v.len() == 1800 && unread.len() == 1)
    );
    assert!(matches!(read(), Response::BatchPlanDeferred));
    assert!(matches!(read(), Response::BatchPlanDeferred));
    let mut sent = 0;
    let unread = loop {
        match read() {
            Response::StatsMore(part) => sent += part.len(),
            Response::StatsUnread { entries, unread } => {
                sent += entries.len();
                break unread;
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!((sent, unread.len(), unread[0].0), (2305, 1, 2304));
    // That says enough about a destination where so much fails.
    assert!(matches!(read(), Response::EndpointError(_)));
}

#[test]
fn read_stream_shrinks_before_the_next_read_and_fences_late_updates() {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let reader = super::RequestReader {
        rx: Some(rx),
        thread: None,
        data_socket: None,
        named_socket: None,
        closed: Default::default(),
    };
    let send = |value| {
        tx.send(Ok(crate::wire_budget::Budgeted {
            value,
            hold: crate::wire_budget::Hold::new(),
        }))
        .unwrap();
    };
    let mut limit = 4096;
    send(super::Request::ShrinkReadStream { end: 2048 });
    send(super::Request::ShrinkReadStream { end: 1024 });
    assert!(!reader.stream_stopped(0, &mut limit, false).unwrap());
    assert_eq!(limit, 1024);

    // Even if a block straddled the new end, consume subsequent shrink
    // commands and wait for Stop; never issue another read or consume
    // the next stream's command. A zero limit cancels all future reads.
    send(super::Request::ShrinkReadStream { end: 0 });
    send(super::Request::StopReadStream);
    send(super::Request::Shutdown);
    assert!(reader.stream_stopped(2048, &mut limit, true).unwrap());
    assert_eq!(limit, 0);
    assert!(matches!(
        reader.recv().unwrap().unwrap().value,
        super::Request::Shutdown
    ));

    // Increasing a limit is a protocol error, not new read authority.
    send(super::Request::ShrinkReadStream { end: u64::MAX });
    assert!(reader.stream_stopped(2048, &mut limit, true).is_err());
    assert_eq!(limit, 0);
    drop(tx);
    assert!(reader.stream_stopped(2048, &mut limit, true).is_err());
}

use super::*;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn streaming_fence_survives_revocation_without_authorizing_more_writes() {
    let root = crate::test_support::tempdir().unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(root.path()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server_authority = authority.clone();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        serve(
            socket.try_clone().unwrap(),
            socket.try_clone().unwrap(),
            ServeSession {
                data_socket: Some(socket.into()),
                allow_tcp: true,
                checker: Some(Checker::Destination(server_authority)),
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
        .unwrap();
    });
    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = FrameReader::new(socket.try_clone().unwrap());
    let mut writer = FrameWriter::new(socket.try_clone().unwrap(), true);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: true,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::DestinationWorker {
                destination: None,
                copy_sources: Vec::new(),
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    let target = root.path().join("target");
    let copy_id = CopyId::default();
    writer
        .write_msg(&Request::Prepare {
            path: target.as_os_str().as_bytes().to_vec(),
            size: 4,
            inplace: false,
            copy_id,
            mode: 0o600,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Prepared(_)
    ));
    let write = |data: &[u8]| Request::WriteRange {
        path: target.as_os_str().as_bytes().to_vec(),
        inplace: false,
        copy_id,
        attempt: 0,
        off: 0,
        hash: fsops::content_digest(data),
        data: data.to_vec().into(),
    };
    writer.write_msg(&write(b"keep")).unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Ok
    ));
    let partial = fsops::partial_path(&target, &copy_id).unwrap();
    assert_eq!(std::fs::read(&partial).unwrap(), b"keep");
    authority.close_control();
    for _ in 0..2 {
        writer.write_msg(&write(b"lost")).unwrap();
        assert!(
            matches!(reader.read_msg::<Response>().unwrap(), Response::Err(error) if error.contains("closed"))
        );
        writer.write_msg(&Request::WriteStreamFence).unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::WriteStreamDone
        ));
    }
    socket.shutdown(std::net::Shutdown::Both).unwrap();
    server.join().unwrap();
    assert_eq!(std::fs::read(&partial).unwrap(), b"keep");
    assert!(!target.exists(), "revoked writes must not publish the file");
}

/// The coordinator's end of one connection to a restricted receiver.
struct RestrictedPeer {
    reader: FrameReader<TcpStream>,
    writer: FrameWriter<TcpStream>,
    /// The receiver's signed results, which come ahead of its replies.
    results: Vec<Vec<u8>>,
}

impl RestrictedPeer {
    /// Connect as the copy's control, as over SSH, or as one of its workers.
    fn connect(authority: &Arc<crate::restricted::RestrictedAuthority>, control: bool) -> Self {
        let (socket, served) = tcp_test_pair();
        let authority = authority.clone();
        std::thread::spawn(move || {
            serve(
                served.try_clone().unwrap(),
                served.try_clone().unwrap(),
                ServeSession {
                    data_socket: (!control).then(|| served.into()),
                    over_ssh: control,
                    checker: Some(Checker::Destination(authority)),
                    ..ServeSession::new(DescriptorSessionSlot::default())
                },
            )
        });
        let mut peer = Self {
            reader: FrameReader::new(socket.try_clone().unwrap()),
            writer: FrameWriter::new(socket, true),
            results: Vec::new(),
        };
        let mut hello = tcp_test_hello(b"");
        if let (true, Request::Hello { role, .. }) = (control, &mut hello) {
            *role = ConnectionRole::Control;
        }
        assert!(matches!(peer.ask(hello), Response::HelloOk { .. }));
        peer
    }

    fn ask(&mut self, request: Request) -> Response {
        self.writer.write_msg(&request).unwrap();
        loop {
            match self.reader.read_msg().unwrap() {
                Response::DestinationResults(frame) => self.results.push(frame),
                reply => return reply,
            }
        }
    }
}

fn small_put(path: &Path, data: &[u8]) -> Request {
    Request::PutSmallBatch(vec![SmallPut {
        path: path.as_os_str().as_bytes().to_vec(),
        copy_id: [1; 16],
        data: data.to_vec(),
        hash: fsops::content_digest(data),
        meta: Meta {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 1_600_000_000,
            mtime_nsec: 0,
            inode_metadata: None,
        },
        flags: flags::RECEIVER_MODE | flags::TIMES,
        inplace: false,
        condition: TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    }])
}

/// A small copy between two servers sends its files over the connection that
/// planned it. A restricted receiver holds them there to all that it holds a
/// data connection to, and reports the same of them.
#[test]
fn a_restricted_control_connection_is_held_to_what_a_worker_is() {
    let run = |control: bool| {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::write(root.join("beside"), b"kept").unwrap();
        // Ten bytes in two files.
        let (authority, mut reader) =
            crate::restricted::tests::recorded_test_authority(&root, 10, 2);
        let authority = Arc::new(authority);
        let mut peer = RestrictedPeer::connect(&authority, control);
        let mut answers = Vec::new();
        let mut put =
            |peer: &mut RestrictedPeer, name: &str, data: &[u8], refusal: Option<&str>| {
                let answer = peer.ask(small_put(&root.join(name), data));
                match (&answer, refusal) {
                    (Response::Applied(files), None) => {
                        assert!(matches!(files[..], [Ok(_)]), "{name}: {files:?}")
                    }
                    (Response::Err(error), Some(refusal)) => {
                        assert!(error.contains(refusal), "{name}: {error}")
                    }
                    _ => panic!("control={control} {name}: {answer:?}"),
                }
                let shown = format!("{answer:?}");
                answers.push(shown.replace(root.to_str().unwrap(), "ROOT"));
            };
        // Outside the destination, or under a name like it.
        put(&mut peer, "beside", b"x", Some("outside"));
        put(&mut peer, "target2", b"x", Some("outside"));
        put(
            &mut peer,
            "target/../beside",
            b"x",
            Some("noncanonical path"),
        );
        // Too large, then too large for what is left, then one file too many.
        put(&mut peer, "target/large", b"eleven byte", Some("limit"));
        put(&mut peer, "target/first", b"12345678", None);
        put(&mut peer, "target/second", b"123", Some("total-byte limit"));
        put(&mut peer, "target/second", b"12", None);
        put(&mut peer, "target/third", b"", Some("entry limit"));
        // Nothing after the copy has ended, or after it is cut off.
        let sent = std::mem::take(&mut peer.results);
        let results = crate::restricted::tests::finish_results_after(&authority, &mut reader, sent);
        put(
            &mut peer,
            "target/first",
            b"",
            Some("its results have ended"),
        );
        authority.close_control();
        put(&mut peer, "target/first", b"", Some("closed or expired"));

        let read = |name: &str| std::fs::read(root.join(name)).unwrap();
        assert_eq!(read("beside"), b"kept");
        assert_eq!(read("target/first"), b"12345678");
        assert_eq!(read("target/second"), b"12");
        let mut found: Vec<_> = [&root, &root.join("target")]
            .into_iter()
            .flat_map(|directory| std::fs::read_dir(directory).unwrap())
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        found.sort();
        assert_eq!(found, ["beside", "first", "second", "target"]);
        let totals = &results.totals;
        assert_eq!(
            (totals.files_transferred, totals.bytes_transferred),
            (2, 10)
        );
        assert_eq!((totals.failed, totals.refused), (0, 6));
        (answers, results.changes(), format!("{totals:?}"))
    };
    assert_eq!(run(true), run(false));
}

/// The final metadata of a new destination directory goes behind its last
/// files, for the directory that the copy created: not for another that has
/// taken its name, and not once a file was refused.
#[test]
fn metadata_behind_files_is_for_the_directory_that_the_copy_created() {
    use std::os::unix::fs::MetadataExt;
    for (replaced, refused) in [(false, false), (true, false), (false, true)] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let created = std::fs::metadata(&target).unwrap();
        let (authority, mut reader) =
            crate::restricted::tests::recorded_test_authority(&root, 10, 2);
        let authority = Arc::new(authority);
        let mut peer = RestrictedPeer::connect(&authority, true);
        if replaced {
            std::fs::rename(&target, root.join("moved")).unwrap();
            std::fs::create_dir(&target).unwrap();
        }
        let data: &[u8] = if refused { b"eleven byte" } else { b"new" };
        let answer = peer.ask(small_put(&target.join("file"), data));
        assert_eq!(matches!(answer, Response::Err(_)), refused, "{answer:?}");
        let answer = peer.ask(Request::ApplyAfterFiles {
            ops: vec![Op::SetMeta {
                path: target.as_os_str().as_bytes().to_vec(),
                meta: Meta {
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    mtime: 1_500_000_000,
                    mtime_nsec: 0,
                    inode_metadata: None,
                },
                flags: flags::TIMES,
                condition: TargetCondition::Matches {
                    dev: created.dev(),
                    ino: created.ino(),
                },
                directory: true,
            }],
        });
        match &answer {
            Response::NotApplied => assert!(refused),
            Response::Applied(changes) => {
                assert!(!refused);
                assert_eq!(matches!(changes[..], [Err(_)]), replaced, "{changes:?}");
            }
            _ => panic!("{answer:?}"),
        }
        let set = std::fs::metadata(&target).unwrap().mtime() == 1_500_000_000;
        assert_eq!(set, !replaced && !refused);
        let results =
            crate::restricted::tests::finish_results_after(&authority, &mut reader, peer.results);
        assert_eq!(results.totals.failed, u64::from(replaced));
        assert_eq!(results.totals.refused, u64::from(refused));
    }
}

/// What a server writes waits while `shut` is locked.
#[derive(Default)]
struct Gate {
    shut: std::sync::Mutex<()>,
    reached: AtomicBool,
}

struct Gated(TcpStream, Arc<Gate>);

impl Write for Gated {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.1.reached.store(true, Ordering::SeqCst);
        drop(self.1.shut.lock());
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

struct TestWorker {
    reader: FrameReader<TcpStream>,
    writer: FrameWriter<TcpStream>,
    number: u64,
    server: std::thread::JoinHandle<anyhow::Result<()>>,
}

impl TestWorker {
    fn new(authority: &Arc<crate::restricted::RestrictedAuthority>, gate: &Arc<Gate>) -> Self {
        static NUMBERS: AtomicU32 = AtomicU32::new(1);
        let number = NUMBERS.fetch_add(1, Ordering::Relaxed);
        let mut worker = Self::unanswered(authority, gate, number.into());
        let answer = worker.reader.read_msg::<Response>().unwrap();
        assert!(matches!(answer, Response::HelloOk { .. }), "{answer:?}");
        worker
    }

    /// One whose client has not seen the answer to its Hello yet.
    fn unanswered(
        authority: &Arc<crate::restricted::RestrictedAuthority>,
        gate: &Arc<Gate>,
        its_number: u64,
    ) -> Self {
        let (socket, served) = tcp_test_pair();
        let (authority, gate) = (authority.clone(), gate.clone());
        let server = std::thread::spawn(move || {
            serve(
                served.try_clone().unwrap(),
                Gated(served.try_clone().unwrap(), gate),
                ServeSession {
                    data_socket: Some(served.into()),
                    checker: Some(Checker::Destination(authority)),
                    ..ServeSession::new(DescriptorSessionSlot::default())
                },
            )
        });
        let reader = FrameReader::new(socket.try_clone().unwrap());
        let mut writer = FrameWriter::new(socket, true);
        let mut hello = tcp_test_hello(b"");
        if let Request::Hello { number, .. } = &mut hello {
            *number = Some(its_number);
        }
        writer.write_msg(&hello).unwrap();
        Self {
            reader,
            writer,
            number: its_number,
            server,
        }
    }

    fn wait_until(&self, what: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !what() {
            assert!(!self.server.is_finished() && Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Hold the first request of a kind from when the first of these files exists
/// until the second does.
#[cfg(debug_assertions)]
fn hold_request(kind: &str, directory: &Path) -> [PathBuf; 2] {
    let files = ["ready", "go-on"].map(|name| directory.join(name));
    std::env::set_var("SYQ_TEST_HOLD_REQUEST", kind);
    std::env::set_var("SYQ_TEST_HOLD_REQUEST_READY_FILE", &files[0]);
    std::env::set_var("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", &files[1]);
    files
}

/// What arrived on it before is done again over another connection.
#[cfg(debug_assertions)]
#[test]
fn a_worker_that_was_given_up_ends_its_change_and_makes_no_other() {
    // A restricted receiver takes whole blocks of this size.
    const BLOCK: usize = crate::proto::MIN_HASH_BLOCK_BYTES as usize;
    let (old, new) = ([b'o'; BLOCK], [b'n'; BLOCK]);
    let root = crate::test_support::tempdir().unwrap();
    let markers = crate::test_support::tempdir().unwrap();
    let [ready, go_on] = hold_request("write", markers.path());
    let authority = crate::restricted::tests::time_preserving_test_authority(root.path());
    let authority = Arc::new(authority);
    let connect = || TestWorker::new(&authority, &Arc::default());
    let target = root.path().join("target");
    let path = target.as_os_str().as_bytes().to_vec();
    let copy_id = CopyId::default();
    let write = |off, data: &[u8]| Request::WriteRange {
        path: path.clone(),
        inplace: false,
        copy_id,
        attempt: 0,
        off,
        hash: fsops::content_digest(data),
        data: data.to_vec().into(),
    };

    let mut slow = connect();
    slow.writer
        .write_msg(&Request::Prepare {
            path: path.clone(),
            size: 2 * BLOCK as u64,
            inplace: false,
            copy_id,
            mode: 0o600,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        })
        .unwrap();
    let prepared = slow.reader.read_msg::<Response>().unwrap();
    assert!(matches!(prepared, Response::Prepared(_)), "{prepared:?}");
    slow.writer.write_msg(&write(0, &old)).unwrap();
    slow.writer.write_msg(&write(BLOCK as u64, &old)).unwrap();
    slow.wait_until(|| ready.exists());

    let mut other = connect();
    let gave_up = Request::GaveUp(vec![slow.number]);
    other.writer.write_msg(&gave_up).unwrap();
    other.writer.write_msg(&write(0, &new)).unwrap();
    other.wait_until(|| given_up::is_given_up(slow.number));
    let partial = fsops::partial_path(&target, &copy_id).unwrap();
    assert!(std::fs::read(&partial).unwrap() == [0; 2 * BLOCK]);
    std::fs::write(&go_on, b"").unwrap();
    // Its client may have lost only the source, and still listen.
    for worker in [&mut other, &mut slow] {
        let written = worker.reader.read_msg::<Response>().unwrap();
        assert!(matches!(written, Response::Ok), "{written:?}");
    }
    slow.server.join().unwrap().unwrap();
    assert!(std::fs::read(&partial).unwrap() == [new, [0; BLOCK]].concat());
}

/// A client can begin to use a connection before that is answered, and give it up. All
/// of it can still arrive after others have done its work.
#[test]
fn a_connection_that_arrives_after_it_was_given_up_changes_nothing() {
    let root = crate::test_support::tempdir().unwrap();
    let authority = crate::restricted::tests::time_preserving_test_authority(root.path());
    let authority = Arc::new(authority);
    let target = root.path().join("target");
    let put = |data: &[u8]| small_put(&target, data);
    let mut other = TestWorker::new(&authority, &Arc::default());
    let late = u64::MAX;
    let gave_up = Request::GaveUp(vec![late]);
    other.writer.write_msg(&gave_up).unwrap();
    other.writer.write_msg(&put(b"new")).unwrap();
    let written = other.reader.read_msg::<Response>().unwrap();
    assert!(matches!(written, Response::Applied(_)), "{written:?}");
    assert_eq!(std::fs::read(&target).unwrap(), b"new");

    let mut worker = TestWorker::unanswered(&authority, &Arc::default(), late);
    // The server may have ended it already.
    let _ = worker.writer.write_msg(&put(b"old"));
    assert!(worker.reader.read_msg::<Response>().is_err());
    let error = worker.server.join().unwrap().unwrap_err();
    assert!(error.to_string().contains("gave this connection up"));
    assert_eq!(std::fs::read(&target).unwrap(), b"new");
}

/// A client that still listens would blame the file for it.
#[cfg(debug_assertions)]
#[test]
fn a_request_that_was_cut_short_gets_no_answer() {
    let root = crate::test_support::tempdir().unwrap();
    let markers = crate::test_support::tempdir().unwrap();
    let [ready, go_on] = hold_request("file-hash", markers.path());
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(root.path()));
    let target = root.path().join("target");
    std::fs::write(&target, b"contents").unwrap();
    let hash = Request::FileHash {
        path: target.as_os_str().as_bytes().to_vec(),
        source: None,
    };
    let [mut slow, mut other] = [(); 2].map(|()| TestWorker::new(&authority, &Arc::default()));
    slow.writer.write_msg(&hash).unwrap();
    slow.wait_until(|| ready.exists());
    let gave_up = Request::GaveUp(vec![slow.number]);
    other.writer.write_msg(&gave_up).unwrap();
    other.writer.write_msg(&hash).unwrap();
    other.wait_until(|| given_up::is_given_up(slow.number));
    std::fs::write(&go_on, b"").unwrap();
    let answer = other.reader.read_msg::<Response>().unwrap();
    assert!(matches!(answer, Response::FileHash { .. }), "{answer:?}");
    let answer = slow.reader.read_msg::<Response>();
    assert!(answer.is_err(), "{answer:?}");
    slow.server.join().unwrap().unwrap();
}

/// A client that is gone may never take its reply.
#[test]
fn a_worker_that_waits_to_reply_holds_nobody_up() {
    let root = crate::test_support::tempdir().unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(root.path()));
    let probe = |name: &str| Request::StatMany {
        paths: vec![root.path().join(name).as_os_str().as_bytes().to_vec()],
        sources: None,
        follow: false,
    };
    let mut other = TestWorker::new(&authority, &Arc::default());
    // The authority is for the target alone.
    let (carried_out, refused) = (probe("target"), probe("other"));
    for request in [&carried_out, &refused, &Request::TransportStats] {
        let gate = Arc::<Gate>::default();
        let mut lost = TestWorker::new(&authority, &gate);
        let shut = gate.shut.lock().unwrap();
        gate.reached.store(false, Ordering::SeqCst);
        lost.writer.write_msg(request).unwrap();
        lost.wait_until(|| gate.reached.load(Ordering::SeqCst));

        let gave_up = Request::GaveUp(vec![lost.number]);
        other.writer.write_msg(&gave_up).unwrap();
        other.writer.write_msg(&carried_out).unwrap();
        let reply = other.reader.read_msg::<Response>();
        let answered = matches!(&reply, Ok(reply) if !matches!(reply, Response::Err(_)));
        assert!(answered, "{request:?}: {reply:?}");
        drop(shut);
        let reply = lost.reader.read_msg::<Response>().unwrap();
        let was_refused = matches!(reply, Response::Err(_));
        assert_eq!(was_refused, std::ptr::eq(request, &refused), "{reply:?}");
        drop((lost.reader, lost.writer));
        lost.server.join().unwrap().unwrap();
    }
}

#[test]
fn a_restricted_connection_with_a_streamed_patch_open_carries_nothing_else() {
    let root = crate::test_support::tempdir().unwrap();
    let target = root.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let block = MIN_HASH_BLOCK_BYTES;
    let len = 8 * block;
    let old: Vec<u8> = (0..len).map(|i| (i % 229) as u8).collect();
    let mut new = old.clone();
    new[..3 * block as usize].fill(2);
    for name in ["published", "dropped"] {
        std::fs::write(target.join(name), &old).unwrap();
    }
    let authority = Arc::new(crate::restricted::tests::time_preserving_test_authority(
        root.path(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server_authority = authority.clone();
    let server = std::thread::spawn(move || {
        // One connection publishes a patch; the next closes with one open.
        for _ in 0..2 {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            serve(
                socket.try_clone().unwrap(),
                socket.try_clone().unwrap(),
                ServeSession {
                    data_socket: Some(socket.into()),
                    allow_tcp: true,
                    checker: Some(Checker::Destination(server_authority.clone())),
                    ..ServeSession::new(DescriptorSessionSlot::default())
                },
            )
            .unwrap();
        }
    });
    let connect = || {
        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let reader = FrameReader::new(socket.try_clone().unwrap());
        // The signed grant compresses its transport.
        let mut writer = FrameWriter::new(socket.try_clone().unwrap(), true);
        writer
            .write_msg(&Request::Hello {
                udp: None,
                compress: true,
                debug: false,
                token: Vec::new(),
                role: ConnectionRole::DestinationWorker {
                    destination: None,
                    copy_sources: Vec::new(),
                },
                number: None,
                retire_udp: false,
            })
            .unwrap();
        (socket, reader, writer)
    };
    let policy = crate::hashing::HashPolicy::default();
    // Each patch reuses the blocks its file still holds.
    let patch = |name: &str, existing: &ExistingHashes| SmallPatch {
        path: target.join(name).as_os_str().as_bytes().to_vec(),
        copy_id: [7; 16],
        len,
        block,
        reuse: new
            .chunks(block as usize)
            .zip(&existing.hashes)
            .map(|(chunk, old)| (policy.algorithm.hash(chunk) == *old).then_some(*old))
            .collect(),
        data: Vec::new(),
        hash: [0; 32],
        basis: existing.fingerprint,
        meta: Meta {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 1_600_000_000,
            mtime_nsec: 0,
            inode_metadata: None,
        },
        flags: flags::RECEIVER_MODE | flags::TIMES,
        unchanged_flags: flags::RECEIVER_MODE | flags::TIMES,
        condition: TargetCondition::Any,
        update_in_place: false,
        keep_only: false,
        expected_hash: None,
        replace: false,
    };
    let new_data = new[..3 * block as usize].to_vec();
    let piece = |data: &[u8]| Request::PatchData {
        data: data.to_vec().into(),
        hash: policy.payload_algorithm().hash(data),
    };
    let sidecars = || {
        std::fs::read_dir(&target)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".syq-tmp.")
            })
            .count()
    };
    let exchange = |reader: &mut FrameReader<TcpStream>,
                    writer: &mut FrameWriter<TcpStream>,
                    request: &Request| {
        writer.write_msg(request).unwrap();
        reader.read_msg::<Response>().unwrap()
    };
    let hash_existing =
        |reader: &mut FrameReader<TcpStream>, writer: &mut FrameWriter<TcpStream>, name: &str| {
            let request = Request::HashExistingBatch {
                block,
                files: vec![ExistingRead {
                    path: target.join(name).as_os_str().as_bytes().to_vec(),
                    len,
                    condition: TargetCondition::Any,
                }],
                batch: 0,
                check_only: false,
            };
            match exchange(reader, writer, &request) {
                Response::ExistingHashes(mut existing) => existing.pop().unwrap().unwrap(),
                other => panic!("unexpected hash response {other:?}"),
            }
        };

    let (socket, mut reader, mut writer) = connect();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    let existing = hash_existing(&mut reader, &mut writer, "published");
    let begin = Request::PatchBegin {
        patch: Box::new(patch("published", &existing)),
        data_len: new_data.len() as u64,
        compared_in: 0,
    };
    assert!(matches!(
        exchange(&mut reader, &mut writer, &begin),
        Response::Ok
    ));
    assert_eq!(authority.in_flight(), 1);
    // Until the patch ends, nothing but its pieces and end is authorized
    // or executed, a second begin included.
    for request in [
        begin.clone(),
        Request::HashExistingBatch {
            block,
            files: Vec::new(),
            batch: 0,
            check_only: false,
        },
        Request::WriteStreamFence,
    ] {
        let reply = exchange(&mut reader, &mut writer, &request);
        assert!(
            matches!(&reply, Response::Err(error) if error == crate::fsops::OPEN_PATCH_STREAM),
            "{request:?}: {reply:?}"
        );
    }
    assert_eq!(authority.in_flight(), 1);
    for chunk in new_data.chunks(block as usize) {
        assert!(matches!(
            exchange(&mut reader, &mut writer, &piece(chunk)),
            Response::Ok
        ));
    }
    let reply = exchange(
        &mut reader,
        &mut writer,
        &Request::PatchEnd { commit: true },
    );
    assert!(
        matches!(&reply, Response::PatchedBatch(outcome) if outcome == &vec![Ok(SmallPatched { kept: None, identity: None, replaced: None })]),
        "{reply:?}"
    );
    assert_eq!(authority.in_flight(), 0);
    assert_eq!(std::fs::read(target.join("published")).unwrap(), new);
    // Pieces and ends without a begin are refused.
    for request in [
        piece(&new_data[..block as usize]),
        Request::PatchEnd { commit: true },
    ] {
        let reply = exchange(&mut reader, &mut writer, &request);
        assert!(
            matches!(&reply, Response::Err(error) if error.contains("no streamed patch is open")),
            "{reply:?}"
        );
    }
    socket.shutdown(std::net::Shutdown::Both).unwrap();

    // A connection that closes with a patch open removes its stage and
    // settles it.
    let (socket, mut reader, mut writer) = connect();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    let existing = hash_existing(&mut reader, &mut writer, "dropped");
    let begin = Request::PatchBegin {
        patch: Box::new(patch("dropped", &existing)),
        data_len: new_data.len() as u64,
        compared_in: 0,
    };
    assert!(matches!(
        exchange(&mut reader, &mut writer, &begin),
        Response::Ok
    ));
    assert!(matches!(
        exchange(
            &mut reader,
            &mut writer,
            &piece(&new_data[..block as usize])
        ),
        Response::Ok
    ));
    assert_eq!(sidecars(), 1);
    socket.shutdown(std::net::Shutdown::Both).unwrap();
    server.join().unwrap();
    assert_eq!(sidecars(), 0);
    assert_eq!(authority.in_flight(), 0);
    assert_eq!(std::fs::read(target.join("dropped")).unwrap(), old);
}

// A local copy's receiver must not open its data port to the network.
#[test]
fn local_receiver_data_listeners_bind_loopback_only() {
    let (port, listeners) = bind_data_listeners(0, 0, true).unwrap();
    let bound: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    assert_eq!(bound, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]);
}

#[test]
fn data_listeners_share_one_port_across_families() {
    let (port, listeners) = bind_data_listeners(0, 0, false).unwrap();
    assert_ne!(port, 0);
    let ports: Vec<u16> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    assert!(ports.iter().all(|p| *p == port), "{ports:?} != {port}");
    for listener in &listeners {
        let local = listener.local_addr().unwrap();
        let target: SocketAddr = if local.is_ipv4() {
            (Ipv4Addr::LOCALHOST, port).into()
        } else {
            (Ipv6Addr::LOCALHOST, port).into()
        };
        TcpStream::connect_timeout(&target, Duration::from_secs(2))
            .unwrap_or_else(|e| panic!("connect {target}: {e}"));
    }
}

struct ExitObserved<R> {
    inner: R,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl<R: Read> Read for ExitObserved<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl<R> Drop for ExitObserved<R> {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A request that compresses to a small fraction of its size.
fn compressed_request() -> Vec<u8> {
    let request = Request::ListDir {
        directory: vec![b'a'; 1 << 20],
        prefix: Vec::new(),
        limit: 1,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        confined_root: None,
        detailed: false,
        follow_final_symlinks: true,
    };
    let mut bytes = Vec::new();
    FrameWriter::new(&mut bytes, true)
        .write_msg(&request)
        .unwrap();
    assert!(bytes.len() < 64 << 10, "the request was not compressed");
    bytes
}

/// A request as two zstd frames in one body: nothing tells the reader what
/// it decodes to before it decodes it.
fn concatenated_zstd_frame(request: &Request) -> Vec<u8> {
    let payload = postcard::to_stdvec(request).unwrap();
    let mut body = zstd::bulk::compress(&[], 1).unwrap();
    body.extend(zstd::bulk::compress(&payload, 1).unwrap());
    let mut frame = u32::try_from(body.len() + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    frame.push(crate::compression::ZSTD);
    frame.extend(body);
    frame
}

/// A request as one zstd frame that declares what it decodes to.
fn zstd_frame(request: &Request) -> Vec<u8> {
    let body = zstd::bulk::compress(&postcard::to_stdvec(request).unwrap(), 1).unwrap();
    let mut frame = u32::try_from(body.len() + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    frame.push(crate::compression::ZSTD);
    frame.extend(body);
    frame
}

/// A reader charging a full private allowance, so its next compressed frame
/// waits for room.
fn waiting_reader(
    tcp_socket: Option<TcpStream>,
    named_socket: Option<std::os::unix::net::UnixStream>,
    input: impl Read + Send + 'static,
) -> (RequestReader, crate::wire_budget::Expansion) {
    let budget = Arc::new(crate::wire_budget::ExpansionBudget::with_limit(1 << 20));
    let full = crate::wire_budget::Expansion::reserve(&budget, 1 << 20, &|| false).unwrap();
    let reader = RequestReader::spawn_charged(
        FrameReader::new(input),
        tcp_socket.map(Into::into),
        named_socket,
        Default::default(),
        None,
        None,
        budget,
    )
    .unwrap();
    assert!(matches!(
        reader
            .rx
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_millis(300)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    (reader, full)
}

/// A frame waiting for room stops waiting when its peer hangs up, although
/// the room it waits for is still held.
#[test]
fn a_frame_waiting_for_room_stops_when_its_peer_hangs_up() {
    let (mut client, server) = tcp_test_pair();
    client.write_all(&compressed_request()).unwrap();
    let (reader, _full) = waiting_reader(
        Some(server.try_clone().unwrap()),
        None,
        server.try_clone().unwrap(),
    );
    drop(client);
    match reader
        .rx
        .as_ref()
        .unwrap()
        .recv_timeout(Duration::from_secs(5))
    {
        Ok(Err(error)) => assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "{error}"),
        other => panic!("the reader kept waiting after its peer hung up: {other:?}"),
    }
}

/// The server closing a connection ends its reader's wait for room, so
/// tearing the connection down does not wait for room to free.
#[test]
fn dropping_a_request_reader_ends_its_wait_for_room() {
    let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    client.write_all(&compressed_request()).unwrap();
    let (reader, _full) = waiting_reader(None, Some(server.try_clone().unwrap()), server);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(reader);
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("dropping the reader waited for room");
    // The peer stayed connected throughout.
    drop(client);
}

/// A read stream lasts until its Stop arrives on the same connection. Its
/// request must not keep decompression room that the Stop needs, or the two
/// wait for each other.
#[test]
fn a_read_stream_does_not_hold_room_its_stop_needs() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let selected = crate::test_support::tempdir().unwrap();
    let marker = selected.path().join("marker");
    std::fs::write(&marker, b"marker").unwrap();
    let descriptor_session = DescriptorSessionSlot::default();
    let ticket = descriptor_session
        .register(std::fs::File::open(selected.path()).unwrap())
        .unwrap();
    let selection = RegisteredPath::new(ticket.root_id(), Vec::new()).unwrap();
    let source = RegisteredSourceRoot {
        filesystem: None,
        selection: selection.clone(),
        ticket,
        leaf_ticket: None,
        expected_leaf: None,
        directory_mode: None,
        followed_link: None,
    };
    // Leave room for one frame of unknown decoded size, not two.
    let _occupied = crate::wire_budget::Expansion::reserve(
        &crate::wire_budget::ExpansionBudget::shared(),
        crate::wire_budget::EXPANSION_LIMIT - MAX_FRAME - (1 << 20),
        &|| false,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        serve(
            socket.try_clone().unwrap(),
            socket.try_clone().unwrap(),
            ServeSession {
                data_socket: Some(socket.into()),
                allow_tcp: true,
                ..ServeSession::new(descriptor_session)
            },
        )
    });
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut writer = FrameWriter::new(socket.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(socket.try_clone().unwrap());
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::SourceWorker {
                roots: vec![source],
                send_budget: None,
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    let stream = |path: Vec<u8>| {
        Request::ReadStream(ReadStreamRequest {
            path,
            source: Some(selection.join(b"marker").unwrap()),
            attempt: 0,
            off: 0,
            end: 6,
            block: 512,
        })
    };
    // A small request that decodes to no more than it arrived as, and one
    // whose long, compressible path really expands: what it added stays
    // charged after decoding unless the stream releases it.
    for frame in [
        concatenated_zstd_frame(&stream(Vec::new())),
        zstd_frame(&stream(vec![b'a'; 6 << 20])),
    ] {
        socket.write_all(&frame).unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Ok
        ));
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Block { data, .. } if data == b"marker"
        ));
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::ReadStreamDone
        ));
        socket
            .write_all(&concatenated_zstd_frame(&Request::StopReadStream))
            .unwrap();
        // The socket's read deadline fails the test if the Stop waits.
        writer
            .write_msg(&Request::ReadRange {
                path: Vec::new(),
                source: Some(selection.join(b"marker").unwrap()),
                attempt: 0,
                off: 0,
                len: 6,
            })
            .unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Block { data, .. } if data == b"marker"
        ));
    }
    drop((writer, reader));
    socket.shutdown(std::net::Shutdown::Both).unwrap();
    server.join().unwrap().unwrap();
}

/// A peer's compressed requests hold what decompression added to them in
/// the shared allowance while they are queued and served.
#[test]
fn queued_requests_hold_what_decompression_added() {
    let bytes = compressed_request();
    let reader = RequestReader::spawn(
        FrameReader::new(std::io::Cursor::new(bytes)),
        None,
        None,
        Default::default(),
        None,
        None,
    )
    .unwrap();
    let queued = reader.recv().unwrap().unwrap();
    assert!(queued
        .hold
        .expansion_bytes()
        .is_some_and(|bytes| bytes > 900 << 10));
}

#[test]
fn tcp_server_joins_request_reader_on_shutdown() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let selected = crate::test_support::tempdir().unwrap();
    let marker = selected.path().join("marker");
    std::fs::write(&marker, b"marker").unwrap();
    std::fs::File::create(selected.path().join("stream-large"))
        .unwrap()
        .set_len(8 << 20)
        .unwrap();
    let descriptor_session = DescriptorSessionSlot::default();
    let ticket = descriptor_session
        .register(std::fs::File::open(selected.path()).unwrap())
        .unwrap();
    let selection = RegisteredPath::new(ticket.root_id(), Vec::new()).unwrap();
    let source = RegisteredSourceRoot {
        filesystem: None,
        selection: selection.clone(),
        ticket,
        leaf_ticket: None,
        expected_leaf: None,
        directory_mode: None,
        followed_link: None,
    };
    let server_session = descriptor_session.clone();
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = dropped.clone();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        serve(
            ExitObserved {
                inner: socket.try_clone().unwrap(),
                dropped: observed,
            },
            socket.try_clone().unwrap(),
            ServeSession {
                data_socket: Some(socket.into()),
                allow_tcp: true,
                ..ServeSession::new(server_session)
            },
        )
        .unwrap();
    });

    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut writer = FrameWriter::new(socket.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(socket);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::SourceWorker {
                roots: vec![source],
                send_budget: None,
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    writer
        .write_msg(&Request::Scan {
            root: selected.path().as_os_str().as_bytes().to_vec(),
            source: None,
            follow_root: false,
            ignore: Vec::new(),
            report_ignored: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(error) if error.contains("omitted its registered source reference")
    ));
    writer
        .write_msg(&Request::Apply {
            ops: vec![Op::Unlink {
                path: marker.as_os_str().as_bytes().to_vec(),
            }],
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(error) if error.contains("not valid on a source worker")
    ));
    assert_eq!(std::fs::read(&marker).unwrap(), b"marker");
    writer
        .write_msg(&Request::StatMany {
            paths: vec![selected.path().as_os_str().as_bytes().to_vec()],
            sources: None,
            follow: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::EndpointError(error)
            if error.as_str().contains("omitted its registered source references")
    ));
    writer
        .write_msg(&Request::ReadRange {
            // This contradictory spelling is diagnostic only; the
            // registered source reference is the read authority.
            path: b"/not/the/source/marker".to_vec(),
            source: Some(selection.join(b"marker").unwrap()),
            attempt: 0,
            off: 0,
            len: 6,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Block { data, .. } if data == b"marker"
    ));
    writer
        .write_msg(&Request::ReadRange {
            path: selected
                .path()
                .join("marker")
                .as_os_str()
                .as_bytes()
                .to_vec(),
            source: None,
            attempt: 0,
            off: 0,
            len: 6,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::EndpointError(error) if error.message.contains("omitted")
    ));
    // Streaming must retain the same source capability checks, including
    // after an error and after stopping an interval early.
    for (source, end, expected_error) in [
        (Some(selection.join(b"marker").unwrap()), 6, false),
        (None, 6, true),
        (Some(selection.join(b"marker").unwrap()), 4096, true),
    ] {
        writer
            .write_msg(&Request::ReadStream(ReadStreamRequest {
                path: marker.as_os_str().as_bytes().to_vec(),
                source,
                attempt: 0,
                off: 0,
                end,
                block: 512,
            }))
            .unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Ok
        ));
        let response = reader.read_msg::<Response>().unwrap();
        if expected_error {
            assert!(
                matches!(response, Response::EndpointError(_)),
                "{response:?}"
            );
        } else {
            assert!(matches!(response, Response::Block { data, .. } if data == b"marker"));
        }
        // Completion arrives before Stop, including after a read error.
        // The socket's read deadline makes waiting for Stop fail this test.
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::ReadStreamDone
        ));
        // A shrink can arrive after the final block or an error. It has
        // no reply, does not restart reading, and cannot cross the fence.
        writer
            .write_msg(&Request::ShrinkReadStream { end: 0 })
            .unwrap();
        writer.write_msg(&Request::StopReadStream).unwrap();
        // The next iteration's request must not consume a second Done
        // or a response to the late shrink/stop.
        writer
            .write_msg(&Request::ShrinkReadStream { end: 0 })
            .unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Err(error) if error == "no read stream is active"
        ));
    }
    // A late shrink can exhaust a still-active stream after read-ahead
    // crossed its new boundary. It must produce Done before Stop, just
    // like natural EOF. Small frames keep the stream in flight until the
    // client sends the shrink; the read deadline catches a stop-RTT stall.
    writer
        .write_msg(&Request::ReadStream(ReadStreamRequest {
            path: Vec::new(),
            source: Some(selection.join(b"stream-large").unwrap()),
            attempt: 0,
            off: 0,
            end: 8 << 20,
            block: 512,
        }))
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Ok
    ));
    let mut received = match reader.read_msg::<Response>().unwrap() {
        Response::Block { data, .. } => data.len(),
        other => panic!("expected first streamed block, got {other:?}"),
    };
    writer
        .write_msg(&Request::ShrinkReadStream { end: 0 })
        .unwrap();
    loop {
        match reader.read_msg::<Response>().unwrap() {
            Response::Block { data, .. } => received += data.len(),
            Response::ReadStreamDone => break,
            other => panic!("unexpected late-shrink response: {other:?}"),
        }
    }
    assert!(
        received < 8 << 20,
        "stream ended naturally before the shrink"
    );
    writer
        .write_msg(&Request::ShrinkReadStream { end: 0 })
        .unwrap();
    writer.write_msg(&Request::StopReadStream).unwrap();
    writer
        .write_msg(&Request::ReadStream(ReadStreamRequest {
            path: Vec::new(),
            source: Some(selection.join(b"marker").unwrap()),
            attempt: 0,
            off: 0,
            end: 6,
            block: 0,
        }))
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(_)
    ));
    writer
        .write_msg(&Request::RegisterSourceRoots {
            base: SourceRootBase::default(),
            selections: vec![SourceRootSelection {
                path: b".".to_vec(),
                follow_root: false,
            }],
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            shared_workers: 0,
            independent_handoff_workers: 0,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(error) if error.contains("only on the control connection")
    ));
    writer.write_msg(&Request::Shutdown).unwrap();
    server.join().unwrap();
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(Arc::strong_count(&dropped), 1);
}

#[test]
fn rejected_destination_ticket_is_not_acknowledged_as_ready() {
    let selected = crate::test_support::tempdir().unwrap();
    let owner = DescriptorSessionSlot::default();
    let ticket = owner
        .register(std::fs::File::open(selected.path()).unwrap())
        .unwrap();
    owner.close();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        serve(
            socket.try_clone().unwrap(),
            socket,
            ServeSession {
                allow_tcp: true,
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
        .unwrap_err()
    });

    let socket = TcpStream::connect(address).unwrap();
    let mut writer = FrameWriter::new(socket.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(socket);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::DestinationWorker {
                destination: Some(DestinationRoot {
                    ticket,
                    request_prefix: b"destination".to_vec(),
                }),
                copy_sources: Vec::new(),
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(error) if error.contains("initialize destination worker")
    ));
    server.join().unwrap();
}

/// The session with which a nice copy sees how full the line is.
#[test]
fn a_session_that_paces_a_copy_does_nothing_else() {
    let copy = DescriptorSessionSlot::default();
    let (budget, ticket) = copy.send_budget(u64::MAX).unwrap();
    let connect = |budget: &crate::descriptor_broker::DescriptorTicket, over_ssh, checker| {
        let compress = Option::is_some(&checker);
        let (socket, served) = std::os::unix::net::UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let session = ServeSession {
                over_ssh,
                checker,
                ..ServeSession::new(DescriptorSessionSlot::default())
            };
            serve(served.try_clone().unwrap(), served, session)
        });
        let mut writer = FrameWriter::new(socket.try_clone().unwrap(), compress);
        let mut reader = FrameReader::new(socket);
        let mut ask = move |request: Request| {
            writer.write_msg(&request).unwrap();
            reader.read_msg::<Response>()
        };
        let hello = ask(Request::Hello {
            udp: None,
            compress,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::Pacer {
                budget: budget.clone(),
            },
            number: None,
            retire_udp: false,
        });
        (hello, ask, server)
    };
    let (hello, mut ask, server) = connect(&ticket, true, None);
    assert!(matches!(hello, Ok(Response::HelloOk { .. })), "{hello:?}");
    let before = crate::nice::clock();
    let answer = ask(Request::Pace { rate: None }).unwrap();
    let Response::Paced {
        at,
        sent,
        received,
        port: None,
    } = answer
    else {
        panic!("{answer:?}");
    };
    assert!((before..=crate::nice::clock()).contains(&at));
    assert_eq!((sent, received), (0, 0));
    // However long the copy took until then, it begins slowly now.
    assert_eq!(budget.rate(), crate::nice::START);
    let answer = ask(Request::Pace { rate: Some(1234) });
    assert!(matches!(answer, Ok(Response::Paced { .. })), "{answer:?}");
    assert_eq!(budget.rate(), 1234);
    // Another one takes its place, so nobody lifts the rate when it ends.
    let (hello, ask_too, other) = connect(&ticket, true, None);
    assert!(matches!(hello, Ok(Response::HelloOk { .. })), "{hello:?}");
    drop(std::mem::replace(&mut ask, ask_too));
    server.join().unwrap().unwrap();
    assert_eq!(budget.rate(), 1234);
    let answer = ask(Request::Pace { rate: Some(2345) });
    assert!(matches!(answer, Ok(Response::Paced { .. })), "{answer:?}");
    assert_eq!(budget.rate(), 2345);
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("file");
    std::fs::write(&path, b"stays").unwrap();
    let new_budget = |gently| Request::CreateSendBudget { rate: 1, gently };
    for other in [removals(&[&[&path]]), new_budget(true)] {
        let answer = ask(other);
        assert!(matches!(answer, Ok(Response::Err(_))), "{answer:?}");
    }
    assert!(path.exists());
    // Nobody sets the rate any more.
    drop(ask);
    other.join().unwrap().unwrap();
    assert_eq!(budget.rate(), u64::MAX);

    // Not with something else, not over TCP, and not where a copy may only do what was
    // approved.
    let root = directory.path().join("root");
    std::fs::create_dir_all(root.join("target")).unwrap();
    let authority = crate::restricted::tests::recorded_test_authority(&root, 10, 2).0;
    let authority = Arc::new(authority);
    let restricted = || Some(Checker::Destination(authority.clone()));
    let other = std::fs::File::open(directory.path()).unwrap();
    let other = copy.register(other).unwrap();
    for (ticket, over_ssh, checker) in [
        (&other, true, None),
        (&ticket, false, None),
        (&ticket, true, restricted()),
    ] {
        let (hello, ask, server) = connect(ticket, over_ssh, checker);
        assert!(!matches!(hello, Ok(Response::HelloOk { .. })), "{hello:?}");
        drop(ask);
        assert!(server.join().unwrap().is_err());
    }
    let mut control = TestControl::connect(None);
    let mut approved = RestrictedPeer::connect(&authority, true);
    let pace = || Request::Pace { rate: Some(1) };
    for answer in [
        control.ask(pace()),
        approved.ask(pace()),
        approved.ask(new_budget(true)),
    ] {
        let refused = matches!(answer, Response::Err(_) | Response::EndpointError(_));
        assert!(refused, "{answer:?}");
    }
    assert_eq!(budget.rate(), u64::MAX);
    control.end();
}

/// Only a missing helper can be at home on another machine. A source that has
/// gone, as a named pipe that is opened by its path can, is missing there too.
#[test]
fn a_worker_tells_a_missing_helper_from_a_missing_file() {
    use crate::descriptor_broker::NoHelper;
    let missing = || anyhow::Error::from(std::io::Error::from(ErrorKind::NotFound));
    let refused = anyhow::Error::from(std::io::Error::from(ErrorKind::ConnectionRefused));
    for (error, no_helper) in [
        (missing().context(NoHelper), true),
        (refused.context(NoHelper), true),
        (missing().context("open source"), false),
    ] {
        let answer = worker_failure(&error.context("initialize source worker"));
        assert_eq!(
            matches!(&answer, Response::EndpointError(e) if e.io_kind == Some(WireIoKind::NotFound)),
            no_helper,
            "{answer:?}"
        );
        assert_eq!(matches!(answer, Response::Err(_)), !no_helper);
    }
}

#[test]
fn rejected_source_ticket_is_not_acknowledged_as_ready() {
    let selected = crate::test_support::tempdir().unwrap();
    let owner = DescriptorSessionSlot::default();
    let ticket = owner
        .register(std::fs::File::open(selected.path()).unwrap())
        .unwrap();
    let source = RegisteredSourceRoot {
        filesystem: None,
        selection: RegisteredPath::new(ticket.root_id(), Vec::new()).unwrap(),
        ticket,
        leaf_ticket: None,
        expected_leaf: None,
        directory_mode: None,
        followed_link: None,
    };
    owner.close();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        serve(
            socket.try_clone().unwrap(),
            socket,
            ServeSession {
                allow_tcp: true,
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
        .unwrap_err()
    });

    let socket = TcpStream::connect(address).unwrap();
    let mut writer = FrameWriter::new(socket.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(socket);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::SourceWorker {
                roots: vec![source],
                send_budget: None,
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::EndpointError(error)
            if error.io_kind == Some(crate::proto::WireIoKind::NotFound)
                && error.message.contains("initialize source worker")
    ));
    server.join().unwrap();
}

fn tcp_test_hello(token: &[u8]) -> Request {
    Request::Hello {
        udp: None,
        compress: true,
        debug: false,
        token: token.to_vec(),
        role: ConnectionRole::DestinationWorker {
            destination: None,
            copy_sources: Vec::new(),
        },
        number: None,
        retire_udp: false,
    }
}

fn tcp_test_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    (client, listener.accept().unwrap().0)
}

#[test]
fn tcp_rejects_replayed_hello_with_high_connection_id_bits() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(
        temporary.path(),
    ));
    let key = vec![7; crate::tcp_records::KEY_LEN];
    let token = b"replay-test";
    let conn_id = 42u32;
    let mut capture = Vec::new();
    FrameWriter::new(
        RecordWriter::new(&mut capture, Some(Cipher::new(&key, conn_id, 1))),
        false,
    )
    .write_msg(&tcp_test_hello(token))
    .unwrap();
    let seen = std::sync::Mutex::new(std::collections::HashSet::new());
    // The original authenticates; changing only the high byte used to
    // bypass the replay set while decrypting exactly the same records.
    for (attempt, high) in [0u32, 1, 2, 128, 255, 0].into_iter().enumerate() {
        let (mut client, server) = tcp_test_pair();
        client
            .write_all(&(conn_id | (high << 24)).to_be_bytes())
            .unwrap();
        client.write_all(&capture).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let result = serve_tcp(
            server,
            Some(key.clone()),
            token.to_vec(),
            &seen,
            Some(Checker::Destination(authority.clone())),
            DescriptorSessionSlot::default(),
            None,
            std::time::Instant::now() + Duration::from_secs(1),
        );
        if high != 0 {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("exceeds nonce space"));
            // Rejection must precede the server's encrypted preamble.
            let mut response = Vec::new();
            let _ = client.read_to_end(&mut response);
            assert!(response.is_empty());
        } else if attempt != 0 {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("duplicate connection id"));
        } else {
            result.unwrap();
            assert!(seen.lock().unwrap().contains(&conn_id));
        }
        assert_eq!(
            *seen.lock().unwrap(),
            std::collections::HashSet::from([conn_id])
        );
    }
}

/// The client may have sent requests behind its Hello. It gets to read the reason
/// all the same, and then the end, instead of a reset.
#[test]
fn a_refused_tcp_connection_ends_in_order() {
    let key = vec![7; crate::tcp_records::KEY_LEN];
    let (client, server) = tcp_test_pair();
    let conn_id = 7u32;
    let mut writer = &client;
    writer.write_all(&conn_id.to_be_bytes()).unwrap();
    let records = RecordWriter::tcp(
        client.try_clone().unwrap(),
        Some(Cipher::new(&key, conn_id, 1)),
    );
    let mut requests = FrameWriter::new(records, false);
    // No data connection can have this role.
    let hello = Request::Hello {
        udp: None,
        compress: false,
        debug: false,
        token: b"refused".to_vec(),
        role: ConnectionRole::Control,
        number: None,
        retire_udp: false,
    };
    requests.write_msg(&hello).unwrap();
    let serving = {
        let key = key.clone();
        std::thread::spawn(move || {
            let seen = std::sync::Mutex::new(std::collections::HashSet::new());
            let until = std::time::Instant::now() + Duration::from_secs(10);
            let session = DescriptorSessionSlot::default();
            let token = b"refused".to_vec();
            serve_tcp(server, Some(key), token, &seen, None, session, None, until)
        })
    };
    // More than the server reads at once.
    for _ in 0..100 {
        let _ = requests.write_msg(&Request::StatMany {
            paths: vec![vec![b'x'; 1000]; 10],
            sources: None,
            follow: false,
        });
    }
    std::thread::sleep(Duration::from_millis(50));
    let mut replies = Vec::new();
    (&client).read_to_end(&mut replies).unwrap();
    // macOS refuses `Both` once the server has ended its side.
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let error = serving.join().unwrap().unwrap_err();
    assert!(error.to_string().contains("control role"), "{error:#}");
    // Even the server's first record (the build preamble) gets padding.
    assert_ne!(
        u32::from_le_bytes(replies[..4].try_into().unwrap()) & (1 << 31),
        0
    );
    let records = RecordReader::new(&replies[..], Some(Cipher::new(&key, conn_id, 2)));
    let reply: Response = FrameReader::new(records).read_msg().unwrap();
    assert!(matches!(reply, Response::Err(reason) if reason.contains("control role")));
}

/// Anybody can connect, but only a worker of the copy tells where its data goes.
#[test]
#[cfg(target_os = "linux")]
fn a_connection_that_is_refused_does_not_tell_where_the_data_goes() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = crate::restricted::tests::tcp_test_authority(temporary.path());
    let checker = Checker::Destination(Arc::new(authority));
    let budget = Arc::new(crate::bwlimit::transport::Budget::new(1 << 20));
    budget.start_gently();
    budget.wait(1, || false).unwrap();
    for token in ["wrong", "right"] {
        let (client, server) = tcp_test_pair();
        (&client).write_all(&7u32.to_be_bytes()).unwrap();
        FrameWriter::new(RecordWriter::new(&client, None), false)
            .write_msg(&tcp_test_hello(token.as_bytes()))
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let result = serve_tcp(
            server,
            None,
            b"right".to_vec(),
            &Default::default(),
            Some(checker.clone()),
            DescriptorSessionSlot::default(),
            Some(budget.clone()),
            Instant::now() + Duration::from_secs(10),
        );
        assert_eq!(result.is_ok(), token == "right", "{result:?}");
        assert_eq!(budget.sends_somewhere(), token == "wrong");
    }
}

/// Such as the reason why the peer refused it.
#[test]
fn what_arrived_before_a_connection_ended_can_be_read_within_the_time_limit() {
    let (ours, mut peer) = tcp_test_pair();
    peer.write_all(b"why").unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    // Until both ends know that.
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    let (pending, until) = (Arc::new(AtomicBool::new(true)), Instant::now());
    let until = until + Duration::from_secs(20);
    let mut reader = HandshakeReader::new(ours, pending, until, "late").on_socket();
    let mut all = Vec::new();
    reader.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"why");
}

/// The server reads on after a refusal only for a client that authenticated on that
/// connection. Another connection with the same id does not count.
#[test]
fn an_unauthenticated_tcp_connection_ends_at_once() {
    let conn_id = 7u32;
    let seen = std::sync::Mutex::new(std::collections::HashSet::new());
    let (mut intruder, server) = tcp_test_pair();
    intruder.write_all(&conn_id.to_be_bytes()).unwrap();
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| {
            serve_tcp(
                server,
                Some(vec![7; crate::tcp_records::KEY_LEN]),
                b"token".to_vec(),
                &seen,
                None,
                DescriptorSessionSlot::default(),
                None,
                std::time::Instant::now() + Duration::from_secs(10),
            )
        });
        // The server sends its preamble once it has accepted the id.
        intruder.read_exact(&mut [0u8; 4]).unwrap();
        seen.lock().unwrap().insert(conn_id);
        let wrong_key = Cipher::new(&[8; crate::tcp_records::KEY_LEN], conn_id, 1);
        let started = std::time::Instant::now();
        FrameWriter::new(RecordWriter::new(&intruder, Some(wrong_key)), false)
            .write_msg(&tcp_test_hello(b"token"))
            .unwrap();
        // The intruder keeps its connection open.
        assert!(serving.join().unwrap().is_err());
        assert!(started.elapsed() < REFUSED_FOR);
    });
}

#[test]
fn tcp_unauthenticated_connection_does_not_take_its_id() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(
        temporary.path(),
    ));
    let key = vec![7; crate::tcp_records::KEY_LEN];
    let token = b"claim-test";
    let conn_id = 45u32;
    let mut hello = Vec::new();
    FrameWriter::new(
        RecordWriter::new(&mut hello, Some(Cipher::new(&key, conn_id, 1))),
        false,
    )
    .write_msg(&tcp_test_hello(token))
    .unwrap();
    let seen = std::sync::Mutex::new(std::collections::HashSet::new());
    let serve = |stream| {
        serve_tcp(
            stream,
            Some(key.clone()),
            token.to_vec(),
            &seen,
            Some(Checker::Destination(authority.clone())),
            DescriptorSessionSlot::default(),
            None,
            std::time::Instant::now() + Duration::from_secs(3),
        )
    };
    // A peer without the key sends the id the client's next worker will use
    // and keeps its connection open.
    let (mut intruder, intruder_server) = tcp_test_pair();
    intruder.write_all(&conn_id.to_be_bytes()).unwrap();
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| serve(intruder_server));
        // The server sends its preamble once it has accepted the id.
        let mut preamble = [0u8; 4];
        intruder.read_exact(&mut preamble).unwrap();
        let (mut client, server) = tcp_test_pair();
        client.write_all(&conn_id.to_be_bytes()).unwrap();
        client.write_all(&hello).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        serve(server).unwrap();
        assert!(seen.lock().unwrap().contains(&conn_id));
        intruder.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(pending.join().unwrap().is_err());
    });
}

#[test]
fn tcp_partial_handshakes_time_out_without_reserving_ids() {
    for encrypted in [false, true] {
        // Stop inside the ID, after a complete preamble record, and
        // inside the Hello record. None of these authenticates a peer.
        for part in 0..3 {
            let key = encrypted.then(|| vec![9; crate::tcp_records::KEY_LEN]);
            let id = 43u32;
            let mut preamble = Vec::new();
            FrameWriter::new(
                RecordWriter::new(
                    &mut preamble,
                    key.as_ref().map(|key| Cipher::new(key, id, 1)),
                ),
                false,
            )
            .write_preamble()
            .unwrap();
            let mut hello = Vec::new();
            FrameWriter::new(
                RecordWriter::new(&mut hello, key.as_ref().map(|key| Cipher::new(key, id, 1))),
                false,
            )
            .write_msg(&tcp_test_hello(b"timeout-test"))
            .unwrap();
            let mut bytes = id.to_be_bytes().to_vec();
            match part {
                0 => bytes.truncate(1),
                1 => bytes.extend_from_slice(&preamble),
                _ => bytes.extend_from_slice(&hello[..hello.len() - 1]),
            }
            let (mut client, server) = tcp_test_pair();
            client.write_all(&bytes).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let seen = std::sync::Mutex::new(std::collections::HashSet::new());
                let result = serve_tcp(
                    server,
                    key,
                    b"timeout-test".to_vec(),
                    &seen,
                    None,
                    DescriptorSessionSlot::default(),
                    None,
                    std::time::Instant::now() + Duration::from_millis(100),
                );
                tx.send((result, seen.into_inner().unwrap())).unwrap();
            });
            let result = rx.recv_timeout(Duration::from_secs(3));
            // Ensure a regression never leaves a blocked server thread.
            client.shutdown(std::net::Shutdown::Both).ok();
            worker.join().unwrap();
            let (result, seen) = result.expect("partial TCP Hello held a worker past its deadline");
            assert!(result.is_err());
            assert!(seen.is_empty());
        }
    }
}

#[test]
fn tcp_hello_clears_timeouts_only_after_authentication() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(
        temporary.path(),
    ));
    for encrypted in [false, true] {
        let key = encrypted.then(|| vec![8; crate::tcp_records::KEY_LEN]);
        let server_key = key.clone();
        let authority = authority.clone();
        let (client, server) = tcp_test_pair();
        let observer = server.try_clone().unwrap();
        let worker = std::thread::spawn(move || {
            let seen = std::sync::Mutex::new(std::collections::HashSet::new());
            serve_tcp(
                server,
                server_key,
                b"valid-token".to_vec(),
                &seen,
                Some(Checker::Destination(authority)),
                DescriptorSessionSlot::default(),
                None,
                std::time::Instant::now() + Duration::from_millis(100),
            )
        });
        (&client).write_all(&44u32.to_be_bytes()).unwrap();
        let mut writer = FrameWriter::new(
            RecordWriter::new(
                client.try_clone().unwrap(),
                key.as_ref().map(|key| Cipher::new(key, 44, 1)),
            ),
            false,
        );
        let mut reader = FrameReader::new(RecordReader::new(
            client.try_clone().unwrap(),
            key.as_ref().map(|key| Cipher::new(key, 44, 2)),
        ));
        writer.write_msg(&tcp_test_hello(b"valid-token")).unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::HelloOk { .. }
        ));
        // Wait beyond the handshake deadline, then prove the worker is
        // still alive and both shared socket timeouts have been cleared.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(observer.read_timeout().unwrap(), None);
        assert_eq!(observer.write_timeout().unwrap(), None);
        assert!(!worker.is_finished());
        client.shutdown(std::net::Shutdown::Both).unwrap();
        worker.join().unwrap().unwrap();
    }
}

#[test]
fn tcp_handshake_deadline_does_not_reset_after_partial_reads() {
    let (mut client, server) = tcp_test_pair();
    server
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut reader = HandshakeReader::new(
        server,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        Instant::now() + Duration::from_millis(100),
        "TCP Hello timed out",
    )
    .on_socket();
    client.write_all(b"a").unwrap();
    reader.read_exact(&mut [0]).unwrap();
    // The read itself was bounded by what remained of the deadline, not by
    // the socket's own longer timeout.
    let bound = reader.inner.read_timeout().unwrap().unwrap();
    assert!(bound <= Duration::from_millis(100), "{bound:?}");
    std::thread::sleep(Duration::from_millis(150));
    client.write_all(b"b").unwrap();
    assert_eq!(
        reader.read(&mut [0]).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
}

/// Connect to the data listener and complete a token-authenticated Hello
/// as a destination worker. Returns the still-open socket on success so
/// the caller controls when the worker's permit is released.
fn authenticated_worker(port: u16, token: &[u8]) -> std::result::Result<TcpStream, anyhow::Error> {
    let socket = TcpStream::connect(("127.0.0.1", port))?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    let conn_id = TEST_TCP_CONN_ID.fetch_add(1, Relaxed);
    (&socket).write_all(&conn_id.to_be_bytes())?;
    let mut writer = FrameWriter::new(RecordWriter::new(socket.try_clone()?, None), false);
    let mut reader = FrameReader::new(RecordReader::new(socket.try_clone()?, None));
    writer.write_msg(&Request::Hello {
        udp: None,
        compress: true,
        debug: false,
        token: token.to_vec(),
        role: ConnectionRole::DestinationWorker {
            destination: None,
            copy_sources: Vec::new(),
        },
        number: None,
        retire_udp: false,
    })?;
    match reader.read_msg::<Response>()? {
        Response::HelloOk { .. } => Ok(socket),
        other => bail!("unexpected Hello response {other:?}"),
    }
}

static TEST_TCP_CONN_ID: AtomicU32 = AtomicU32::new(1000);

#[test]
fn unauthenticated_sockets_do_not_consume_signed_worker_permits() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(&root));
    let max_workers = usize::from(crate::restricted::tests::TEST_AUTHORITY_MAX_CONNECTIONS);
    let token = b"data-token".to_vec();
    let descriptor_session = DescriptorSessionSlot::default();
    let (port, _, _) = tcp_listen(
        None,
        token.clone(),
        0,
        0,
        false,
        false,
        None,
        None,
        Some(Checker::Destination(authority.clone())),
        descriptor_session.clone(),
    )
    .unwrap();

    // Pending handshakes that never authenticate, held open for the whole
    // test. One of them presents a connection id but never a Hello.
    let mut pending: Vec<TcpStream> = (0..max_workers + 1)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    pending[0].write_all(&0u32.to_be_bytes()).unwrap();
    // Reachability probes: connect and hang up without sending anything.
    for _ in 0..max_workers + 1 {
        drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
    }
    // Give the accept loop (which polls every 25ms) time to take every
    // pending socket, then confirm each is being served rather than
    // dropped. A socket with no connection id stays silent; the one that
    // supplied an id receives the server's proactive wire preamble.
    std::thread::sleep(Duration::from_millis(200));
    for socket in &pending {
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut byte = [0u8; 1];
        match (&*socket).read(&mut byte) {
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Ok(1) => {}
            other => panic!("pending socket was not held open: {other:?}"),
        }
    }

    // Every granted worker must still authenticate despite the probes and
    // pending sockets above.
    let mut workers: Vec<TcpStream> = (0..max_workers)
        .map(|_| authenticated_worker(port, &token).unwrap())
        .collect();

    // The grant's allowance is exhausted by authenticated workers alone.
    let refused = authenticated_worker(port, &token);
    assert!(
        refused.is_err(),
        "worker beyond the grant limit was accepted"
    );

    // Releasing one worker returns its permit.
    drop(workers.pop());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let replacement = loop {
        match authenticated_worker(port, &token) {
            Ok(socket) => break socket,
            Err(error) if std::time::Instant::now() < deadline => {
                let _ = error;
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => panic!("released permit was not reusable: {error:#}"),
        }
    };
    workers.push(replacement);

    drop(pending);
    drop(workers);
    authority.close_control();
    descriptor_session.close();
}

#[test]
fn stream_worker_rebinds_only_live_files_from_its_original_session() {
    use crate::descriptor_copy::Settings;
    use std::fs::File;
    let temporary = crate::test_support::tempdir().unwrap();
    let source = temporary.path().join("source");
    let target = temporary.path().join("target");
    std::fs::write(&source, b"source").unwrap();
    let slot = DescriptorSessionSlot::managed().unwrap();
    let read = slot
        .register_stream(File::open(&source).unwrap(), false)
        .unwrap();
    let write = slot
        .register_stream(File::create(&target).unwrap(), true)
        .unwrap();
    let foreign = DescriptorSessionSlot::managed().unwrap();
    let foreign_ticket = foreign
        .register_stream(File::open(&source).unwrap(), false)
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let shared = slot.clone();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        serve(
            socket.try_clone().unwrap(),
            socket.try_clone().unwrap(),
            ServeSession {
                data_socket: Some(socket.into()),
                ..ServeSession::new(shared)
            },
        )
        .unwrap();
    });
    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = FrameReader::new(socket.try_clone().unwrap());
    let mut writer = FrameWriter::new(socket.try_clone().unwrap(), true);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: true,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::StreamWorker {
                ticket: read.clone(),
                settings: Settings::default(),
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    let range = Request::ReadRange {
        path: Vec::new(),
        source: None,
        attempt: 0,
        off: 0,
        len: 6,
    };
    writer.write_msg(&range).unwrap();
    assert!(
        matches!(reader.read_msg::<Response>().unwrap(), Response::Block { data, .. } if data == b"source")
    );
    // Pipelined release/rebind must have exactly two checked replies.
    writer.write_msg(&Request::BindStream(None)).unwrap();
    writer
        .write_msg(&Request::BindStream(Some((write, Settings::default()))))
        .unwrap();
    for _ in 0..2 {
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Ok
        ));
    }
    writer
        .write_msg(&Request::WriteRange {
            path: Vec::new(),
            inplace: true,
            copy_id: [0; 16],
            attempt: 0,
            off: 0,
            hash: [0; 32],
            data: b"written".to_vec().into(),
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Ok
    ));
    assert_eq!(std::fs::read(&target).unwrap(), b"written");
    writer.write_msg(&range).unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(_)
    ));
    writer
        .write_msg(&Request::BindStream(Some((
            foreign_ticket,
            Settings::default(),
        ))))
        .unwrap();
    assert!(
        matches!(reader.read_msg::<Response>().unwrap(), Response::Err(error) if error.contains("sessions"))
    );
    writer.write_msg(&Request::BindStream(None)).unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Ok
    ));
    writer.write_msg(&range).unwrap();
    assert!(
        matches!(reader.read_msg::<Response>().unwrap(), Response::Err(error) if error.contains("no active entry"))
    );
    slot.release_stream(&read);
    writer
        .write_msg(&Request::BindStream(Some((read, Settings::default()))))
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(_)
    ));
    socket.shutdown(std::net::Shutdown::Both).unwrap();
    server.join().unwrap();
    slot.close();
    foreign.close();
}

#[test]
fn a_signal_does_not_lift_the_ssh_worker_hello_deadline() {
    // A handed-over SSH worker that sends nothing is cut off at the Hello
    // deadline, however often signals interrupt the wait for it.
    extern "C" fn ignore(_: libc::c_int) {}
    // SAFETY: installs a handler that does nothing, without SA_RESTART, for
    // a signal syq does not use.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = ignore as *const () as usize;
        assert_eq!(
            libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut()),
            0
        );
    }
    let (input, _writer) = std::io::pipe().unwrap();
    let (sender, received) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut reader = HandshakeReader::new(
            std::fs::File::from(std::os::fd::OwnedFd::from(input)),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            Instant::now() + Duration::from_millis(500),
            "SSH worker Hello timed out",
        );
        let mut byte = [0];
        sender
            .send(reader.read(&mut byte).map_err(|error| error.kind()))
            .unwrap();
    });
    let thread = std::os::unix::thread::JoinHandleExt::as_pthread_t(&reader);
    let started = Instant::now();
    let result = loop {
        // SAFETY: the reader thread has not been joined, so its id is live.
        unsafe { libc::pthread_kill(thread, libc::SIGUSR2) };
        match received.recv_timeout(Duration::from_millis(20)) {
            Ok(result) => break result,
            Err(_) if started.elapsed() < Duration::from_secs(5) => {}
            Err(_) => panic!("the Hello wait outlived its deadline"),
        }
    };
    reader.join().unwrap();
    assert_eq!(result, Err(ErrorKind::TimedOut));
}

#[test]
fn a_receiver_refuses_handed_connections_beyond_its_limit() {
    use crate::descriptor_broker::hand_off_socket;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let temp = crate::test_support::tempdir().unwrap();
    let slot = DescriptorSessionSlot::default();
    slot.serve_handed_connections(handed_connection_handler_within(
        slot.clone(),
        Default::default(),
        1,
    ));
    let ticket = slot
        .register(std::fs::File::open(temp.path()).unwrap())
        .unwrap();
    // The first is served until its worker closes it.
    let (first, worker) = UnixStream::pair().unwrap();
    let first = hand_off_socket(&ticket, first.as_raw_fd()).unwrap();
    let (second, _second_worker) = UnixStream::pair().unwrap();
    assert!(hand_off_socket(&ticket, second.as_raw_fd()).is_err());
    drop(worker);
    // It ends without a Hello, as a failed connection.
    assert!(first.wait().is_err());
    let started = Instant::now();
    loop {
        let (third, _third_worker) = UnixStream::pair().unwrap();
        match hand_off_socket(&ticket, third.as_raw_fd()) {
            Ok(_) => break,
            Err(_) if started.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => panic!("no room after the first ended: {error:#}"),
        }
    }
    slot.close();
}

#[test]
fn a_receiver_ends_after_the_workers_handed_to_it_report_their_end() {
    use crate::descriptor_broker::hand_off_socket;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let temp = crate::test_support::tempdir().unwrap();
    let slot = DescriptorSessionSlot::default();
    let live = HandedWorkers::default();
    slot.serve_handed_connections(handed_connection_handler(slot.clone(), live.clone()));
    let ticket = slot
        .register(std::fs::File::open(temp.path()).unwrap())
        .unwrap();
    let (connection, worker) = UnixStream::pair().unwrap();
    let handed = hand_off_socket(&ticket, connection.as_raw_fd()).unwrap();
    worker
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = FrameWriter::new(worker.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(worker.try_clone().unwrap());
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::DestinationWorker {
                destination: Some(DestinationRoot {
                    ticket,
                    request_prefix: temp.path().as_os_str().as_bytes().to_vec(),
                }),
                copy_sources: Vec::new(),
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    // The coordinator ends the worker together with the control, whose
    // receiver here gets there first.
    let ending = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        writer.write_msg(&Request::Shutdown).unwrap();
    });
    close_after_handed(&slot, &live, Duration::from_secs(5));
    ending.join().unwrap();
    handed.wait().unwrap();
    assert_eq!(live.0.load(Relaxed), 0);
}

#[test]
fn only_a_closed_pipe_after_the_client_left_is_quiet() {
    use super::{client_gone_result, ClientGone};
    let broken = || {
        Err(
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
                .context("send reply"),
        )
    };
    // The client stopped reading, and the failure is that closed pipe.
    let error = client_gone_result(broken(), true).unwrap_err();
    assert!(error.is::<ClientGone>(), "{error:#}");
    // Another failure is reported even after the client left.
    let error = client_gone_result(Err(anyhow::anyhow!("disk full")), true).unwrap_err();
    assert!(!error.is::<ClientGone>(), "{error:#}");
    // A broken pipe the control output did not see is reported too.
    let error = client_gone_result(broken(), false).unwrap_err();
    assert!(!error.is::<ClientGone>(), "{error:#}");
    assert!(client_gone_result(Ok(()), true).is_ok());
}

#[test]
fn client_output_notes_only_a_closed_pipe() {
    use std::io::Write;
    struct Failing(std::io::ErrorKind);
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(self.0.into())
        }
    }
    for (kind, noted) in [
        (std::io::ErrorKind::PermissionDenied, false),
        (std::io::ErrorKind::BrokenPipe, true),
    ] {
        let gone = std::sync::atomic::AtomicBool::new(false);
        let mut output = super::ClientOutput {
            inner: Failing(kind),
            gone: &gone,
        };
        assert!(output.write_all(b"reply").is_err());
        assert_eq!(gone.load(std::sync::atomic::Ordering::Relaxed), noted);
    }
}

#[test]
fn a_scan_without_a_registered_source_or_destination_root_is_refused() {
    let tree = crate::test_support::tempdir().unwrap();
    std::fs::write(tree.path().join("file"), b"data").unwrap();
    let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        serve(
            server.try_clone().unwrap(),
            server,
            ServeSession {
                over_ssh: true,
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
    });
    let mut writer = FrameWriter::new(client.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(client);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::Control,
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    writer
        .write_msg(&Request::Scan {
            root: tree.path().as_os_str().as_bytes().to_vec(),
            source: None,
            follow_root: false,
            ignore: Vec::new(),
            report_ignored: false,
        })
        .unwrap();
    let response = reader.read_msg::<Response>().unwrap();
    assert!(
        matches!(&response, Response::Err(error)
            if error.contains("neither a registered source nor a destination root")),
        "{response:?}"
    );
    writer.write_msg(&Request::Shutdown).unwrap();
    drop(writer);
    drop(reader);
    served.join().unwrap().unwrap();
}

#[test]
fn hello_has_a_separate_start_budget_and_partial_bytes_do_not_extend_it() {
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    let pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut input = HandshakeReader::starting(
        reader,
        pending,
        (Duration::from_secs(2), Duration::from_millis(150)),
        "Hello timed out",
    );
    // Source preparation may exceed the entire Hello budget.
    std::thread::sleep(Duration::from_millis(200));
    writer.write_all(b"a").unwrap();
    let mut byte = [0];
    input.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"a");
    let sender = std::thread::spawn(move || {
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(40));
            if writer.write_all(b"b").is_err() {
                break;
            }
        }
    });
    let error = input.read_exact(&mut [0; 8]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    drop(input);
    sender.join().unwrap();
}

#[test]
fn an_idle_hello_expires_but_completed_transfers_have_no_hello_deadline() {
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    let pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut input = HandshakeReader::starting(
        reader,
        pending.clone(),
        (Duration::from_millis(20), Duration::from_millis(20)),
        "Hello timed out",
    );
    assert_eq!(input.read(&mut []).unwrap(), 0);
    let error = input.read(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    // Once the server has accepted Hello, the reader belongs to the copy.
    pending.store(false, Release);
    writer.write_all(b"data").unwrap();
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"data");
}

#[test]
fn input_must_repeat_the_hello_of_the_command_line() {
    let skip = |input: &'static [u8]| {
        let mut rest = Vec::new();
        super::SkipRepeated {
            inner: input,
            repeated: b"hello".to_vec(),
        }
        .read_to_end(&mut rest)
        .map(|_| rest)
    };
    assert_eq!(skip(b"hellorequest").unwrap(), b"request");
    assert_eq!(skip(b"hello").unwrap(), b"");
    assert_eq!(
        skip(b"other request").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(skip(b"hel").unwrap_err().kind(), ErrorKind::UnexpectedEof);
}

/// Whoever asks for the changes behind its files does not know yet whether
/// these could be written. If not, they may be sent again, and need their
/// directory as it is.
#[test]
fn changes_that_follow_files_are_only_made_if_these_were_written() {
    use crate::proto::{flags, Meta, Op, OperatorSymlinkPolicy, SmallPut, TargetCondition};
    let tree = crate::test_support::tempdir().unwrap();
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        serve(
            server.try_clone().unwrap(),
            server,
            ServeSession {
                over_ssh: true,
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
    });
    let mut writer = FrameWriter::new(client.try_clone().unwrap(), false);
    let mut reader = FrameReader::new(client);
    let mut ask = |request: Request| {
        writer.write_msg(&request).unwrap();
        reader.read_msg::<Response>().unwrap()
    };
    let hello = ask(Request::Hello {
        udp: None,
        compress: false,
        debug: false,
        token: Vec::new(),
        role: ConnectionRole::Control,
        number: None,
        retire_udp: false,
    });
    assert!(matches!(hello, Response::HelloOk { .. }), "{hello:?}");
    let selected = ask(Request::CheckOperatorDirectory {
        path: bytes(tree.path()),
        allow_missing: false,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        require_search: false,
    });
    let Response::DirectorySelection(Some(root)) = selected else {
        panic!("{selected:?}");
    };
    let anchored = ask(Request::AnchorDestination {
        expected: Some((root.dev, root.ino)),
        request_prefix: bytes(tree.path()),
    });
    assert!(
        matches!(anchored, Response::DestinationRegistered(_)),
        "{anchored:?}"
    );
    let meta = |mode| Meta {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
        inode_metadata: None,
    };
    let put = |name: &str| {
        Request::PutSmallBatch(vec![SmallPut {
            path: bytes(&tree.path().join(name)),
            copy_id: [1; 16],
            data: b"new".to_vec(),
            hash: fsops::content_digest(b"new"),
            meta: meta(0o600),
            flags: 0,
            inplace: false,
            condition: TargetCondition::Any,
            replaces: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        }])
    };
    let change = |mode| Request::ApplyAfterFiles {
        ops: vec![Op::SetMeta {
            path: bytes(tree.path()),
            meta: meta(mode),
            flags: flags::MODE,
            condition: TargetCondition::Any,
            directory: true,
        }],
    };
    let mode = || {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(tree.path()).unwrap();
        metadata.permissions().mode() & 0o7777
    };
    let written = ask(put("file"));
    assert!(written.wrote_every_file(), "{written:?}");
    let changed = ask(change(0o750));
    assert!(
        matches!(&changed, Response::Applied(results) if results[0].is_ok()),
        "{changed:?}"
    );
    assert_eq!(mode(), 0o750);
    let failed = ask(put("missing/file"));
    assert!(!failed.wrote_every_file(), "{failed:?}");
    // A later batch does not make up for it.
    assert!(ask(put("other")).wrote_every_file());
    let kept = ask(change(0o700));
    assert!(matches!(kept, Response::NotApplied), "{kept:?}");
    assert_eq!(mode(), 0o750);
    writer.write_msg(&Request::Shutdown).unwrap();
    drop((writer, reader));
    served.join().unwrap().unwrap();
}

/// What a receiver answers to one batch of removals.
#[derive(Debug, PartialEq)]
enum Answer {
    /// Which entries it removed.
    Ran(Vec<bool>),
    Refused(String),
    Failed,
    NotStarted,
}
use Answer::{Failed, NotStarted, Ran, Refused};

/// The control connection of an ordinary copy into `tree`, or of one with a
/// signed grant. The flag says that the receiver has read all it was sent.
struct TestControl {
    socket: std::os::unix::net::UnixStream,
    reader: FrameReader<std::os::unix::net::UnixStream>,
    writer: FrameWriter<std::os::unix::net::UnixStream>,
    read_all: Arc<std::sync::atomic::AtomicBool>,
    server: std::thread::JoinHandle<anyhow::Result<()>>,
}

impl TestControl {
    fn new(tree: &Path, authority: Option<Arc<crate::restricted::RestrictedAuthority>>) -> Self {
        let restricted = authority.is_some();
        let mut control = Self::connect(authority);
        if !restricted {
            let path = tree.as_os_str().as_bytes().to_vec();
            let selected = control.ask(Request::CheckOperatorDirectory {
                path: path.clone(),
                allow_missing: false,
                symlink_policy: OperatorSymlinkPolicy::Refuse,
                require_search: false,
            });
            let Response::DirectorySelection(Some(root)) = selected else {
                panic!("{selected:?}");
            };
            let anchored = control.ask(Request::AnchorDestination {
                expected: Some((root.dev, root.ino)),
                request_prefix: path,
            });
            assert!(
                matches!(anchored, Response::DestinationRegistered(_)),
                "{anchored:?}"
            );
        }
        control
    }

    fn connect(authority: Option<Arc<crate::restricted::RestrictedAuthority>>) -> Self {
        let (socket, served) = std::os::unix::net::UnixStream::pair().unwrap();
        let read_all = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = ExitObserved {
            inner: served.try_clone().unwrap(),
            dropped: read_all.clone(),
        };
        let restricted = authority.is_some();
        let server = std::thread::spawn(move || {
            serve(
                observed,
                served,
                ServeSession {
                    over_ssh: true,
                    checker: authority.map(Checker::Destination),
                    ..ServeSession::new(DescriptorSessionSlot::default())
                },
            )
        });
        let mut control = Self {
            reader: FrameReader::new(socket.try_clone().unwrap()),
            writer: FrameWriter::new(socket.try_clone().unwrap(), restricted),
            socket,
            read_all,
            server,
        };
        let hello = control.ask(Request::Hello {
            udp: None,
            compress: restricted,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::Control,
            number: None,
            retire_udp: false,
        });
        assert!(matches!(hello, Response::HelloOk { .. }), "{hello:?}");
        control
    }

    fn ask(&mut self, request: Request) -> Response {
        self.writer.write_msg(&request).unwrap();
        self.reader.read_msg().unwrap()
    }

    /// Remove these files, in one request. Returns the answer to each batch.
    fn remove(&mut self, batches: &[&[&Path]]) -> Vec<Answer> {
        self.writer.write_msg(&removals(batches)).unwrap();
        batches.iter().map(|_| self.answer()).collect()
    }

    fn answer(&mut self) -> Answer {
        match self.reader.read_msg().unwrap() {
            Response::Applied(results) => Ran(results.iter().map(Result::is_ok).collect()),
            Response::NotApplied => NotStarted,
            Response::Err(error) => Refused(error),
            Response::EndpointError(_) => Failed,
            other => panic!("{other:?}"),
        }
    }

    fn end(mut self) {
        self.writer.write_msg(&Request::Shutdown).unwrap();
        self.server.join().unwrap().unwrap();
    }
}

fn removals(batches: &[&[&Path]]) -> Request {
    let unlink = |path: &&Path| Op::Unlink {
        path: path.as_os_str().as_bytes().to_vec(),
    };
    let batch = |paths: &&[&Path]| paths.iter().map(unlink).collect();
    Request::Applies(batches.iter().map(batch).collect())
}

fn files_named<const N: usize>(directory: &Path, names: [&str; N]) -> [PathBuf; N] {
    names.map(|name| {
        std::fs::write(directory.join(name), name).unwrap();
        directory.join(name)
    })
}

#[test]
fn batches_sent_together_end_where_they_would_have_ended_one_by_one() {
    let tree = crate::test_support::tempdir().unwrap();
    let [a, b, c, d] = files_named(tree.path(), ["a", "b", "c", "d"]);
    let directory = tree.path().join("directory");
    std::fs::create_dir(&directory).unwrap();
    let mut control = TestControl::new(tree.path(), None);
    // An entry that fails is one failure. The rest goes on.
    let answers = control.remove(&[&[&directory, &a], &[&b]]);
    assert_eq!(answers, [Ran(vec![false, true]), Ran(vec![true])]);
    // A request that fails as a whole ends the pruning, also what is on its way.
    let outside = Path::new("/elsewhere");
    assert_eq!(control.remove(&[&[outside], &[&c]]), [Failed, NotStarted]);
    assert_eq!(control.remove(&[&[&c], &[&d]]), [NotStarted, NotStarted]);
    // What comes later is not affected.
    let paths = vec![c.as_os_str().as_bytes().to_vec()];
    let looked_up = control.ask(Request::PruneLookup { paths });
    assert!(matches!(looked_up, Response::Stats(_)), "{looked_up:?}");
    assert_eq!(control.remove(&[&[&c]]), [Ran(vec![true])]);
    // Nor does it matter that the last batch fails, and that news about workers
    // or about the way there comes before the next.
    for news in [Request::GaveUp(vec![u64::MAX]), Request::IsFar] {
        let asked = control.ask(Request::PruneLookup { paths: Vec::new() });
        assert!(matches!(asked, Response::Stats(_)), "{asked:?}");
        for request in [removals(&[&[outside]]), news, removals(&[&[&d]])] {
            control.writer.write_msg(&request).unwrap();
        }
        assert_eq!([control.answer(), control.answer()], [Failed, NotStarted]);
    }
    assert!(directory.exists() && d.exists());
    control.end();
}

/// The client waits for one answer to each batch, also while the receiver takes
/// no such request.
#[test]
fn batches_sent_together_are_each_refused() {
    let tree = crate::test_support::tempdir().unwrap();
    let [a, b] = files_named(tree.path(), ["a", "b"]);
    let mut control = TestControl::new(tree.path(), None);
    let new = tree.path().join("new");
    let begin = Request::PatchBegin {
        patch: Box::new(SmallPatch {
            path: new.as_os_str().as_bytes().to_vec(),
            copy_id: [7; 16],
            len: MIN_HASH_BLOCK_BYTES,
            block: MIN_HASH_BLOCK_BYTES,
            reuse: vec![None],
            data: Vec::new(),
            hash: [0; 32],
            basis: None,
            meta: Meta::default(),
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        }),
        data_len: MIN_HASH_BLOCK_BYTES,
        compared_in: crate::proto::NEW_FILE_STREAM,
    };
    let begun = control.ask(begin);
    assert!(matches!(begun, Response::Ok), "{begun:?}");
    let refused = || Refused(crate::fsops::OPEN_PATCH_STREAM.into());
    assert_eq!(control.remove(&[&[&a], &[&b]]), [refused(), refused()]);
    assert!(a.exists() && b.exists());
    control.ask(Request::PatchEnd { commit: false });
    assert_eq!(control.remove(&[&[&a]]), [Ran(vec![true])]);
    control.end();
}

#[test]
fn a_restricted_receiver_admits_batches_sent_together_one_by_one() {
    let tree = crate::test_support::tempdir().unwrap();
    let target = tree.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let [a, b, c, d, e] = files_named(&target, ["a", "b", "c", "d", "e"]);
    let authority = crate::restricted::tests::deleting_test_authority(tree.path(), 2);
    let mut control = TestControl::new(tree.path(), Some(Arc::new(authority)));
    // Two may be removed. A batch that goes beyond that is refused whole and
    // not counted, so that a smaller one after it still fits.
    let answers = control.remove(&[&[&a], &[&b, &c], &[&d], &[&e]]);
    let refused = || Refused("signed grant deletion limit exceeded".into());
    assert_eq!(
        answers,
        [Ran(vec![true]), refused(), Ran(vec![true]), refused()]
    );
    assert_eq!(
        [a, b, c, d, e].map(|path| path.exists()),
        [false, true, true, false, true]
    );
    control.end();
}

#[cfg(debug_assertions)]
#[test]
fn a_receiver_whose_client_left_removes_nothing_more() {
    let tree = crate::test_support::tempdir().unwrap();
    let markers = crate::test_support::tempdir().unwrap();
    let [ready, go_on] = hold_request("apply", markers.path());
    let files = files_named(tree.path(), ["a", "b", "c", "d"]);
    let [a, b, c, d] = &files;
    let mut control = TestControl::new(tree.path(), None);
    for request in [removals(&[&[a], &[b]]), removals(&[&[c], &[d]])] {
        control.writer.write_msg(&request).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let wait_until = |what: &dyn Fn() -> bool| {
        while !what() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    wait_until(&|| ready.exists());
    control.socket.shutdown(std::net::Shutdown::Write).unwrap();
    wait_until(&|| control.read_all.load(std::sync::atomic::Ordering::SeqCst));
    std::fs::write(&go_on, b"").unwrap();
    // The batch under way had removed nothing yet, and says so.
    assert_eq!(control.answer(), Ran(vec![false]));
    control.server.join().unwrap().unwrap();
    assert!(files.iter().all(|path| path.exists()));
}

/// A copy to a receiving name is served by a process that handles signals
/// itself and closes its connections when it can.
#[cfg(debug_assertions)]
#[test]
fn a_service_that_gets_a_signal_removes_nothing_more() {
    use crate::process::CommandExt as _;
    // The signal is for the whole process.
    const CHILD: &str = "SYQ_TEST_SERVICE_SIGNAL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("server::tests::a_service_that_gets_a_signal_removes_nothing_more")
                .env(CHILD, signal.to_string())
                .status_guarded()
                .unwrap();
            assert!(status.success(), "signal {signal}: {status}");
        }
        return;
    }
    let signal = std::env::var(CHILD).unwrap().parse().unwrap();
    let tree = crate::test_support::tempdir().unwrap();
    let scope = crate::test_support::short_tempdir().unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut service = crate::service::Server::bind(&scope.path().join("s")).unwrap();
    service.stop_on_signals(&stop).unwrap();
    let [ready, go_on] = hold_request("apply", scope.path());
    let target = tree.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let files = files_named(&target, ["a", "b"]);
    let [a, b] = &files;
    let authority = crate::restricted::tests::deleting_test_authority(tree.path(), 10);
    let mut control = TestControl::new(tree.path(), Some(Arc::new(authority)));
    control.writer.write_msg(&removals(&[&[a], &[b]])).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let wait_until = |what: &dyn Fn() -> bool| {
        while !what() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    wait_until(&|| ready.exists());
    assert_eq!(unsafe { libc::raise(signal) }, 0);
    assert!(stop.load(std::sync::atomic::Ordering::SeqCst));
    std::fs::write(&go_on, b"").unwrap();
    // The one under way had removed nothing yet, and says so. The connection
    // is still open here.
    assert_eq!(control.answer(), Ran(vec![false]));
    wait_until(&|| control.server.is_finished() || !b.exists());
    assert_eq!([a, b].map(|path| path.exists()), [true, true]);
    control.server.join().unwrap().unwrap();
}

#[test]
fn a_client_that_is_far_gets_its_replies_in_a_stronger_codec() {
    let root = crate::test_support::tempdir().unwrap();
    let file = root.path().join("file");
    std::fs::write(&file, b"text that compresses\n".repeat(1000)).unwrap();
    let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let serving = std::thread::spawn(move || {
        let session = ServeSession {
            over_ssh: true,
            ..ServeSession::new(Default::default())
        };
        serve(server.try_clone().unwrap(), server, session)
    });
    let mut writer = FrameWriter::new(client.try_clone().unwrap(), true);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: true,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::Control,
            number: None,
            retire_udp: false,
        })
        .unwrap();
    let hello = FrameReader::new(client.try_clone().unwrap()).read_msg::<Response>();
    assert!(matches!(hello.unwrap(), Response::HelloOk { .. }));
    let path = || file.as_os_str().as_bytes().to_vec();
    let range = || Request::ReadRange {
        path: path(),
        source: None,
        attempt: 0,
        off: 0,
        len: 20_000,
    };
    let small = || {
        Request::ReadSmallBatch(vec![crate::proto::SmallRead {
            path: path(),
            source: None,
            attempt: 0,
            len: 20_000,
        }])
    };
    let mut codec = |request| {
        writer.write_msg(&request).unwrap();
        // A frame starts with its length, which counts the codec after it.
        let mut start = [0; 5];
        (&client).read_exact(&mut start).unwrap();
        let length = u32::from_le_bytes(start[..4].try_into().unwrap()) as usize;
        let mut body = vec![0; length - 1];
        (&client).read_exact(&mut body).unwrap();
        start[4]
    };
    use crate::compression::{LZ4, ZSTD};
    assert_eq!([codec(range()), codec(small())], [LZ4, LZ4]);
    let mut notice = FrameWriter::with_preamble_written(client.try_clone().unwrap(), true);
    notice.write_msg(&Request::IsFar).unwrap();
    // Parts of large files are left to what writing them shows.
    assert_eq!([codec(range()), codec(small())], [LZ4, ZSTD]);
    client.shutdown(std::net::Shutdown::Both).unwrap();
    let _ = serving.join().unwrap();
}

/// A control connection may ask for a UDP port with its Hello, and only that of an ordinary
/// copy gets one. Nobody else sees the secret, and nobody gets in without it.
#[test]
fn an_ordinary_copy_gets_a_udp_port_with_its_hello() {
    let temporary = crate::test_support::tempdir().unwrap();
    let authority = Arc::new(crate::restricted::tests::tcp_test_authority(
        temporary.path(),
    ));
    let source = source_tests::approved_source(temporary.path());
    let ask = |allow_tcp, checker, udp| {
        let compress = !matches!(checker, Some(Checker::Source { .. }));
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || {
            serve(
                server.try_clone().unwrap(),
                server,
                ServeSession {
                    over_ssh: true,
                    allow_tcp,
                    loopback_only: true,
                    checker,
                    ..ServeSession::new(DescriptorSessionSlot::default())
                },
            )
        });
        let mut writer = FrameWriter::new(client.try_clone().unwrap(), true);
        writer
            .write_msg(&Request::Hello {
                udp,
                // That source does not allow it.
                compress,
                debug: false,
                token: Vec::new(),
                role: ConnectionRole::Control,
                number: None,
                retire_udp: false,
            })
            .unwrap();
        let answer = FrameReader::new(client).read_msg::<Response>().unwrap();
        drop(writer);
        let _ = served.join().unwrap();
        let Response::HelloOk { udp, .. } = answer else {
            panic!("{answer:?}");
        };
        udp
    };
    let asked = || {
        Some(crate::proto::EarlyUdp {
            port_lo: 0,
            port_hi: 0,
            client_ports: Vec::new(),
        })
    };
    assert_eq!(ask(true, None, None), None);
    assert_eq!(ask(false, None, asked()), None);
    for checker in [Checker::Destination(authority), source] {
        assert_eq!(ask(true, Some(checker), asked()), None);
    }
    let first = ask(true, None, asked()).unwrap();
    let second = ask(true, None, asked()).unwrap();
    assert!(first.port != 0 && first.secret.len() == syq_proto::udp::SECRET_LEN);
    assert!(first.secret != second.secret && first.token != second.token);
    assert!(!format!("{first:?}").contains(&format!("{:?}", first.secret)));
}

/// Files only go ahead over UDP, and only to whoever waits for them.
#[test]
fn a_connection_for_files_is_refused_where_nobody_waits_for_them() {
    let (mut client, server) = tcp_test_pair();
    let mut hello = tcp_test_hello(b"token");
    if let Request::Hello { role, .. } = &mut hello {
        *role = ConnectionRole::FilesAhead;
    }
    client.write_all(&7u32.to_be_bytes()).unwrap();
    FrameWriter::new(RecordWriter::tcp(client.try_clone().unwrap(), None), false)
        .write_msg(&hello)
        .unwrap();
    let error = serve_tcp(
        server,
        None,
        b"token".to_vec(),
        &Default::default(),
        None,
        DescriptorSessionSlot::default(),
        None,
        std::time::Instant::now() + Duration::from_secs(5),
    );
    let error = error.unwrap_err().to_string();
    assert!(error.contains("no files are to come"), "{error}");
}

/// Nothing of a connection that brings files stays once nobody wants them, even if its other end
/// neither goes on nor hears of that.
#[test]
fn a_connection_for_files_that_stalls_ends_with_the_request() {
    use crate::fsops::arriving::{Arriving, Taken};
    use syq_proto::udp as transport;
    let arriving = Arc::<Arriving>::default();
    let session = DescriptorSessionSlot::default();
    let asked = crate::proto::EarlyUdp {
        port_lo: 0,
        port_hi: 0,
        client_ports: Vec::new(),
    };
    let told = udp::listen_early(asked, true, false, session.clone(), arriving.clone()).unwrap();
    // The listener has one, too.
    let idle = Arc::strong_count(&arriving);
    let address = (std::net::Ipv4Addr::LOCALHOST, told.port).into();
    let route = transport::Route::untried(address, Duration::from_millis(1));
    let speeds = Default::default();
    let client = transport::Client::new(route, &told.secret, None, speeds, || true, || ());
    let client = client.unwrap();
    let own = transport::bind(0, 0, true).unwrap().1;
    let (_reader, writer) = client.connect_from(own, 1 << 20).unwrap().split();
    let mut writer = FrameWriter::new(writer, false);
    let mut hello = tcp_test_hello(&told.token);
    if let Request::Hello { role, .. } = &mut hello {
        *role = ConnectionRole::FilesAhead;
    }
    writer.write_msg(&hello).unwrap();
    let file = FileAhead {
        index: 0,
        data: vec![1; 1000],
        hash: [0; 32],
        meta: Default::default(),
    };
    writer.write_owned(Request::FilesAhead(vec![file])).unwrap();
    let is_busy = || Arc::strong_count(&arriving) > idle;
    let wait_until = |what: &str, is_so: &dyn Fn() -> bool| {
        let began = Instant::now();
        while !is_so() {
            assert!(began.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    wait_until("the connection did not begin", &is_busy);
    std::thread::sleep(Duration::from_millis(50));
    assert!(is_busy());
    drop(Taken(arriving.clone()));
    wait_until("the connection did not end", &|| !is_busy());
    session.close();
}
