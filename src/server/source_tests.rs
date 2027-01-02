use super::*;
use crate::restricted::source::{SourceAuthority, SourcePolicy};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

struct Channel {
    reader: FrameReader<UnixStream>,
    writer: FrameWriter<UnixStream>,
    socket: UnixStream,
    thread: Option<std::thread::JoinHandle<Result<()>>>,
}

impl Channel {
    fn new(socket: UnixStream, thread: std::thread::JoinHandle<Result<()>>) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self {
            reader: FrameReader::new(socket.try_clone().unwrap()),
            writer: FrameWriter::new(socket.try_clone().unwrap(), false),
            socket,
            thread: Some(thread),
        }
    }

    fn request(&mut self, request: Request) -> Response {
        self.writer.write_msg(&request).unwrap();
        self.reader.read_msg().unwrap()
    }

    fn hello(&mut self, role: ConnectionRole) -> Response {
        self.request(Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: Vec::new(),
            role,
            number: None,
            retire_udp: false,
        })
    }

    fn shutdown(&mut self) {
        self.writer.write_msg(&Request::Shutdown).unwrap();
        self.socket.shutdown(std::net::Shutdown::Write).unwrap();
        self.thread.take().unwrap().join().unwrap().unwrap();
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn source_policy(path: &Path) -> SourcePolicy {
    SourcePolicy {
        base: SourceRootBase::default(),
        selections: vec![SourceRootSelection {
            path: path.as_os_str().as_bytes().to_vec(),
            follow_root: false,
        }],
        resolved_base: None,
        selection_types: vec![crate::cli::SourceSelection::Named],
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        hashing: crate::hashing::HashPolicy {
            algorithm: crate::hashing::HashAlgorithm::Sha256,
            ..Default::default()
        },
        preservation: Default::default(),
        sparse: false,
        compressed: false,
        transport: crate::restricted::source::SourceTransport::refused(),
        send_rate: None,
        limits: crate::delegation::CopyLimits {
            max_entries: 100,
            max_total_bytes: 16 << 20,
            max_file_bytes: 16 << 20,
            hash_block_bytes: MIN_HASH_BLOCK_BYTES,
            max_connections: 4,
            max_deletions: 0,
        },
        preview: false,
        outer_root: None,
    }
}

fn registration(policy: &SourcePolicy) -> Request {
    Request::RegisterSourceRoots {
        base: policy.base.clone(),
        selections: policy.selections.clone(),
        symlink_policy: policy.symlink_policy,
        shared_workers: 1,
        independent_handoff_workers: 0,
    }
}

/// Checks that only what is at `path` is read.
pub(super) fn approved_source(path: &Path) -> Checker {
    let until = Instant::now() + Duration::from_secs(30);
    Checker::source(SourceAuthority::new(source_policy(path), until).unwrap())
}

#[test]
fn restricted_controls_report_only_requested_capacity_after_authorization() {
    let dir = crate::test_support::tempdir().unwrap();
    let policy = source_policy(dir.path());
    let source_hashing = policy.hashing;
    let source = SourceAuthority::new(policy, Instant::now() + Duration::from_secs(30)).unwrap();
    let destination = Arc::new(crate::restricted::tests::time_preserving_test_authority(
        dir.path(),
    ));
    let limit = crate::resources::Capacity::estimate(192 << 20, 64);
    for (checker, policy) in [
        (Checker::source(source), source_hashing),
        (
            Checker::Destination(destination.clone()),
            destination.hash_policy(),
        ),
    ] {
        let compress = checker.destination().is_some();
        let (client, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let session = checker.connection_session();
            let result = serve(
                server.try_clone().unwrap(),
                server,
                ServeSession {
                    over_ssh: true,
                    checker: Some(checker.clone()),
                    capacity: Some(limit),
                    ..ServeSession::new(session.clone())
                },
            );
            checker.end_connection(&session, true);
            result
        });
        let mut channel = Channel::new(client, thread);
        let hello = channel.request(Request::Hello {
            udp: None,
            compress,
            debug: false,
            token: Vec::new(),
            role: ConnectionRole::Control,
            number: None,
            retire_udp: false,
        });
        assert!(matches!(hello, Response::HelloOk { .. }));
        assert!(matches!(
            channel.request(Request::ConfigureHashing(policy)),
            Response::Ok
        ));
        let capacity = channel.request(Request::ConfigureTransferHashing(policy));
        assert!(
            matches!(capacity, Response::Configured(value) if value == limit),
            "{capacity:?}"
        );
        let mut unauthorized = policy;
        unauthorized.transfer_integrity = !policy.transfer_integrity;
        let error = channel.request(Request::ConfigureTransferHashing(unauthorized));
        assert!(
            matches!(error, Response::Err(_) | Response::EndpointError(_)),
            "{error:?}"
        );
        channel.shutdown();
    }
}

struct SourceServer {
    authority: Arc<SourceAuthority>,
    session: DescriptorSessionSlot,
    control: Channel,
    connections: Arc<crate::private_broker::ConnectionRegistry>,
}

impl SourceServer {
    fn new(policy: SourcePolicy) -> Self {
        Self::with_writer(policy, |socket| socket)
    }

    fn with_writer<W: Write + Send + 'static>(
        policy: SourcePolicy,
        writer: impl FnOnce(UnixStream) -> W + Send + 'static,
    ) -> Self {
        let authority =
            SourceAuthority::new(policy, Instant::now() + Duration::from_secs(30)).unwrap();
        let session = DescriptorSessionSlot::default();
        let (client, server) = UnixStream::pair().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        server
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let source = authority.clone();
        let descriptors = session.clone();
        let thread = std::thread::spawn(move || {
            let checker = Checker::Source {
                authority: source,
                descriptors,
            };
            let session = checker.connection_session();
            let result = serve(
                server.try_clone().unwrap(),
                writer(server),
                ServeSession {
                    over_ssh: true,
                    allow_tcp: true,
                    checker: Some(checker.clone()),
                    ..ServeSession::new(session.clone())
                },
            );
            checker.end_connection(&session, true);
            result
        });
        let mut control = Channel::new(client, thread);
        assert!(matches!(
            control.hello(ConnectionRole::Control),
            Response::HelloOk { .. }
        ));
        Self {
            authority,
            session,
            control,
            connections: Arc::new(crate::private_broker::ConnectionRegistry::new(
                Duration::from_secs(5),
            )),
        }
    }

    fn register(&mut self, request: Request) -> Vec<RegisteredSourceRoot> {
        match self.control.request(request) {
            Response::SourceRootsRegistered(roots) => roots,
            other => panic!("registration failed: {other:?}"),
        }
    }

    fn worker(&self, role: ConnectionRole) -> (Channel, Response) {
        let (client, server) = UnixStream::pair().unwrap();
        let output = server.try_clone().unwrap();
        let input = self.connections.track(server).unwrap();
        let source = self.authority.clone();
        let descriptors = self.session.clone();
        let thread = std::thread::spawn(move || {
            let checker = Checker::Source {
                authority: source,
                descriptors,
            };
            run_named(input, output, checker, false)
        });
        let mut worker = Channel::new(client, thread);
        let hello = worker.hello(role);
        (worker, hello)
    }
}

impl Drop for SourceServer {
    fn drop(&mut self) {
        self.authority.close();
        self.connections.shutdown_all();
    }
}

fn read(source: Option<RegisteredPath>, length: u32) -> Request {
    Request::ReadRange {
        path: b"/ignored/path".to_vec(),
        source,
        attempt: 0,
        off: 0,
        len: length,
    }
}

/// Approved sources of several copies share a process, where nothing tells such
/// numbers of one from those of another.
#[test]
fn an_approved_source_gives_up_no_workers() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut source = SourceServer::new(source_policy(dir.path()));
    let control = &mut source.control;
    control
        .writer
        .write_msg(&Request::GaveUp(vec![u64::MAX]))
        .unwrap();
    let ended = control.thread.take().unwrap().join().unwrap();
    let error = ended.unwrap_err();
    assert!(error.to_string().contains("no workers to give up"));
    // Nor does it keep the number of a worker, if that has one.
    given_up::Worker::new(&FsOps::new(), u64::MAX).unwrap();
}

/// So it is for a restricted receiver: each scan is held to the grant.
#[test]
fn a_restricted_receiver_checks_each_of_several_scans() {
    let dir = crate::test_support::tempdir().unwrap();
    for path in ["target/one", "target/two", "outside"] {
        fs::create_dir_all(dir.path().join(path)).unwrap();
        fs::write(dir.path().join(path).join("file"), b"data").unwrap();
    }
    let authority = crate::restricted::tests::time_preserving_test_authority(dir.path());
    let checker = Checker::Destination(Arc::new(authority));
    let (client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let session = checker.connection_session();
        let result = serve(
            server.try_clone().unwrap(),
            server,
            ServeSession {
                over_ssh: true,
                checker: Some(checker.clone()),
                ..ServeSession::new(session.clone())
            },
        );
        checker.end_connection(&session, true);
        result
    });
    let mut control = Channel::new(client, thread);
    let hello = control.request(Request::Hello {
        udp: None,
        compress: true,
        debug: false,
        token: Vec::new(),
        role: ConnectionRole::Control,
        number: None,
        retire_udp: false,
    });
    assert!(matches!(hello, Response::HelloOk { .. }));
    let path = |name: &str| dir.path().join(name).as_os_str().as_bytes().to_vec();
    // How many entries are given and scans completed, and whether one is refused.
    let mut answers = |names: &[&str]| {
        let request = Request::Scans {
            roots: names.iter().map(|name| (path(name), None)).collect(),
            ignore: Vec::new(),
            report_ignored: true,
        };
        control.writer.write_msg(&request).unwrap();
        let (mut entries, mut done, mut refused) = (0, 0, false);
        while done < names.len() && !refused {
            match control.reader.read_msg().unwrap() {
                Response::ScanBatch(batch) => entries += batch.len(),
                Response::ScanDone => done += 1,
                Response::Err(_) => refused = true,
                other => panic!("{other:?}"),
            }
        }
        // Nothing of those after a refusal follows.
        let paths = vec![path("target/one")];
        let next = control.request(Request::PruneLookup { paths });
        assert!(matches!(next, Response::Stats(found) if found[0].is_some()));
        (entries, done, refused)
    };
    assert_eq!(answers(&["target/one", "target/two"]), (4, 2, false));
    let some = ["target/one", "outside", "target/two"];
    assert_eq!(answers(&some), (2, 1, true));
    control.shutdown();
}

/// Several scans in one request are each held to what one alone is, and the
/// first that fails ends them.
#[test]
fn several_scans_are_answered_in_turn_until_one_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let file = dir.path().join("file");
    fs::write(&file, b"data").unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/other"), b"more").unwrap();
    let scans = |sources: Vec<RegisteredPath>, ignore: &[&str]| Request::Scans {
        roots: sources
            .into_iter()
            .map(|source| (b"source".to_vec(), Some(source)))
            .collect(),
        ignore: ignore.iter().map(ToString::to_string).collect(),
        report_ignored: false,
    };
    let sizes = |response: Response| match response {
        Response::ScanBatch(batch) => batch
            .into_iter()
            .map(|entry| (entry.path, entry.size))
            .collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    let policy = source_policy(&file);
    let mut approved = SourceServer::new(policy.clone());
    let registered = approved.register(registration(&policy));
    let exact = registered[0].selection.clone();
    let beneath = exact.join(b"extra").unwrap();
    let request = scans(vec![exact.clone(), beneath, exact.clone()], &[]);
    assert!(request.control_only());
    assert!(!request.allowed_on_source_worker());
    assert_eq!(sizes(approved.control.request(request)), [(vec![], 4)]);
    let next = |control: &mut Channel| control.reader.read_msg::<Response>().unwrap();
    assert!(matches!(next(&mut approved.control), Response::ScanDone));
    assert!(matches!(next(&mut approved.control), Response::Err(_)));
    // Nothing of the third one follows.
    let hashing = Request::ConfigureHashing(policy.hashing);
    let answer = approved.control.request(hashing);
    assert!(matches!(answer, Response::Ok), "{answer:?}");
    approved.control.shutdown();

    let (client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        serve(
            server.try_clone().unwrap(),
            server,
            ServeSession {
                over_ssh: true,
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
    });
    let mut control = Channel::new(client, thread);
    assert!(matches!(
        control.hello(ConnectionRole::Control),
        Response::HelloOk { .. }
    ));
    let mut selections = policy;
    selections
        .selections
        .extend(source_policy(dir.path()).selections);
    let Response::SourceRootsRegistered(roots) = control.request(registration(&selections)) else {
        panic!("source registration failed");
    };
    let exact = &roots[0].selection;
    let sub = roots[1].selection.join(b"sub").unwrap();
    for rejected in [
        vec![],
        vec![exact.clone(); crate::descriptor_broker::MAX_SOURCE_ROOTS + 1],
    ] {
        assert!(matches!(
            control.request(scans(rejected, &[])),
            Response::Err(_)
        ));
    }
    // One for the destination, which this session has none of.
    let destination = Request::Scans {
        roots: vec![(b"dst".to_vec(), None)],
        ignore: vec![],
        report_ignored: true,
    };
    assert!(matches!(control.request(destination), Response::Err(_)));
    // A later refusal neither loses the first results nor sends the last one.
    let gone = roots[1].selection.join(b"gone").unwrap();
    let request = scans(
        vec![exact.clone(), sub.clone(), gone, exact.clone()],
        &["other"],
    );
    assert_eq!(sizes(control.request(request)), [(vec![], 4)]);
    assert!(matches!(next(&mut control), Response::ScanDone));
    let found = sizes(next(&mut control));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(next(&mut control), Response::ScanIgnoredCount(1)));
    assert!(matches!(next(&mut control), Response::ScanDone));
    assert!(matches!(next(&mut control), Response::Err(_)));
    assert!(matches!(
        control.request(Request::ConfigureHashing(crate::hashing::HashPolicy {
            algorithm: Default::default(),
            transfer_integrity: false,
            transfer_hash_type: None,
        })),
        Response::Ok
    ));
    control.shutdown();
}

/// Reading a whole tree in one request is for the control connection of an
/// ordinary session. Restricted sessions have no request that covers it.
#[test]
fn tree_reads_require_an_ordinary_control() {
    let dir = crate::test_support::tempdir().unwrap();
    fs::write(dir.path().join("file"), b"data").unwrap();
    let request = |source: &RegisteredPath| {
        Request::ReadTree(crate::diff::Tree {
            source: source.clone(),
            mapped: None,
            path: b"tree".to_vec(),
            directory: true,
            ignore: vec![],
            where_expression: None,
            expression_now: 0,
            digest: Some(crate::hashing::HashAlgorithm::Sha256),
            on_request: None,
        })
    };
    let policy = source_policy(dir.path());
    let mut approved = SourceServer::new(policy.clone());
    let roots = approved.register(registration(&policy));
    let source = roots[0].selection.clone();
    assert!(request(&source).control_only());
    let mapped = || {
        let Request::ReadTree(mut tree) = request(&source) else {
            unreachable!()
        };
        tree.mapped = Some(crate::diff::Paths(vec![b"file".to_vec()]));
        Request::ReadTree(tree)
    };
    assert!(
        matches!(approved.control.request(mapped()), Response::Err(error) if error.contains("not valid on an approved source"))
    );
    assert!(!request(&source).allowed_on_source_worker());
    assert!(
        matches!(approved.control.request(request(&source)), Response::Err(error) if error.contains("not valid on an approved source"))
    );
    let wants = || Request::TreeWants(vec![true]);
    assert!(wants().control_only() && !wants().allowed_on_source_worker());
    assert!(matches!(
        approved.control.request(wants()),
        Response::Err(_)
    ));
    let (mut worker, _) = approved.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    assert!(matches!(worker.request(request(&source)), Response::Err(_)));
    assert!(matches!(worker.request(mapped()), Response::Err(_)));
    assert!(matches!(worker.request(wants()), Response::Err(_)));
    worker.shutdown();
    approved.control.shutdown();

    let restricted = Arc::new(crate::restricted::tests::time_preserving_test_authority(
        dir.path(),
    ));
    let (client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let checker = Checker::Destination(restricted);
        let session = checker.connection_session();
        let result = serve(
            server.try_clone().unwrap(),
            server,
            ServeSession {
                over_ssh: true,
                checker: Some(checker.clone()),
                ..ServeSession::new(session.clone())
            },
        );
        checker.end_connection(&session, true);
        result
    });
    let mut control = Channel::new(client, thread);
    let hello = control.request(Request::Hello {
        udp: None,
        compress: true,
        debug: false,
        token: Vec::new(),
        role: ConnectionRole::Control,
        number: None,
        retire_udp: false,
    });
    assert!(matches!(hello, Response::HelloOk { .. }));
    assert!(
        matches!(control.request(request(&source)), Response::Err(error) if error.contains("not valid on a restricted destination"))
    );
    assert!(
        matches!(control.request(mapped()), Response::Err(error) if error.contains("not valid on a restricted destination"))
    );
    assert!(
        matches!(control.request(wants()), Response::Err(error) if error.contains("not valid on a restricted destination"))
    );
    control.shutdown();

    let (client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        serve(
            server.try_clone().unwrap(),
            server,
            ServeSession {
                over_ssh: true,
                ..ServeSession::new(DescriptorSessionSlot::default())
            },
        )
    });
    let mut control = Channel::new(client, thread);
    control.hello(ConnectionRole::Control);
    let Response::SourceRootsRegistered(roots) = control.request(registration(&policy)) else {
        panic!("source registration failed");
    };
    let Response::TreeRows(rows) = control.request(request(&roots[0].selection)) else {
        panic!("tree read failed");
    };
    let hash = crate::hashing::HashAlgorithm::Sha256.hash(b"data");
    let digests: Vec<_> = rows.iter().map(|(_, digest)| *digest).collect();
    assert_eq!(digests, [None, Some(hash)]);
    assert!(matches!(
        control.reader.read_msg::<Response>().unwrap(),
        Response::ScanDone
    ));

    // On request, the entries come first, and only while they are read may
    // digests be asked for.
    assert!(!matches!(
        control.request(wants()),
        Response::TreeDigests(_)
    ));
    let on_request = |unasked| {
        let mut request = request(&roots[0].selection);
        let Request::ReadTree(tree) = &mut request else {
            unreachable!()
        };
        tree.on_request = Some(crate::diff::OnRequest {
            window: crate::diff::LOCAL_WINDOW,
            unasked,
        });
        request
    };
    let read = |control: &mut Channel, wanted: Vec<bool>| {
        let Response::TreeRows(rows) = control.request(on_request(0)) else {
            panic!("tree read failed");
        };
        assert!(rows.len() == 2 && rows.iter().all(|(_, digest)| digest.is_none()));
        let end = control.reader.read_msg::<Response>().unwrap();
        assert!(matches!(end, Response::TreeRows(rows) if rows.is_empty()));
        control.request(Request::TreeWants(wanted))
    };
    assert!(
        matches!(read(&mut control, vec![false, true]), Response::TreeDigests(digests) if digests == [hash])
    );
    assert!(matches!(
        control.request(Request::TreeWants(vec![])),
        Response::ScanDone
    ));
    // Digests that come along are complete before the client has said anything.
    // It does so all the same, and can then go on with other requests.
    let Response::TreeRows(rows) = control.request(on_request(crate::diff::UNASKED)) else {
        panic!("tree read failed");
    };
    let digests: Vec<_> = rows.iter().map(|(_, digest)| *digest).collect();
    assert_eq!(digests, [None, Some(hash)]);
    let end = control.reader.read_msg::<Response>().unwrap();
    assert!(matches!(end, Response::TreeRows(rows) if rows.is_empty()));
    let done = control.reader.read_msg::<Response>().unwrap();
    assert!(matches!(done, Response::ScanDone));
    for wanted in [vec![false, true], vec![]] {
        control
            .writer
            .write_msg(&Request::TreeWants(wanted))
            .unwrap();
    }
    // After a failure, requests that are still on their way find no one.
    assert!(
        matches!(read(&mut control, vec![true; 5]), Response::Err(error) if error.contains("too early"))
    );
    assert!(control.reader.read_msg::<Response>().is_err());
    control.thread.take().unwrap().join().unwrap().unwrap();
}

#[test]
fn approved_source_control_and_worker_confine_reads_hashes_stats_and_mutation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let approved = temporary.path().join("approved");
    let secret = temporary.path().join("secret");
    fs::write(&approved, b"approved").unwrap();
    fs::write(&secret, b"secret").unwrap();
    let policy = source_policy(&approved);
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    assert!(matches!(
        server.control.request(read(None, 6)),
        Response::Err(_)
    ));
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    assert!(
        matches!(server.control.request(read(Some(source.clone()), 8)), Response::Err(error) if error.contains("direct data worker"))
    );
    let (mut worker, hello) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    assert!(matches!(hello, Response::HelloOk { .. }));
    assert!(
        matches!(worker.request(read(Some(source.clone()), 8)), Response::Block { data, .. } if data == b"approved")
    );
    assert!(matches!(worker.request(Request::FileHash {
        path: secret.as_os_str().as_bytes().to_vec(), source: Some(source.clone()),
    }), Response::FileHash { size: 8, hash } if hash == crate::hashing::HashAlgorithm::Sha256.hash(b"approved")));
    assert!(matches!(worker.request(Request::StatMany {
        paths: vec![secret.as_os_str().as_bytes().to_vec()], sources: Some(vec![source.clone()]), follow: true,
    }), Response::Stats(entries) if entries.len() == 1 && entries[0].as_ref().unwrap().size == 8));
    let sibling = RegisteredPath::new(source.root(), b"secret".to_vec()).unwrap();
    for channel in [&mut server.control, &mut worker] {
        assert!(matches!(
            channel.request(read(Some(sibling.clone()), 6)),
            Response::Err(_)
        ));
        assert!(matches!(
            channel.request(Request::Apply {
                ops: vec![Op::Remove {
                    path: approved.as_os_str().as_bytes().to_vec()
                }],
            }),
            Response::Err(_)
        ));
        assert!(matches!(
            channel.request(Request::Canonicalize {
                path: b"/".to_vec()
            }),
            Response::Err(_)
        ));
    }
    assert_eq!(fs::read(&approved).unwrap(), b"approved");
    assert_eq!(fs::read(&secret).unwrap(), b"secret");
    worker.shutdown();
    server.control.shutdown();
}

/// A batch of whole-file hashes answers for each file as a request of its own
/// would: one the approval does not cover, or that grew past its limit, is
/// refused without its hash, and the others are hashed.
#[test]
fn approved_source_hashes_only_the_approved_files_of_a_batch() {
    let temporary = crate::test_support::tempdir().unwrap();
    let approved = temporary.path().join("approved");
    fs::create_dir(&approved).unwrap();
    fs::write(approved.join("small"), b"approved").unwrap();
    fs::write(approved.join("large"), vec![1; 2000]).unwrap();
    fs::write(temporary.path().join("secret"), b"secret").unwrap();
    let mut policy = source_policy(&approved);
    policy.preview = true;
    policy.limits.max_file_bytes = 1000;
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let root = roots[0].selection.clone();
    let inside = |name: &[u8]| Some(root.join(name).unwrap());
    let outside = RegisteredPath::new(root.root(), b"secret".to_vec()).unwrap();
    let (mut worker, _) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    let files = [Some(outside), inside(b"small"), None, inside(b"large")];
    let secret = temporary
        .path()
        .join("secret")
        .as_os_str()
        .as_bytes()
        .to_vec();
    let batch = Request::FileHashBatch(
        files
            .into_iter()
            .map(|source| crate::proto::HashedFile {
                path: secret.clone(),
                source,
            })
            .collect(),
    );
    for channel in [&mut server.control, &mut worker] {
        let response = channel.request(batch.clone());
        let Response::FileHashBatch(hashes) = response else {
            panic!("unexpected reply {response:?}");
        };
        let expected = crate::hashing::HashAlgorithm::Sha256.hash(b"approved");
        assert!(
            matches!(
                hashes.as_slice(),
                [Err(_), Ok((8, hash)), Err(_), Err(limit)]
                    if *hash == expected && limit.message.contains("byte limit")
            ),
            "{hashes:?}"
        );
    }
    worker.shutdown();
    server.control.shutdown();
}

/// Grouped comparison of small files reads only registered files, only on
/// workers, and counts every compared byte against the approved total.
#[test]
fn approved_source_compares_small_files_in_batches_within_its_limits() {
    let temporary = crate::test_support::tempdir().unwrap();
    let approved = temporary.path().join("approved");
    fs::write(&approved, b"approved").unwrap();
    let mut policy = source_policy(&approved);
    policy.limits.max_total_bytes = 12;
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let batch = |source: &RegisteredPath| Request::ReadDifferingBatch {
        block: MIN_HASH_BLOCK_BYTES,
        reads: vec![DifferingRead {
            path: b"/ignored".to_vec(),
            source: Some(source.clone()),
            attempt: 0,
            len: 8,
            expected: vec![crate::hashing::HashAlgorithm::Sha256.hash(b"different")],
            compare_only: false,
        }],
    };
    assert!(
        matches!(server.control.request(batch(&source)), Response::Err(error) if error.contains("direct data worker"))
    );
    let (mut worker, _) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    assert!(matches!(
        worker.request(batch(&source)),
        Response::DifferingBlocks(blocks) if blocks.len() == 1 && blocks[0].is_ok()
    ));
    let sibling = RegisteredPath::new(source.root(), b"secret".to_vec()).unwrap();
    assert!(matches!(worker.request(batch(&sibling)), Response::Err(_)));
    // 8 of the 12 approved bytes are used; another 8 would pass the limit.
    assert!(
        matches!(worker.request(batch(&source)), Response::Err(error) if error.contains("total-byte limit"))
    );
    worker.shutdown();
    server.control.shutdown();
}

#[test]
fn compact_and_regular_comparisons_share_one_source_allowance() {
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("approved");
    fs::write(&path, b"approved").unwrap();
    let mut policy = source_policy(&path);
    policy.limits.max_total_bytes = 12;
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let reads = |selected| {
        vec![DifferingRead {
            path: b"/ignored".to_vec(),
            source: Some(selected),
            attempt: 0,
            len: 8,
            expected: Vec::new(),
            compare_only: false,
        }]
    };
    let block = MIN_HASH_BLOCK_BYTES;
    let compact = |selected| Request::ReadCompactDifferingBatch {
        block,
        reads: reads(selected),
    };
    assert!(matches!(
        server.control.request(compact(source.clone())),
        Response::Err(_)
    ));
    let (mut worker, _) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    let sibling = RegisteredPath::new(source.root(), b"other".to_vec()).unwrap();
    assert!(matches!(worker.request(compact(sibling)), Response::Err(_)));
    assert!(matches!(worker.request(compact(source.clone())),
        Response::DifferingBlocks(blocks) if blocks.len() == 1 && blocks[0].as_ref().unwrap().data == b"approved"));
    let same = Request::ReadDifferingBatch {
        block,
        reads: reads(source),
    };
    assert!(matches!(worker.request(same), Response::Err(e) if e.contains("total-byte limit")));
    worker.shutdown();
    server.control.shutdown();
}

#[test]
fn approved_source_worker_rejects_wrong_roles_and_loses_access_with_control() {
    let temporary = crate::test_support::tempdir().unwrap();
    fs::write(temporary.path().join("file"), b"approved").unwrap();
    let policy = source_policy(temporary.path());
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    for role in [
        ConnectionRole::Control,
        ConnectionRole::DestinationWorker {
            destination: None,
            copy_sources: Vec::new(),
        },
    ] {
        let (_worker, hello) = server.worker(role);
        assert!(matches!(hello, Response::Err(_)));
    }
    let roots = server.register(register);
    let source = roots[0].selection.join(b"file").unwrap();
    let (mut worker, hello) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    assert!(matches!(hello, Response::HelloOk { .. }));
    server.control.shutdown();
    assert!(server.session.is_closed());
    assert!(matches!(
        worker.request(read(Some(source), 8)),
        Response::Err(_)
    ));
    worker.shutdown();
}

#[test]
fn approved_source_stream_enforces_shared_limit_for_each_chunk() {
    let temporary = crate::test_support::tempdir().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, vec![7; 2048]).unwrap();
    let mut policy = source_policy(&file);
    policy.limits.max_total_bytes = 512;
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let (mut worker, hello) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    assert!(matches!(hello, Response::HelloOk { .. }));
    assert!(matches!(
        worker.request(Request::ReadStream(ReadStreamRequest {
            path: Vec::new(),
            source: Some(source),
            attempt: 0,
            off: 0,
            end: 2048,
            block: 512,
        })),
        Response::Ok
    ));
    assert!(
        matches!(worker.reader.read_msg::<Response>().unwrap(), Response::Block { data, .. } if data.len() == 512)
    );
    assert!(
        matches!(worker.reader.read_msg::<Response>().unwrap(), Response::Err(error) if error.contains("total-byte"))
    );
    assert!(matches!(
        worker.reader.read_msg::<Response>().unwrap(),
        Response::ReadStreamDone
    ));
    worker.writer.write_msg(&Request::StopReadStream).unwrap();
    worker.shutdown();
    server.control.shutdown();
}

#[test]
fn approved_source_scan_entry_limit_is_enforced_before_emitting_the_batch() {
    let temporary = crate::test_support::tempdir().unwrap();
    fs::write(temporary.path().join("one"), b"one").unwrap();
    fs::write(temporary.path().join("two"), b"two").unwrap();
    let mut policy = source_policy(temporary.path());
    policy.limits.max_entries = 1;
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    server
        .control
        .writer
        .write_msg(&Request::Scan {
            root: b"/unapproved".to_vec(),
            source: Some(source),
            follow_root: false,
            ignore: Vec::new(),
            report_ignored: true,
        })
        .unwrap();
    loop {
        match server.control.reader.read_msg::<Response>().unwrap() {
            Response::ScanBatch(entries) => {
                assert!(entries.iter().all(|entry| entry.path.is_empty()))
            }
            Response::Err(error) => {
                assert!(error.contains("entry limit"), "{error}");
                break;
            }
            other => panic!("unexpected scan response: {other:?}"),
        }
    }
    server.control.shutdown();
}

/// An approved source starts an unencrypted listener only when its command
/// asks for one.
#[test]
fn approved_source_tcp_is_unencrypted_only_when_approved_so() {
    let temporary = crate::test_support::tempdir().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, b"approved").unwrap();
    for unencrypted in [false, true] {
        let mut policy = source_policy(&file);
        policy.transport = crate::restricted::source::SourceTransport {
            permission: if unencrypted {
                crate::delegation::DataPermission::Unencrypted
            } else {
                crate::delegation::DataPermission::Encrypted
            },
            port_lo: 0,
            port_hi: 0,
            congestion_control: None,
        };
        let register = registration(&policy);
        let mut server = SourceServer::new(policy);
        server.register(register);
        let response = server.control.request(Request::TcpListen {
            key: None,
            token: vec![23; 16],
            port_lo: 0,
            port_hi: 0,
            congestion_control: None,
            send_rate: None,
        });
        assert_eq!(
            matches!(response, Response::TcpListening { .. }),
            unencrypted,
            "{response:?}"
        );
    }
}

#[test]
fn approved_source_udp_shares_the_rate_and_read_scope_and_ends_with_control() {
    approved_source_udp(false);
}

#[test]
fn a_replacement_retires_silent_udp_at_the_source_worker_limit() {
    approved_source_udp(true);
}

fn approved_source_udp(replace: bool) {
    use syq_proto::udp;
    let temporary = crate::test_support::tempdir().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut policy = source_policy(&file);
    policy.transport.permission = crate::delegation::DataPermission::Encrypted;
    policy.limits.max_connections = 2; // The control and one worker.
    policy.transport.port_lo = 0;
    policy.transport.port_hi = 0;
    policy.send_rate = Some(1 << 30);
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let secret = [19; udp::SECRET_LEN];
    let listen = |send_rate| Request::UdpListen {
        secret: secret.to_vec(),
        token: vec![23; 16],
        port_lo: 0,
        port_hi: 0,
        send_rate,
        client_port: None,
    };
    assert!(matches!(
        server.control.request(listen(None)),
        Response::Err(_)
    ));
    let approved = listen(Some(1 << 30));
    let Response::UdpListening { port, .. } = server.control.request(approved.clone()) else {
        panic!("approved UDP listener did not start")
    };
    assert!(matches!(server.control.request(approved), Response::Err(_)));
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let wait = Duration::from_secs(3);
    let probes = udp::Probes::start(vec![address], &secret, wait, vec![]).unwrap();
    let route = probes.first(&[address], Instant::now() + wait).unwrap();
    let client =
        udp::Client::new(route, &secret, None, Default::default(), || true, || {}).unwrap();
    let stream = client.connect().unwrap();
    stream.set_read_deadline(Some(Instant::now() + wait));
    let (reader, writer) = stream.split();
    let mut reader = FrameReader::new(reader);
    let mut writer = FrameWriter::new(writer, false);
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: vec![23; 16],
            role: ConnectionRole::SourceWorker {
                roots: roots.clone(),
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
    writer.write_msg(&read(Some(source.clone()), 8)).unwrap();
    assert!(
        matches!(reader.read_msg::<Response>().unwrap(), Response::Block { data, .. } if data == b"approved")
    );
    writer
        .write_msg(&Request::Apply {
            ops: vec![Op::Remove {
                path: file.as_os_str().as_bytes().to_vec(),
            }],
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(_)
    ));
    if replace {
        // The coordinator cannot send Shutdown on the lost path. Keep both
        // UDP halves open until the replacement has been admitted.
        let (client, socket) = UnixStream::pair().unwrap();
        let checker = Checker::Source {
            authority: server.authority.clone(),
            descriptors: server.session.clone(),
        };
        let thread = std::thread::spawn(move || {
            serve(
                socket.try_clone()?,
                socket,
                ServeSession {
                    checker: Some(checker.clone()),
                    ..ServeSession::new(checker.connection_session())
                },
            )
        });
        let mut replacement = Channel::new(client, thread);
        let hello = replacement.request(Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token: vec![],
            number: None,
            role: ConnectionRole::SourceWorker {
                roots,
                send_budget: None,
            },
            retire_udp: true,
        });
        assert!(matches!(hello, Response::HelloOk { .. }), "{hello:?}");
        assert!(
            matches!(replacement.request(read(Some(source), 8)), Response::Block { data, .. } if data == b"approved")
        );
        replacement.shutdown();
    }
    server.control.shutdown();
    assert_eq!(fs::read(file).unwrap(), b"approved");
    assert!(!server.authority.is_open());
}

#[test]
fn approved_source_tcp_requires_encryption_and_keeps_workers_read_only() {
    let temporary = crate::test_support::tempdir().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut policy = source_policy(&file);
    policy.transport = crate::restricted::source::SourceTransport {
        permission: crate::delegation::DataPermission::Encrypted,
        port_lo: 0,
        port_hi: 0,
        congestion_control: None,
    };
    policy.send_rate = Some(1 << 30);
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let key = vec![19; crate::tcp_records::KEY_LEN];
    let token = vec![23; 16];
    let listen = |key: Option<Vec<u8>>, send_rate| Request::TcpListen {
        key,
        token: token.clone(),
        port_lo: 0,
        port_hi: 0,
        congestion_control: None,
        send_rate,
    };
    assert!(matches!(
        server.control.request(listen(None, Some(1 << 30))),
        Response::Err(_)
    ));
    assert!(matches!(
        server.control.request(listen(Some(key.clone()), None)),
        Response::Err(_)
    ));
    assert!(matches!(
        server.control.request(Request::CreateSendBudget {
            rate: 2 << 30,
            gently: false
        }),
        Response::Err(_)
    ));
    let Response::SendBudget(budget) = server.control.request(Request::CreateSendBudget {
        rate: 1 << 30,
        gently: false,
    }) else {
        panic!("approved sender budget was not issued")
    };
    let Response::TcpListening { port, .. } = server
        .control
        .request(listen(Some(key.clone()), Some(1 << 30)))
    else {
        panic!("approved listener did not start")
    };
    assert!(matches!(
        server
            .control
            .request(listen(Some(key.clone()), Some(1 << 30))),
        Response::Err(_)
    ));

    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.write_all(&7u32.to_be_bytes()).unwrap();
    let mut writer = FrameWriter::new(
        RecordWriter::new(socket.try_clone().unwrap(), Some(Cipher::new(&key, 7, 1))),
        false,
    );
    let mut reader = FrameReader::new(RecordReader::new(
        socket.try_clone().unwrap(),
        Some(Cipher::new(&key, 7, 2)),
    ));
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token,
            role: ConnectionRole::SourceWorker {
                roots,
                send_budget: Some(budget),
            },
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    writer.write_msg(&read(Some(source), 8)).unwrap();
    assert!(
        matches!(reader.read_msg::<Response>().unwrap(), Response::Block { data, .. } if data == b"approved")
    );
    writer
        .write_msg(&Request::Apply {
            ops: vec![Op::Remove {
                path: file.as_os_str().as_bytes().to_vec(),
            }],
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::Err(_)
    ));
    writer.write_msg(&Request::Shutdown).unwrap();
    socket.shutdown(std::net::Shutdown::Both).unwrap();
    server.control.shutdown();
    assert_eq!(fs::read(file).unwrap(), b"approved");
}

#[test]
fn approved_source_ssh_worker_uses_approved_budget_even_when_ticket_is_omitted() {
    let temporary = crate::test_support::tempdir().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut policy = source_policy(&file);
    policy.send_rate = Some(1 << 30);
    let register = registration(&policy);
    let mut server = SourceServer::new(policy);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let other = DescriptorSessionSlot::default();
    let (_, foreign) = other.send_budget(1 << 30).unwrap();
    let (_rejected, response) = server.worker(ConnectionRole::SourceWorker {
        roots: roots.clone(),
        send_budget: Some(foreign),
    });
    assert!(matches!(response, Response::Err(_)));
    let (mut worker, response) = server.worker(ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    });
    assert!(matches!(response, Response::HelloOk { .. }));
    let (approved, _) = server
        .authority
        .sending_budget(&server.session)
        .unwrap()
        .unwrap();
    let (session_budget, _) = server.session.send_budget(1 << 30).unwrap();
    assert!(Arc::ptr_eq(&approved, &session_budget));
    approved.close();
    worker.writer.write_msg(&read(Some(source), 8)).unwrap();
    // A closed shared budget stops the response. Omitting the ticket must not
    // leave an unpaced writer that can return file data anyway.
    assert!(worker.reader.read_msg::<Response>().is_err());
    server.control.shutdown();
}

#[test]
fn approved_source_control_disconnect_revokes_tcp_while_control_response_is_busy() {
    use std::sync::{atomic::AtomicBool, atomic::Ordering, mpsc};

    struct ReleaseOnDrop(mpsc::SyncSender<()>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let _ = self.0.try_send(());
        }
    }

    struct PausedWriter {
        inner: UnixStream,
        armed: Arc<AtomicBool>,
        entered: mpsc::SyncSender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Write for PausedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.armed.swap(false, Ordering::AcqRel) {
                self.entered.send(()).unwrap();
                self.release.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            self.inner.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let temporary = crate::test_support::tempdir().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut policy = source_policy(&file);
    policy.transport = crate::restricted::source::SourceTransport {
        permission: crate::delegation::DataPermission::Encrypted,
        port_lo: 0,
        port_hi: 0,
        congestion_control: None,
    };
    let register = registration(&policy);
    let armed = Arc::new(AtomicBool::new(false));
    let pause = armed.clone();
    let (entered, waiting) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let mut server = SourceServer::with_writer(policy, move |inner| PausedWriter {
        inner,
        armed: pause,
        entered,
        release: released,
    });
    // Drop before the server on assertion failure so its join never waits
    // for the writer's safety timeout.
    let release = ReleaseOnDrop(release);
    let roots = server.register(register);
    let source = roots[0].selection.clone();
    let role = ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    };
    // An individual worker's EOF must not revoke the control's authority.
    let (mut worker, hello) = server.worker(role.clone());
    assert!(matches!(hello, Response::HelloOk { .. }));
    worker.shutdown();
    assert!(server.authority.is_open());

    let key = vec![19; crate::tcp_records::KEY_LEN];
    let token = vec![23; 16];
    let Response::TcpListening { port, .. } = server.control.request(Request::TcpListen {
        key: Some(key.clone()),
        token: token.clone(),
        port_lo: 0,
        port_hi: 0,
        congestion_control: None,
        send_rate: None,
    }) else {
        panic!("approved listener did not start")
    };
    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket.write_all(&7u32.to_be_bytes()).unwrap();
    let mut writer = FrameWriter::new(
        RecordWriter::new(socket.try_clone().unwrap(), Some(Cipher::new(&key, 7, 1))),
        false,
    );
    let mut reader = FrameReader::new(RecordReader::new(
        socket.try_clone().unwrap(),
        Some(Cipher::new(&key, 7, 2)),
    ));
    writer
        .write_msg(&Request::Hello {
            udp: None,
            compress: false,
            debug: false,
            token,
            role: role.clone(),
            number: None,
            retire_udp: false,
        })
        .unwrap();
    assert!(matches!(
        reader.read_msg::<Response>().unwrap(),
        Response::HelloOk { .. }
    ));
    writer.write_msg(&read(Some(source.clone()), 8)).unwrap();
    assert!(
        matches!(reader.read_msg::<Response>().unwrap(), Response::Block { data, .. } if data == b"approved")
    );

    armed.store(true, Ordering::Release);
    server
        .control
        .writer
        .write_msg(&Request::TransportStats)
        .unwrap();
    waiting.recv_timeout(Duration::from_secs(3)).unwrap();
    server
        .control
        .socket
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut report = Instant::now() + Duration::from_secs(1);
    while server.authority.is_open() {
        assert!(
            Instant::now() < deadline,
            "source authority stayed open while control was busy"
        );
        if Instant::now() >= report {
            eprintln!("source disconnect fixture: control is busy; authority is still open");
            report += Duration::from_secs(1);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let control_busy = !server.control.thread.as_ref().unwrap().is_finished();
    let session_open = !server.session.is_closed();
    let admission = server.authority.acquire(&role, false).err();
    let response = writer
        .write_msg(&read(Some(source), 8))
        .and_then(|()| reader.read_msg::<Response>());
    drop(release);
    socket.shutdown(std::net::Shutdown::Both).unwrap();

    assert!(
        control_busy,
        "control must still be blocked on its response"
    );
    assert!(session_open, "control must still own its session");
    assert_eq!(
        admission.unwrap().to_string(),
        "source authorization is closed"
    );
    // The encrypted data worker explicitly refuses further reads. A timeout
    // is not evidence of revoked authority.
    assert!(
        matches!(&response, Ok(Response::Err(error)) if error == "source authorization is closed"),
        "expected closed-source denial, received {response:?}"
    );
}
