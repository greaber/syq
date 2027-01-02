use super::*;
use crate::proto::{Op, ReadStreamRequest, SmallRead};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::Duration;

fn policy(path: &Path) -> SourcePolicy {
    SourcePolicy {
        base: SourceRootBase::default(),
        selections: vec![SourceRootSelection {
            path: path.as_os_str().as_bytes().to_vec(),
            follow_root: false,
        }],
        resolved_base: None,
        selection_types: vec![crate::cli::SourceSelection::Named],
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        hashing: Default::default(),
        preservation: Default::default(),
        sparse: false,
        compressed: false,
        transport: SourceTransport::refused(),
        send_rate: None,
        limits: CopyLimits {
            max_entries: 100,
            max_total_bytes: 1024,
            max_file_bytes: 1024,
            hash_block_bytes: crate::proto::MIN_HASH_BLOCK_BYTES,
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
        shared_workers: 0,
        independent_handoff_workers: 0,
    }
}

struct Fixture {
    authority: Arc<SourceAuthority>,
    control: SourceConnection,
    ops: FsOps,
    roots: Vec<RegisteredSourceRoot>,
}

impl Fixture {
    fn new(policy: SourcePolicy) -> Self {
        let request = registration(&policy);
        let authority =
            SourceAuthority::new(policy, Instant::now() + Duration::from_secs(30)).unwrap();
        let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
        let mut ops = FsOps::new();
        let response = control.register(&mut ops, &request).unwrap();
        let Response::SourceRootsRegistered(roots) = response else {
            panic!("unexpected registration: {response:?}")
        };
        Self {
            authority,
            control,
            ops,
            roots,
        }
    }

    fn worker(&self) -> SourceConnection {
        self.authority.acquire(&self.role(), false).unwrap()
    }

    fn role(&self) -> ConnectionRole {
        ConnectionRole::SourceWorker {
            roots: self.roots.clone(),
            send_budget: None,
        }
    }

    fn source(&self) -> RegisteredPath {
        self.roots[0].selection.clone()
    }
}

/// A real approved source with exactly one file's worth of payload.
/// Return its registered selection for the worker's planned source.
pub(crate) fn approved_file(
    path: &Path,
    bytes: u64,
    block: u64,
) -> (RegisteredPath, impl FnMut(Request) -> Response + Send) {
    let mut approval = policy(path);
    approval.hashing.transfer_integrity = true;
    approval.limits.max_file_bytes = bytes;
    approval.limits.max_total_bytes = bytes;
    approval.limits.hash_block_bytes = block;
    let mut fixture = Fixture::new(approval);
    let worker = fixture.worker();
    (fixture.source(), move |request| {
        let _keep_open = &fixture.control;
        worker
            .authorize(&request)
            .expect("a single copy must fit its byte allowance");
        let response = fixture.ops.handle(&request);
        fixture.authority.check_response(&response).unwrap();
        response
    })
}

fn read(source: Option<RegisteredPath>, len: u32) -> Request {
    Request::ReadRange {
        path: b"/untrusted/display/path".to_vec(),
        source,
        attempt: 0,
        off: 0,
        len,
    }
}

fn error_response(response: &Response) -> bool {
    matches!(response, Response::Err(_) | Response::EndpointError(_))
}

#[test]
fn registration_checks_approved_selectors_before_opening_paths() {
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("approved");
    fs::write(&path, b"approved").unwrap();
    let policy = policy(&path);
    let request = registration(&policy);
    let authority = SourceAuthority::new(policy, Instant::now() + Duration::from_secs(30)).unwrap();
    let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
    let mut ops = FsOps::new();
    for changed in 0..4 {
        let mut altered = request.clone();
        let Request::RegisterSourceRoots {
            base,
            selections,
            symlink_policy,
            ..
        } = &mut altered
        else {
            unreachable!()
        };
        match changed {
            0 => base.path = Some(b"/".to_vec()),
            1 => selections[0].path = b"/unapproved/path".to_vec(),
            2 => selections[0].follow_root = true,
            _ => *symlink_policy = OperatorSymlinkPolicy::FollowAll,
        }
        assert!(control.register(&mut ops, &altered).is_err());
    }
    let mut excess = request.clone();
    if let Request::RegisterSourceRoots { shared_workers, .. } = &mut excess {
        *shared_workers = 4;
    }
    assert!(control.register(&mut ops, &excess).is_err());
    assert!(matches!(
        control.register(&mut ops, &request).unwrap(),
        Response::SourceRootsRegistered(_)
    ));
    assert!(control.register(&mut ops, &request).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"approved");
}

#[test]
fn worker_admission_binds_the_exact_approved_descriptor_session() {
    let temp = crate::test_support::tempdir().unwrap();
    let approved = temp.path().join("approved");
    let secret = temp.path().join("secret");
    fs::write(&approved, b"approved").unwrap();
    fs::write(&secret, b"secret").unwrap();
    let mut fixture = Fixture::new(policy(&approved));
    let foreign = Fixture::new(policy(&secret));
    assert!(fixture
        .authority
        .acquire(&ConnectionRole::Control, false)
        .is_err());
    assert!(fixture.authority.acquire(&fixture.role(), true).is_err());
    assert!(fixture.authority.acquire(&foreign.role(), false).is_err());
    assert!(fixture
        .authority
        .acquire(
            &ConnectionRole::DestinationWorker {
                destination: None,
                copy_sources: Vec::new(),
            },
            false
        )
        .is_err());

    let worker = fixture.worker();
    assert!(worker
        .register(&mut fixture.ops, &registration(&policy(&secret)))
        .is_err());
    let mut widened = fixture.roots.clone();
    widened[0].selection = RegisteredPath::new(widened[0].selection.root(), Vec::new()).unwrap();
    widened[0].expected_leaf = None;
    widened[0].leaf_ticket = None;
    assert!(fixture
        .authority
        .acquire(
            &ConnectionRole::SourceWorker {
                roots: widened,
                send_budget: None,
            },
            false
        )
        .is_err());
}

#[test]
fn exact_leaf_reads_ignore_display_paths_and_refuse_siblings_and_guards() {
    let temp = crate::test_support::tempdir().unwrap();
    let approved = temp.path().join("approved");
    let secret = temp.path().join("secret");
    fs::write(&approved, b"approved").unwrap();
    fs::write(&secret, b"secret").unwrap();
    let mut fixture = Fixture::new(policy(&approved));
    let worker = fixture.worker();
    let request = read(Some(fixture.source()), 8);
    worker.authorize(&request).unwrap();
    let response = fixture.ops.handle(&request);
    fixture.authority.check_response(&response).unwrap();
    assert!(matches!(response, Response::Block { data, .. } if data == b"approved"));
    let sibling = RegisteredPath::new(fixture.source().root(), b"secret".to_vec()).unwrap();
    assert!(worker.authorize(&read(Some(sibling), 6)).is_err());
    assert!(worker.authorize(&read(None, 6)).is_err());
    fs::rename(&approved, temp.path().join("old")).unwrap();
    fs::write(&approved, b"replaced").unwrap();
    // The existing read descriptor still names the approved inode. A fresh
    // attempt must not open the replacement now occupying its old pathname.
    assert!(
        matches!(fixture.ops.handle(&request), Response::Block { data, .. } if data == b"approved")
    );
    let mut reopened = request;
    if let Request::ReadRange { attempt, .. } = &mut reopened {
        *attempt = 1;
    }
    assert!(error_response(&fixture.ops.handle(&reopened)));
}

#[test]
fn directory_reads_and_scans_keep_pinned_roots_and_refuse_symlink_escapes() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("approved");
    let outside = temp.path().join("outside");
    fs::create_dir(&directory).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(directory.join("file"), b"approved").unwrap();
    fs::write(outside.join("file"), b"secret!!").unwrap();
    symlink(&outside, directory.join("escape")).unwrap();
    let mut fixture = Fixture::new(policy(&directory));
    let worker = fixture.worker();
    let escape = read(Some(fixture.source().join(b"escape/file").unwrap()), 8);
    worker.authorize(&escape).unwrap();
    assert!(error_response(&fixture.ops.handle(&escape)));
    assert!(fixture.source().join(b"../outside/file").is_err());

    fs::rename(&directory, temp.path().join("moved")).unwrap();
    symlink(&outside, &directory).unwrap();
    let request = read(Some(fixture.source().join(b"file").unwrap()), 8);
    worker.authorize(&request).unwrap();
    assert!(
        matches!(fixture.ops.handle(&request), Response::Block { data, .. } if data == b"approved")
    );

    let root = fixture.source();
    let scan = Request::Scan {
        root: outside.as_os_str().as_bytes().to_vec(),
        source: Some(root.clone()),
        follow_root: true,
        ignore: Vec::new(),
        report_ignored: false,
    };
    worker.authorize(&scan).unwrap();
    let source = fixture.ops.source_scan_root(Some(&root)).unwrap().unwrap();
    let mut entries = Vec::new();
    crate::scan::scan_descriptor(
        source.root,
        &source.relative,
        source.expected_leaf,
        false,
        false,
        &[],
        false,
        &mut |batch| {
            fixture
                .control
                .record_scan(&root, batch.iter().map(|entry| entry.path.as_slice()))?;
            entries.extend(batch);
            Ok(())
        },
        &mut |_| Ok(()),
        &mut |_| {},
    )
    .unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry.path == b"escape" && entry.kind == crate::proto::Kind::Symlink));
    assert!(!entries.iter().any(|entry| entry.path == b"escape/file"));
}

#[test]
fn followed_operator_symlinks_work_but_never_escape_a_hard_root() {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"approved").unwrap();
    fs::write(temp.path().join("secret"), b"secret").unwrap();
    symlink("file", root.join("inside")).unwrap();
    symlink("../secret", root.join("escape")).unwrap();
    let mut approved = policy(&root.join("inside"));
    approved.symlink_policy = OperatorSymlinkPolicy::FollowAll;
    approved.selections[0].follow_root = true;
    approved.base = SourceRootBase {
        path: Some(root.as_os_str().as_bytes().to_vec()),
        confined: true,
    };
    approved.selections[0].path = b"inside".to_vec();
    let mut fixture = Fixture::new(approved);
    let worker = fixture.worker();
    let request = read(Some(fixture.source()), 8);
    worker.authorize(&request).unwrap();
    assert!(
        matches!(fixture.ops.handle(&request), Response::Block { data, .. } if data == b"approved")
    );

    let mut escaped = policy(&root);
    escaped.symlink_policy = OperatorSymlinkPolicy::FollowAll;
    escaped.base = SourceRootBase {
        path: Some(root.as_os_str().as_bytes().to_vec()),
        confined: true,
    };
    escaped.selections[0] = SourceRootSelection {
        path: b"escape".to_vec(),
        follow_root: true,
    };
    let request = registration(&escaped);
    let authority =
        SourceAuthority::new(escaped, Instant::now() + Duration::from_secs(30)).unwrap();
    let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
    assert!(error_response(
        &control.register(&mut FsOps::new(), &request).unwrap()
    ));
}

#[test]
fn approved_sources_never_admit_mutation_or_pathname_authority() {
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("file");
    fs::write(&path, b"unchanged").unwrap();
    let fixture = Fixture::new(policy(&path));
    let requests = [
        Request::Apply {
            ops: vec![Op::Remove {
                path: path.as_os_str().as_bytes().to_vec(),
            }],
        },
        Request::Canonicalize {
            path: b"/".to_vec(),
        },
        Request::CheckOperatorDirectory {
            path: b"/".to_vec(),
            allow_missing: true,
            symlink_policy: OperatorSymlinkPolicy::FollowAll,
            require_search: false,
        },
        Request::ListDir {
            directory: b"/".to_vec(),
            confined_root: None,
            prefix: Vec::new(),
            limit: 1000,
            symlink_policy: OperatorSymlinkPolicy::FollowAll,
            detailed: false,
            follow_final_symlinks: true,
        },
        // The server makes this an ordinary scan first, which is authorized.
        Request::ScanRegistered {
            roots: vec![(path.as_os_str().as_bytes().to_vec(), Default::default())],
            follow_root: false,
            ignore: Vec::new(),
            contents: None,
        },
        Request::CreateSendBudget {
            rate: 1,
            gently: false,
        },
        Request::Pace { rate: Some(1) },
        Request::TcpListen {
            key: None,
            token: Vec::new(),
            port_lo: 0,
            port_hi: 0,
            congestion_control: None,
            send_rate: None,
        },
        Request::DestinationResults { records: true },
        Request::FinishDestinationResults,
    ];
    for request in requests {
        assert!(fixture.control.authorize(&request).is_err(), "{request:?}");
        assert!(fixture.worker().authorize(&request).is_err(), "{request:?}");
    }
    assert_eq!(fs::read(&path).unwrap(), b"unchanged");
}

#[test]
fn source_byte_connection_and_entry_limits_are_shared_and_atomic() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut approved = policy(temp.path());
    approved.limits.max_connections = 3;
    approved.limits.max_total_bytes = 10;
    approved.limits.max_entries = 2;
    let fixture = Fixture::new(approved);
    let first = fixture.worker();
    let second = fixture.worker();
    assert!(fixture.authority.acquire(&fixture.role(), false).is_err());
    first
        .authorize(&read(Some(fixture.source().join(b"one").unwrap()), 6))
        .unwrap();
    second
        .authorize(&read(Some(fixture.source().join(b"two").unwrap()), 4))
        .unwrap();
    assert!(first
        .authorize(&read(Some(fixture.source().join(b"one").unwrap()), 1))
        .is_err());
    assert!(second
        .record_scan(&fixture.source(), [b"three".as_slice()])
        .is_err());
    first
        .record_scan(&fixture.source(), [b"one".as_slice(), b"two".as_slice()])
        .unwrap();
    assert_eq!(fixture.authority.state.lock().unwrap().paths.len(), 2);
    assert_eq!(fixture.authority.state.lock().unwrap().requested_bytes, 10);
    drop(second);
    assert!(fixture.authority.acquire(&fixture.role(), false).is_ok());
}

#[test]
fn the_entry_count_is_exact_for_distinct_paths_named_many_times() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut approved = policy(temp.path());
    approved.limits.max_entries = 3000;
    approved.limits.max_total_bytes = u64::MAX;
    let fixture = Fixture::new(approved);
    let (first, second) = (fixture.worker(), fixture.worker());
    let name = |index: usize| format!("dir/file-{index}").into_bytes();
    let path = |index: usize| fixture.source().join(&name(index)).unwrap();
    // Scan the first thousand, then read every path twice in a row on one
    // connection, a third time on another, and once more in a batch.
    let names = (0..1000).map(name).collect::<Vec<_>>();
    first
        .record_scan(&fixture.source(), names.iter().map(Vec::as_slice))
        .unwrap();
    for index in 0..3000 {
        first.authorize(&read(Some(path(index)), 1)).unwrap();
        first.authorize(&read(Some(path(index)), 1)).unwrap();
        second
            .authorize(&read(Some(path(2999 - index)), 1))
            .unwrap();
    }
    let batch = (0..3000)
        .step_by(7)
        .map(|index| SmallRead {
            path: Vec::new(),
            source: Some(path(index)),
            attempt: 0,
            len: 1,
        })
        .collect();
    second.authorize(&Request::ReadSmallBatch(batch)).unwrap();
    assert_eq!(fixture.authority.state.lock().unwrap().paths.len(), 3000);
    // The limit is full: one more distinct path is refused, on either
    // connection, while repeats still pass.
    assert!(first.authorize(&read(Some(path(3000)), 1)).is_err());
    assert!(second
        .record_scan(&fixture.source(), [name(3000).as_slice()])
        .is_err());
    first.authorize(&read(Some(path(0)), 1)).unwrap();
    first.authorize(&read(Some(path(0)), 1)).unwrap();
    assert_eq!(fixture.authority.state.lock().unwrap().paths.len(), 3000);
}

#[test]
fn each_authority_keys_its_path_digests_differently() {
    let temp = crate::test_support::tempdir().unwrap();
    let one = Fixture::new(policy(temp.path()));
    let two = Fixture::new(policy(temp.path()));
    assert_ne!(one.authority.path_key, two.authority.path_key);
    let path = one.source().join(b"file").unwrap();
    assert_ne!(
        one.authority.path_digest(&path),
        two.authority.path_digest(&path)
    );
}

#[test]
fn rejected_batches_do_not_consume_authority_and_streams_charge_each_chunk() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut approved = policy(temp.path());
    approved.limits.max_total_bytes = 8;
    let fixture = Fixture::new(approved);
    let worker = fixture.worker();
    let reference = fixture.source().join(b"file").unwrap();
    let bad = Request::ReadSmallBatch(vec![
        SmallRead {
            path: Vec::new(),
            source: Some(reference.clone()),
            attempt: 0,
            len: 4,
        },
        SmallRead {
            path: Vec::new(),
            source: None,
            attempt: 0,
            len: 4,
        },
    ]);
    assert!(worker.authorize(&bad).is_err());
    assert_eq!(fixture.authority.state.lock().unwrap().requested_bytes, 0);
    assert!(fixture.authority.state.lock().unwrap().paths.is_empty());
    let stream = ReadStreamRequest {
        path: Vec::new(),
        source: Some(reference.clone()),
        attempt: 0,
        off: 0,
        end: 8,
        block: 512,
    };
    worker
        .authorize(&Request::ReadStream(stream.clone()))
        .unwrap();
    assert_eq!(fixture.authority.state.lock().unwrap().requested_bytes, 0);
    worker.authorize(&stream.next_request()).unwrap();
    assert!(worker.authorize(&read(Some(reference), 1)).is_err());
}

#[test]
fn control_close_and_expiry_revoke_existing_workers_and_pending_output() {
    let temp = crate::test_support::tempdir().unwrap();
    let fixture = Fixture::new(policy(temp.path()));
    let worker = fixture.worker();
    let source = fixture.source();
    drop(fixture.control);
    assert!(worker.authorize(&read(Some(source.clone()), 1)).is_err());
    assert!(worker.record_scan(&source, [b"file".as_slice()]).is_err());
    assert!(worker.authority.check_response(&Response::Ok).is_err());
    worker.authorize(&Request::StopReadStream).unwrap();
    worker
        .authority
        .check_response(&Response::ReadStreamDone)
        .unwrap();
    let expired = policy(temp.path());
    let authority = SourceAuthority::new(expired, Instant::now() - Duration::from_secs(1)).unwrap();
    assert!(authority.acquire(&ConnectionRole::Control, false).is_err());
}

#[test]
fn hashing_and_metadata_stay_within_the_approved_read_policy() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut fixture = Fixture::new(policy(&file));
    let hash = Request::FileHash {
        path: b"/unused".to_vec(),
        source: Some(fixture.source()),
    };
    assert!(matches!(
        fixture.control.file_hash(&mut fixture.ops, &hash).unwrap(),
        Response::FileHash { size: 8, .. }
    ));
    assert!(fixture
        .control
        .authorize(&Request::ConfigurePreservation {
            selection: Default::default(),
            sparse: false,
            destination: true,
            follows_rsync: false,
            own_links: false,
            skips_unmet_conditions: false,
            unchecked_keep: false,
            sets_groups: false,
        })
        .is_err());
    assert!(fixture
        .control
        .authorize(&Request::ConfigurePreservation {
            selection: crate::inode_metadata::Selection {
                xattrs: true,
                ..Default::default()
            },
            sparse: false,
            destination: false,
            follows_rsync: false,
            own_links: false,
            skips_unmet_conditions: false,
            unchecked_keep: false,
            sets_groups: false,
        })
        .is_err());
    fs::write(&file, vec![0; 1025]).unwrap();
    assert!(fixture.control.file_hash(&mut fixture.ops, &hash).is_err());
    assert!(fixture
        .control
        .authorize(&read(Some(fixture.source()), 1025))
        .is_err());
}

/// A batch too long is refused whole. So is any batch once the approval has
/// ended, as a single request is. A reply with a refusal for each file would
/// look like a successful one, which an ended approval lets no connection
/// send.
#[test]
fn an_ended_approval_refuses_a_batch_of_hashes_whole() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut fixture = Fixture::new(policy(&file));
    let worker = fixture.worker();
    let batch = Request::FileHashBatch(vec![crate::proto::HashedFile {
        path: Vec::new(),
        source: Some(fixture.source()),
    }]);
    assert!(matches!(
        worker.file_hash(&mut fixture.ops, &batch).unwrap(),
        Response::FileHashBatch(hashes) if matches!(hashes.as_slice(), [Ok((8, _))])
    ));
    let Request::FileHashBatch(file) = &batch else {
        unreachable!()
    };
    let long = Request::FileHashBatch(vec![file[0].clone(); crate::proto::MAX_HASHED_FILES + 1]);
    assert!(worker.file_hash(&mut fixture.ops, &long).is_err());
    drop(fixture.control);
    assert!(worker.file_hash(&mut fixture.ops, &batch).is_err());
}

/// A dry run's approval lets the copy list its sources and compare whole
/// files by hash, as a preview does, but no request that returns file
/// contents or block hashes, which would read them.
#[test]
fn a_dry_runs_approval_lists_and_compares_but_reads_no_contents() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("file");
    fs::write(&file, b"approved").unwrap();
    let mut preview = policy(&file);
    preview.preview = true;
    let mut fixture = Fixture::new(preview);
    let worker = fixture.worker();
    let source = Some(fixture.source());
    fixture
        .control
        .authorize(&Request::StatMany {
            paths: vec![b"/unused".to_vec()],
            sources: Some(vec![fixture.source()]),
            follow: false,
        })
        .unwrap();
    let hash = Request::FileHash {
        path: b"/unused".to_vec(),
        source: source.clone(),
    };
    assert!(matches!(
        worker.file_hash(&mut fixture.ops, &hash).unwrap(),
        Response::FileHash { size: 8, .. }
    ));
    let reads = [
        read(source.clone(), 8),
        Request::ReadComparedRange {
            path: Vec::new(),
            source: source.clone(),
            attempt: 0,
            off: 0,
            len: 8,
            expected: [0; 32],
        },
        Request::ReadSmallBatch(vec![SmallRead {
            path: Vec::new(),
            source: source.clone(),
            attempt: 0,
            len: 8,
        }]),
        Request::ReadDifferingBatch {
            block: crate::proto::MIN_HASH_BLOCK_BYTES,
            reads: vec![crate::proto::DifferingRead {
                path: Vec::new(),
                source: source.clone(),
                attempt: 0,
                len: 8,
                expected: Vec::new(),
                compare_only: true,
            }],
        },
        Request::ReadCompactDifferingBatch {
            block: crate::proto::MIN_HASH_BLOCK_BYTES,
            reads: vec![crate::proto::DifferingRead {
                path: Vec::new(),
                source: source.clone(),
                attempt: 0,
                len: 8,
                expected: Vec::new(),
                compare_only: true,
            }],
        },
        Request::ReadStream(ReadStreamRequest {
            path: Vec::new(),
            source: source.clone(),
            attempt: 0,
            off: 0,
            end: 8,
            block: 512,
        }),
        Request::HashBlocks {
            off: 0,
            path: Vec::new(),
            source: source.clone(),
            which: Which::Final,
            copy_id: [0; 16],
            block: crate::proto::MIN_HASH_BLOCK_BYTES,
            len: 8,
            attempt: 0,
        },
    ];
    for request in &reads {
        let error = worker.authorize(request).unwrap_err();
        assert!(
            error.to_string().contains("dry run"),
            "{request:?}: {error}"
        );
    }
    assert_eq!(fixture.authority.state.lock().unwrap().requested_bytes, 0);
    // The same approval for a copy reads them.
    let fixture = Fixture::new(policy(&file));
    let worker = fixture.worker();
    let source = Some(fixture.source());
    worker.authorize(&read(source.clone(), 8)).unwrap();
}

#[test]
fn checked_whole_file_hash_stops_between_chunks() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("file");
    fs::write(&file, vec![0; 4 << 20]).unwrap();
    let fixture = Fixture::new(policy(&file));
    let mut ops = FsOps::new();
    ops.initialize_sources(&fixture.roots).unwrap();
    let mut largest = 0;
    let result = ops.file_hash_checked(b"/unused", Some(&fixture.source()), &mut |_, size| {
        largest = largest.max(size);
        if size > 0 {
            fixture.authority.close();
        }
        fixture
            .authority
            .check_open(&fixture.authority.state.lock().unwrap())
    });
    assert!(result.is_err());
    assert_eq!(largest, 1 << 20);
}

#[test]
fn typed_source_selections_cannot_gain_a_different_read_scope() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    fs::write(&file, b"payload").unwrap();
    for (path, kind) in [
        (directory.path(), crate::cli::SourceSelection::File),
        (file.as_path(), crate::cli::SourceSelection::Directory),
        (file.as_path(), crate::cli::SourceSelection::Contents),
    ] {
        let mut policy = policy(path);
        policy.selection_types = vec![kind];
        let request = registration(&policy);
        let authority =
            SourceAuthority::new(policy, Instant::now() + Duration::from_secs(30)).unwrap();
        let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
        assert!(control.register(&mut FsOps::new(), &request).is_err());
        assert!(authority.state.lock().unwrap().roots.is_empty());
    }
    assert_eq!(fs::read(file).unwrap(), b"payload");
}

#[test]
fn overlapping_native_descriptor_estimates_keep_the_live_worker_limit() {
    let directory = crate::test_support::tempdir().unwrap();
    let mut policy = policy(directory.path());
    policy.limits.max_connections = 3; // Two workers and one control.
    let mut request = registration(&policy);
    if let Request::RegisterSourceRoots {
        shared_workers,
        independent_handoff_workers,
        ..
    } = &mut request
    {
        // Native TCP registration estimates both its shared workers and the
        // independent handoffs those same workers may need for SSH fallback.
        *shared_workers = 2;
        *independent_handoff_workers = 2;
    }
    let authority = SourceAuthority::new(policy, Instant::now() + Duration::from_secs(30)).unwrap();
    let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
    let mut ops = FsOps::new();
    let Response::SourceRootsRegistered(roots) = control.register(&mut ops, &request).unwrap()
    else {
        panic!("registration failed");
    };
    let role = ConnectionRole::SourceWorker {
        roots,
        send_budget: None,
    };
    let _first = authority.acquire(&role, false).unwrap();
    let _second = authority.acquire(&role, false).unwrap();
    assert!(authority.acquire(&role, false).is_err());
}

/// A source whose reader works elsewhere than where the command's relative
/// paths start reads them from its resolved base: the coordinator registers
/// the base and selections as the command names them, and the registration
/// must still match them.
#[test]
fn relative_selections_are_read_from_the_resolved_base() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir(temp.path().join("projects")).unwrap();
    fs::write(temp.path().join("projects/data"), b"approved").unwrap();
    // Here, in this process's own directory, the relative name means
    // something else.
    let mut resolved = policy_with_base(b"projects");
    resolved.resolved_base = Some(temp.path().join("projects").as_os_str().as_bytes().to_vec());
    let mut fixture = Fixture::new(resolved);
    let worker = fixture.worker();
    let request = read(Some(fixture.source()), 8);
    worker.authorize(&request).unwrap();
    let response = fixture.ops.handle(&request);
    assert!(matches!(response, Response::Block { data, .. } if data == b"approved"));
    // The registration still has to be the command's.
    let mut other = policy_with_base(b"elsewhere");
    other.resolved_base = Some(temp.path().as_os_str().as_bytes().to_vec());
    let authority = SourceAuthority::new(other, Instant::now() + Duration::from_secs(30)).unwrap();
    let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
    let changed = registration(&policy_with_base(b"projects"));
    assert!(control.register(&mut FsOps::new(), &changed).is_err());
    // A resolved base is absolute.
    let mut relative = policy(Path::new("data"));
    relative.resolved_base = Some(b"projects".to_vec());
    assert!(SourceAuthority::new(relative, Instant::now() + Duration::from_secs(30)).is_err());
}

fn policy_with_base(base: &[u8]) -> SourcePolicy {
    let mut policy = policy(Path::new("data"));
    policy.base.path = Some(base.to_vec());
    policy
}

/// A source account whose home directory is reached through a symlink, as
/// when `/home` links elsewhere, reads its relative sources from where the
/// home really is, as its own login does, without `--follow-src`. A link in
/// the paths the command gives is still refused.
#[test]
fn a_linked_home_reads_relative_sources_without_following_links() {
    let temp = crate::test_support::tempdir().unwrap();
    let real = temp.path().join("real");
    fs::create_dir_all(real.join("alice/projects")).unwrap();
    fs::write(real.join("alice/data"), b"homedata").unwrap();
    fs::write(real.join("alice/projects/data"), b"projdata").unwrap();
    symlink(real.join("alice/projects"), real.join("alice/linked")).unwrap();
    symlink(&real, temp.path().join("home")).unwrap();
    let named = temp.path().join("home/alice");
    let home = fs::canonicalize(&named).unwrap();
    let read_through = |base: &[&str], home: &Path| -> Option<Vec<u8>> {
        let command = ["cp", "--from", "host-b"]
            .iter()
            .chain(base)
            .chain(&["--src", "data", "--as", "copy"])
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        let directive = crate::directive::issue(
            crate::directive::Binding {
                enrollment: crate::enrollment::EnrollmentId::random(),
                generation: 1,
                account: "alice".into(),
                role: crate::directive::Role::Source,
            },
            command,
            "~".into(),
            (Default::default(), None),
            [1; 32],
        )
        .unwrap();
        let reads = crate::directive::source_rules(&directive, home).unwrap();
        // The coordinator registers what its command names.
        let request = Request::RegisterSourceRoots {
            base: reads.base.clone(),
            selections: reads.selections.clone(),
            symlink_policy: reads.symlink_policy,
            shared_workers: 0,
            independent_handoff_workers: 0,
        };
        let authority =
            SourceAuthority::new(reads.clone(), Instant::now() + Duration::from_secs(30)).unwrap();
        let control = authority
            .acquire(&ConnectionRole::Control, reads.compressed)
            .unwrap();
        let mut ops = FsOps::new();
        let Ok(Response::SourceRootsRegistered(roots)) = control.register(&mut ops, &request)
        else {
            return None;
        };
        let worker = authority
            .acquire(
                &ConnectionRole::SourceWorker {
                    roots: roots.clone(),
                    send_budget: None,
                },
                reads.compressed,
            )
            .unwrap();
        let request = read(Some(roots[0].selection.clone()), 8);
        worker.authorize(&request).unwrap();
        match ops.handle(&request) {
            Response::Block { data, .. } => Some(data.into_vec()),
            _ => None,
        }
    };
    // With no base, and with a relative one.
    assert_eq!(read_through(&[], &home).as_deref(), Some(&b"homedata"[..]));
    assert_eq!(
        read_through(&["-C", "projects"], &home).as_deref(),
        Some(&b"projdata"[..])
    );
    // Walking the home as it is named would meet its link.
    assert_eq!(read_through(&[], &named), None);
    // A link in the base the command gives is refused, as for any copy
    // that does not follow source symlinks.
    assert_eq!(read_through(&["-C", "linked"], &home), None);
}

/// Registration uses the selections pinned for the sandbox. One that used
/// them and failed is not repeated: a retry would resolve the selections
/// afresh, and the sandbox names the objects pinned before.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_registration_of_pinned_selections_is_not_retried() {
    let temp = crate::test_support::tempdir().unwrap();
    let present = temp.path().join("present");
    fs::write(&present, b"approved").unwrap();
    let authority =
        SourceAuthority::new(policy(&present), Instant::now() + Duration::from_secs(30)).unwrap();
    authority.pin_selections();
    let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
    let response = control
        .register(&mut FsOps::new(), &registration(&policy(&present)))
        .unwrap();
    assert!(
        matches!(response, Response::SourceRootsRegistered(_)),
        "{response:?}"
    );

    let missing = temp.path().join("missing");
    let request = registration(&policy(&missing));
    let authority =
        SourceAuthority::new(policy(&missing), Instant::now() + Duration::from_secs(30)).unwrap();
    authority.pin_selections();
    assert_eq!(
        authority.inspect_pinned(|pinned| pinned[0].is_err()),
        Some(true)
    );
    let control = authority.acquire(&ConnectionRole::Control, false).unwrap();
    let mut ops = FsOps::new();
    let response = control.register(&mut ops, &request).unwrap();
    assert!(error_response(&response), "{response:?}");
    // The name now resolves, but registration does not look again.
    fs::write(&missing, b"replacement").unwrap();
    let error = control.register(&mut ops, &request).unwrap_err();
    assert!(format!("{error:#}").contains("already failed"), "{error:#}");
    assert!(authority.state.lock().unwrap().roots.is_empty());
}
