use crate::process::CommandExt as _;
#[test]
fn ensure_copy_length_resizes_only_when_needed() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("output");
    fs::write(&path, b"abcdef").unwrap();
    let writer = File::options().write(true).open(&path).unwrap();
    // An unnecessary ftruncate would fail on this read-only descriptor.
    let reader = File::open(&path).unwrap();
    ensure_copy_length(&reader, 6).unwrap();
    ensure_copy_length(&writer, 3).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"abc");
    ensure_copy_length(&writer, 6).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"abc\0\0\0");
    ensure_copy_length(&writer, 0).unwrap();
    ensure_copy_length(&reader, 0).unwrap();
}

#[test]
fn sparse_write_finishes_at_the_write_end() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("stage");
    let writer = File::create(&path).unwrap();
    write_data(&writer, b"prefix", 0, true).unwrap();
    write_data(&writer, &[0; 8192], 6, true).unwrap();
    let mut expected = b"prefix".to_vec();
    expected.resize(6 + 8192, 0);
    assert_eq!(fs::read(&path).unwrap(), expected);

    write_data(&writer, b"!", 6, true).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"prefix!");
    // With no new bytes at EOF the sparse writer needs no writable descriptor.
    write_data(&File::open(&path).unwrap(), b"", 7, true).unwrap();
}

#[test]
fn donor_copy_keeps_a_trailing_hole_without_cloning() {
    let dir = crate::test_support::tempdir().unwrap();
    let donor = dir.path().join("donor");
    let stage = dir.path().join("stage");
    fs::write(&donor, b"prefix").unwrap();
    let len = 128 * 1024;
    File::options()
        .write(true)
        .open(&donor)
        .unwrap()
        .set_len(len)
        .unwrap();
    #[cfg(target_os = "linux")]
    basis_copy::REFUSE_CLONES.set(true);
    let result = copy_from_donor(
        &File::open(&donor).unwrap(),
        &File::create(&stage).unwrap(),
        len,
    );
    #[cfg(target_os = "linux")]
    basis_copy::REFUSE_CLONES.set(false);
    result.unwrap();
    assert_eq!(fs::read(&stage).unwrap(), fs::read(&donor).unwrap());
}

#[test]
fn replacement_names_preserve_existing_recovery_format() {
    assert_eq!(recovery_name(123, 456), ".syq-swap-123-456");
    // Literal old names stay protected; never regenerate this inventory.
    for name in [
        ".syq-swap-123-456",
        ".syq-swap-0-0",
        ".syq-swap-4294967295-18446744073709551615",
    ] {
        assert!(is_recovery_name(OsStr::new(name)));
    }
    for name in [
        ".syq-swap-",
        ".syq-swap-123-",
        ".syq-swap--456",
        ".syq-swap-123-456-extra",
        ".syq-swap-123-x",
    ] {
        assert!(!is_recovery_name(OsStr::new(name)));
    }
}

#[test]
fn prune_lookup_distinguishes_missing_paths_from_inspection_errors() {
    use std::os::unix::fs::PermissionsExt;
    let tree = crate::test_support::tempdir().unwrap();
    let root = tree.path();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub/file"), b"contents").unwrap();
    let mut ops = FsOps::new();
    ops.destination_root = Some(Arc::new(Root::open(root).unwrap()));
    let stats = ops
        .prune_lookup(&[b"missing/child".to_vec(), b"sub/file".to_vec()])
        .unwrap();
    assert!(stats[0].is_none());
    assert_eq!(stats[1].as_ref().unwrap().size, 8);
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping permission denial: running as root");
        return;
    }
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
    let denied = ops.prune_lookup(&[b"sub/file".to_vec()]);
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
    let error = denied.unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    // Siblings share one opened parent, as ordinary lookups do; a readable
    // parent without search permission still denies, and a file or a
    // symlink in place of a parent reads as it does path by path.
    fs::write(root.join("sub/other"), b"x").unwrap();
    fs::write(root.join("plain"), b"x").unwrap();
    symlink("sub", root.join("link")).unwrap();
    let paths = [
        b"sub/file".to_vec(),
        b"sub/absent".to_vec(),
        b"sub/other".to_vec(),
        b"plain/child".to_vec(),
        b"link/file".to_vec(),
    ];
    let shared = ops.prune_lookup(&paths);
    // The same paths resolved one by one under the root.
    let confined = Root::open(root).unwrap();
    let separate: Vec<Result<Option<u64>>> = paths
        .iter()
        .map(
            |path| match confined.metadata(&RelativePath::new(path).unwrap()) {
                Ok(metadata) => Ok(Some(metadata.len)),
                Err(error)
                    if error.downcast_ref::<io::Error>().is_some_and(|error| {
                        matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
                    }) =>
                {
                    Ok(None)
                }
                Err(error) => Err(error),
            },
        )
        .collect();
    match shared {
        Ok(stats) => {
            assert!(separate.iter().all(Result::is_ok));
            for (shared, separate) in stats.iter().zip(&separate) {
                assert_eq!(
                    shared.as_ref().map(|entry| entry.size),
                    *separate.as_ref().unwrap()
                );
            }
        }
        Err(error) => assert!(separate.iter().any(Result::is_err), "{error:#}"),
    }
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o600)).unwrap();
    let denied = ops.prune_lookup(&[b"sub/absent".to_vec(), b"sub/file".to_vec()]);
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        denied
            .unwrap_err()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

use super::*;
use std::ffi::OsString;
use std::os::unix::fs::{symlink, FileTypeExt};
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn compact_reads_stream_only_above_the_differing_byte_limit() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut ops = FsOps::new();
    let block = MIN_HASH_BLOCK_BYTES;
    let prefix = vec![2; block as usize];
    let hash = ops.hash_policy.algorithm.hash(&prefix);
    for changed in [
        COMPACT_PATCH_BYTES - 1,
        COMPACT_PATCH_BYTES,
        COMPACT_PATCH_BYTES + 1,
    ] {
        let path = dir.path().join(changed.to_string());
        let size = block + changed;
        let mut bytes = prefix.clone();
        bytes.resize(size as usize, 7);
        fs::write(&path, &bytes).unwrap();
        let reads = || {
            vec![DifferingRead {
                path: path.as_os_str().as_bytes().to_vec(),
                source: None,
                attempt: 0,
                len: size as u32,
                expected: vec![hash],
                compare_only: false,
            }]
        };
        for compact in [true, false] {
            let req = if compact {
                Request::ReadCompactDifferingBatch {
                    block,
                    reads: reads(),
                }
            } else {
                Request::ReadDifferingBatch {
                    block,
                    reads: reads(),
                }
            };
            let Response::DifferingBlocks(mut out) = ops.handle(&req) else {
                panic!("unexpected response");
            };
            let result = out.pop().unwrap().unwrap();
            assert_eq!(result.source.unwrap().size, size);
            assert_eq!(result.matching.len() as u64, size.div_ceil(block));
            assert!(result.matching[0] && result.matching[1..].iter().all(|same| !same));
            if compact && changed > COMPACT_PATCH_BYTES {
                assert!(result.data.is_empty());
            } else {
                assert!(result.data == bytes[block as usize..]);
            }
        }
        let invalid = Request::ReadCompactDifferingBatch {
            block: block - 1,
            reads: reads(),
        };
        assert!(
            matches!(ops.handle(&invalid), Response::EndpointError(e) if e.message.contains("invalid comparison block size"))
        );
    }
}

#[test]
fn compact_replies_share_one_payload_limit_across_files() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut ops = FsOps::new();
    let block = MIN_HASH_BLOCK_BYTES;
    let half = COMPACT_PATCH_BYTES / 2;
    let hash = ops.hash_policy.algorithm.hash(&vec![7; block as usize]);
    for changed in [half - 1, half, half + 1] {
        let mut reads = Vec::new();
        // The middle file matches completely. When the third file does
        // not fit, the fourth can still use the remaining credit.
        for (i, diff) in [half, 0, changed, 1].into_iter().enumerate() {
            let path = dir.path().join(i.to_string());
            let len = block + diff;
            fs::write(&path, vec![7; len as usize]).unwrap();
            reads.push(DifferingRead {
                path: path.as_os_str().as_bytes().to_vec(),
                source: None,
                attempt: 0,
                len: len as u32,
                expected: vec![hash],
                compare_only: false,
            });
        }
        let Response::DifferingBlocks(reply) =
            ops.handle(&Request::ReadCompactDifferingBatch { block, reads })
        else {
            panic!("expected differing blocks");
        };
        let returned: Vec<_> = reply
            .into_iter()
            .map(|r| {
                let r = r.unwrap();
                assert!(r.matching[0] && r.matching[1..].iter().all(|same| !same));
                r.data.len() as u64
            })
            .collect();
        assert_eq!(
            returned,
            [
                half,
                0,
                if changed > half { 0 } else { changed },
                u64::from(changed != half)
            ]
        );
    }
}

#[test]
fn differing_reads_keep_only_differing_blocks() {
    let directory = crate::test_support::tempdir().unwrap();
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let limit = MAX_DIFFERING_FILE_BYTES as usize;
    let mut ops = FsOps::new();
    ops.set_hash_policy(crate::hashing::HashPolicy {
        transfer_integrity: true,
        ..Default::default()
    });
    let algorithm = ops.hash_policy.algorithm;
    let old = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
    // Name, length, the blocks that differ, and whether the read only
    // decides whether the file is unchanged.
    let three = (3 << 20) + 100;
    let cases: [(&str, usize, Vec<usize>, bool); 6] = [
        // Blocks on either side of a chunk boundary, and the short last one.
        ("edited", three, vec![1, 15, 16, 48], false),
        ("limit", 20 << 20, (0..limit / block).collect(), false),
        ("over", 20 << 20, (0..=limit / block).collect(), false),
        // A file read in one chunk that differs whole.
        ("whole", 300 << 10, (0..5).collect(), false),
        ("compared", three, vec![20, 30], true),
        ("empty", 0, vec![], false),
    ];
    let mut reads = Vec::new();
    let mut sources = Vec::new();
    for (name, len, changed, compare_only) in &cases {
        let mut source = old(*len);
        for &index in changed {
            let end = ((index + 1) * block).min(*len);
            for byte in &mut source[index * block..end] {
                *byte ^= 0x5a;
            }
        }
        let path = directory.path().join(name);
        fs::write(&path, &source).unwrap();
        reads.push(DifferingRead {
            path: path.as_os_str().as_bytes().to_vec(),
            source: None,
            attempt: 0,
            len: *len as u32,
            expected: old(*len)
                .chunks(block)
                .map(|chunk| algorithm.hash(chunk))
                .collect(),
            compare_only: *compare_only,
        });
        sources.push(source);
    }
    let Response::DifferingBlocks(results) = ops.handle(&Request::ReadDifferingBatch {
        block: block as u64,
        reads,
    }) else {
        panic!("unexpected response");
    };
    let results: Vec<_> = results.into_iter().map(Result::unwrap).collect();
    for (((name, len, changed, _), source), result) in cases.iter().zip(&sources).zip(&results) {
        assert_eq!(result.source.as_ref().unwrap().size, *len as u64, "{name}");
        let differing: Vec<_> = (0..len.div_ceil(block))
            .filter(|index| changed.contains(index))
            .collect();
        let data: Vec<u8> = differing
            .iter()
            .flat_map(|&index| &source[index * block..((index + 1) * block).min(*len)])
            .copied()
            .collect();
        match *name {
            "over" => {
                // Past what one patch carries: compared to its end, but no
                // data, as its patch is streamed.
                let matching: Vec<_> = (0..len.div_ceil(block))
                    .map(|index| !changed.contains(&index))
                    .collect();
                assert_eq!(result.matching, matching, "{name}");
                assert!(result.data.is_empty());
                assert_eq!(result.hash, [0; 32]);
            }
            "compared" => {
                // Only whether it is unchanged: no further than the first
                // differing block.
                assert!(result.data.is_empty());
                assert_eq!(result.matching.len(), 21);
                assert!(result.matching[..20].iter().all(|same| *same));
                assert!(!result.matching[20]);
            }
            _ => {
                let matching: Vec<_> = (0..len.div_ceil(block))
                    .map(|index| !changed.contains(&index))
                    .collect();
                assert_eq!(result.matching, matching, "{name}");
                assert!(result.data == data, "{name}");
                assert_eq!(result.data.capacity(), result.data.len(), "{name}");
                assert_eq!(result.hash, algorithm.hash(&data), "{name}");
            }
        }
    }
    assert_eq!(results[1].data.len(), limit);
}

#[cfg(target_os = "linux")]
#[test]
fn whole_file_hash_sees_a_resize_under_its_reader_thread() {
    use crate::hashing::{HashAlgorithm, HashPolicy};
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("source");
    crate::hashing::OVERLAP_CACHED_READS.set(true);
    for comparison in [false, true] {
        fs::write(&path, vec![7; 10 << 20]).unwrap();
        let mut resize = |_: &File, size| {
            if size == 9 << 20 {
                File::options()
                    .write(true)
                    .open(&path)?
                    .set_len(size + 4096)?;
            }
            Ok(())
        };
        if comparison {
            let (worker, selections, _control) = registered_source_worker(&[directory.path()]);
            let source = selections[0].join(b"source").unwrap();
            let error = worker
                .scanned_file_hash(&source, 10 << 20, HashAlgorithm::Sha256, &mut resize)
                .unwrap_err();
            assert_eq!(error.to_string(), "file changed while hashing");
            continue;
        }
        let mut operations = FsOps::new();
        operations.set_hash_policy(HashPolicy {
            algorithm: HashAlgorithm::Sha256,
            transfer_integrity: false,
            transfer_hash_type: None,
        });
        let result = operations.file_hash_checked(path.as_os_str().as_bytes(), None, &mut resize);
        let expected = HashAlgorithm::Sha256.hash(&vec![7; (9 << 20) + 4096]);
        assert!(matches!(
            result.unwrap(),
            Response::FileHash { size, hash } if size == (9 << 20) + 4096 && hash == expected
        ));
    }
}

/// Whatever a file's size says, a comparison reads all of it or refuses it.
#[test]
fn a_scanned_file_is_hashed_whole_or_refused() {
    use crate::hashing::HashAlgorithm;
    let directory = crate::test_support::tempdir().unwrap();
    let (worker, selections, _control) = registered_source_worker(&[directory.path()]);
    let hash = |name: &str, size, algorithm| {
        let source = selections[0].join(name.as_bytes()).unwrap();
        worker.scanned_file_hash(&source, size, algorithm, &mut |_, _| Ok(()))
    };
    for size in [0, 1, 4095, 4096, (1 << 20) - 1, 1 << 20, (8 << 20) + 1] {
        let contents: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        fs::write(directory.path().join("file"), &contents).unwrap();
        for algorithm in [HashAlgorithm::Blake3, HashAlgorithm::Sha256] {
            let expected = algorithm.hash(&contents);
            assert_eq!(hash("file", size, algorithm).unwrap(), expected, "{size}");
            for other in [size.wrapping_sub(1), size + 1] {
                let error = hash("file", other, algorithm).unwrap_err().to_string();
                assert_eq!(error, "size changed since the scan");
            }
        }
    }
}

/// These say that they are empty. Two that differ must not compare as equal.
#[cfg(target_os = "linux")]
#[test]
fn a_file_with_more_than_its_size_says_is_refused() {
    use crate::hashing::HashAlgorithm;
    let proc = Path::new("/proc/self");
    assert_eq!(fs::metadata(proc.join("status")).unwrap().len(), 0);
    let base = fs::canonicalize(proc).unwrap();
    let (worker, selections, _control) = registered_source_worker(&[&base]);
    let source = selections[0].join(b"status").unwrap();
    let error = worker
        .scanned_file_hash(&source, 0, HashAlgorithm::Blake3, &mut |_, _| Ok(()))
        .unwrap_err();
    assert_eq!(error.to_string(), "file changed while hashing");
}

#[test]
fn selected_hash_is_independent_of_payload_integrity() {
    use crate::hashing::{HashAlgorithm, HashPolicy};
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"file contents").unwrap();
    for algorithm in [
        HashAlgorithm::Blake3,
        HashAlgorithm::Sha256,
        HashAlgorithm::Md5,
        HashAlgorithm::Xxh3,
    ] {
        let mut operations = FsOps::new();
        operations.set_hash_policy(HashPolicy {
            algorithm,
            transfer_integrity: false,
            transfer_hash_type: None,
        });
        let response = operations
            .read_range(path.as_os_str().as_bytes(), None, 0, 0, 13)
            .unwrap();
        assert!(matches!(response, Response::Block { hash, .. } if hash == [0;32]));
        let response = operations
            .file_hash(path.as_os_str().as_bytes(), None)
            .unwrap();
        assert!(
            matches!(response, Response::FileHash { hash, .. } if hash == algorithm.hash(b"file contents"))
        );
        operations.set_hash_policy(HashPolicy {
            algorithm,
            transfer_integrity: true,
            transfer_hash_type: None,
        });
        let response = operations
            .read_range(path.as_os_str().as_bytes(), None, 0, 0, 13)
            .unwrap();
        assert!(
            matches!(response, Response::Block { hash, .. } if hash == algorithm.hash(b"file contents"))
        );
    }
}

/// A file that is shorter than it was listed is left out, and a request for it
/// finds the one that has replaced it meanwhile.
#[test]
fn a_file_whose_early_read_failed_is_opened_again() {
    let directory = crate::test_support::tempdir().unwrap();
    let selected = directory.path().join("source");
    fs::create_dir(&selected).unwrap();
    let path = |name: &str| selected.join(name);
    fs::write(path("whole"), b"whole").unwrap();
    fs::write(path("short"), b"shor").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let listed: Vec<_> = ["whole", "short"]
        .into_iter()
        .map(|name| Entry {
            size: 5,
            ..lstat_entry(name.as_bytes().to_vec(), &path(name)).unwrap()
        })
        .collect();
    let wanted = |bytes| ContentsAhead {
        bytes,
        since: None,
        largest: u64::MAX,
        only_sources: false,
        one_link: false,
    };
    let listed: Vec<_> = listed.iter().map(|entry| (&selections[0], entry)).collect();
    let files = worker.read_listed(&listed, &wanted(100)).unwrap();
    let read = |block: &Option<SmallBlock>| block.as_ref().map(|block| block.data.clone());
    let read: Vec<_> = files.iter().map(|(place, it)| (*place, read(it))).collect();
    assert_eq!(read, [(0, Some(b"whole".to_vec())), (1, None)]);
    assert!(worker.read_listed(&listed, &wanted(9)).unwrap().is_empty());
    fs::write(path("new"), b"newer").unwrap();
    fs::rename(path("new"), path("short")).unwrap();
    let response = worker.handle(&Request::ReadSmallBatch(vec![SmallRead {
        path: b"short".to_vec(),
        source: Some(selections[0].join(b"short").unwrap()),
        attempt: 0,
        len: 5,
    }]));
    let Response::SmallBlocks(blocks) = response else {
        panic!("{response:?}");
    };
    assert_eq!(blocks[0].as_ref().unwrap().data, b"newer");
}

/// A receiver that has made the same copy before gets what has changed since.
/// Larger files and those that have not changed do not count against the limit.
#[test]
fn only_files_with_a_later_change_are_read_ahead() {
    let directory = crate::test_support::tempdir().unwrap();
    let selected = directory.path().join("source");
    fs::create_dir(&selected).unwrap();
    let changes = [
        ("old", 10, 5),
        ("last", 10, 6),
        ("new", 11, 0),
        ("large", 12, 0),
    ];
    let mut listed = Vec::new();
    for (name, ctime, ctime_nsec) in changes {
        let contents = if name == "large" { "12345678" } else { name };
        fs::write(selected.join(name), contents).unwrap();
        listed.push(Entry {
            ctime,
            ctime_nsec,
            ..lstat_entry(name.as_bytes().to_vec(), &selected.join(name)).unwrap()
        });
    }
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let mut read = |since, bytes, largest| {
        let wanted = ContentsAhead {
            bytes,
            since,
            largest,
            only_sources: false,
            one_link: false,
        };
        let files: Vec<_> = listed.iter().map(|entry| (&selections[0], entry)).collect();
        let files = worker.read_listed(&files, &wanted).unwrap();
        let names = files
            .into_iter()
            .map(|(place, _)| listed[place].path.clone());
        names.collect::<Vec<_>>()
    };
    assert_eq!(
        read(Some((10, 5)), 100, 7),
        [b"last".to_vec(), b"new".to_vec()]
    );
    assert_eq!(read(Some((10, 6)), 3, 7), [b"new".to_vec()]);
    assert_eq!(read(Some((10, 6)), 3, 8), [] as [PathBytes; 0]);
    assert_eq!(read(Some((12, 0)), 100, 8), [] as [PathBytes; 0]);
    assert_eq!(read(None, 100, 8).len(), 4);
}

#[test]
fn small_batch_reads_sparse_sources_without_seeking_extents() {
    use std::io::Seek;
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("source");
    let file = File::create(&path).unwrap();
    file.set_len(1 << 20).unwrap();
    file.write_all_at(b"payload", 8192).unwrap();
    file.sync_all().unwrap();
    let mut ops = FsOps::new();
    let response = ops.handle(&Request::ReadSmallBatch(vec![SmallRead {
        path: path.as_os_str().as_bytes().to_vec(),
        source: None,
        attempt: 0,
        len: 1 << 20,
    }]));
    let Response::SmallBlocks(blocks) = response else {
        panic!("unexpected response {response:?}")
    };
    assert_eq!(blocks[0].as_ref().unwrap().data, fs::read(&path).unwrap());
    // pread leaves the newly opened descriptor at zero; an extent scan
    // through the isolated data block would leave it at the following hole.
    let mut cached: &File = ops.fds.values().next().unwrap().file();
    assert_eq!(cached.stream_position().unwrap(), 0);
}

#[test]
fn a_small_batch_read_stops_after_the_file_that_reaches_its_limit() {
    let directory = crate::test_support::tempdir().unwrap();
    let reads: Vec<_> = (0..3)
        .map(|i| {
            let path = directory.path().join(format!("file{i}"));
            fs::write(&path, [i; 4]).unwrap();
            SmallRead {
                path: path.as_os_str().as_bytes().to_vec(),
                source: None,
                attempt: 0,
                len: 4,
            }
        })
        .collect();
    let mut ops = FsOps::new();
    // Each limit holds for one request.
    let hour = std::time::Duration::from_secs(3600);
    for (limit, expected) in [
        (None, 3),
        (Some(std::time::Duration::ZERO), 1),
        (None, 3),
        (Some(hour), 3),
    ] {
        if limit.is_some() {
            ops.small_read_limit = limit;
        }
        let response = ops.handle(&Request::ReadSmallBatch(reads.clone()));
        let Response::SmallBlocks(blocks) = response else {
            panic!("unexpected response {response:?}")
        };
        assert_eq!(blocks.len(), expected, "{limit:?}");
        for (i, block) in blocks.into_iter().enumerate() {
            let block = block.unwrap();
            assert_eq!(block.data, [i as u8; 4]);
            assert!(block.source.is_some());
        }
    }
}

#[test]
fn range_reads_reuse_a_returned_buffer_after_short_reads_and_errors() {
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"0123456789abcdef").unwrap();
    let path = path.as_os_str().as_bytes();
    let mut operations = FsOps::new();
    let read = |operations: &mut FsOps, off, len| match operations
        .read_range(path, None, 0, off, len)
        .unwrap()
    {
        Response::Block { data, .. } => data.into_vec(),
        other => panic!("unexpected response {other:?}"),
    };

    let first = read(&mut operations, 0, 13);
    let storage = first.as_ptr();
    operations.reuse_read_buffer(first);
    // A shorter range, then a longer one within the capacity, keep it.
    let shorter = read(&mut operations, 12, 4);
    assert_eq!((shorter.as_ptr(), &shorter[..]), (storage, &b"cdef"[..]));
    operations.reuse_read_buffer(shorter);
    let longer = read(&mut operations, 3, 13);
    assert_eq!(
        (longer.as_ptr(), &longer[..]),
        (storage, &b"3456789abcdef"[..])
    );
    operations.reuse_read_buffer(longer);

    // A read past the end fails and keeps the buffer for the next read.
    assert!(operations.read_range(path, None, 0, 12, 8).is_err());
    let after_error = read(&mut operations, 0, 4);
    assert_eq!(
        (after_error.as_ptr(), &after_error[..]),
        (storage, &b"0123"[..])
    );

    // Only one buffer is kept, and none larger than a read may be.
    let mut operations = FsOps::new();
    let oversized = Vec::with_capacity(crate::proto::MAX_READ_BYTES as usize + 1);
    let oversized_storage = oversized.as_ptr();
    operations.reuse_read_buffer(oversized);
    let fresh = read(&mut operations, 0, 4);
    assert_ne!(fresh.as_ptr(), oversized_storage);
    operations.reuse_read_buffer(after_error);
    operations.reuse_read_buffer(fresh);
    let kept = read(&mut operations, 0, 4);
    assert_eq!(kept.as_ptr(), storage);
}

#[test]
fn an_inplace_ranged_copy_writes_only_a_file_it_creates() {
    // A new in-place destination is created exclusively at its name, and
    // the metadata read at its creation serves the condition check, the
    // metadata step and the identity. It keeps owner access until
    // publication, which applies a read-only final mode. Whatever else the
    // name holds is replaced through a stage: an existing file gets a new
    // inode and keeps its contents through its other names; a symlink or
    // FIFO at the name is replaced; a directory is refused.
    let directory = crate::test_support::tempdir().unwrap();
    let copy_id = [6; 16];
    let mut operations = destination_ops(directory.path());
    let target = |path: &'static [u8]| PartialTarget { path, id: &copy_id };
    let prepare = |operations: &mut FsOps, path, mode| {
        operations
            .prepare(
                target(path),
                PrepareOptions {
                    size: 8,
                    inplace: true,
                    mode,
                    attempt: 0,
                    create_if_missing: true,
                    group: None,
                    update: None,
                },
            )
            .unwrap()
    };
    let write = |operations: &mut FsOps, path| {
        operations
            .write_range(
                target(path),
                true,
                0,
                0,
                content_digest(b"contents"),
                b"contents",
            )
            .unwrap();
    };
    let publish = |operations: &mut FsOps, path, mode| {
        operations.finalize(
            path,
            true,
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode,
                uid: 0,
                gid: 0,
                mtime: 1_000_000_000,
                mtime_nsec: 123_456_789,
            },
            flags::MODE | flags::TIMES | flags::REPORT_IDENTITY,
            TargetCondition::Any,
        )
    };
    let check = |path: &str, mode: u32| {
        let published = fs::metadata(directory.path().join(path)).unwrap();
        assert_eq!(published.mode() & 0o7777, mode, "{path}");
        assert_eq!(
            (published.mtime(), published.mtime_nsec()),
            (1_000_000_000, 123_456_789),
            "{path}"
        );
        assert_eq!(
            fs::read(directory.path().join(path)).unwrap(),
            b"contents",
            "{path}"
        );
        published
    };

    // New, read-only final mode: created with owner access, published 0400.
    prepare(&mut operations, b"new", 0o400);
    let created = fs::metadata(directory.path().join("new")).unwrap();
    assert_eq!(created.mode() & 0o777, 0o600);
    write(&mut operations, b"new");
    let identity = publish(&mut operations, b"new", 0o400).unwrap();
    let published = check("new", 0o400);
    assert_eq!(identity, Some((published.dev(), published.ino())));
    assert_eq!(created.ino(), published.ino());

    // Existing: replaced by a new inode; another name keeps the old one.
    fs::write(directory.path().join("old"), b"an older and longer version").unwrap();
    fs::hard_link(
        directory.path().join("old"),
        directory.path().join("outside"),
    )
    .unwrap();
    let before = fs::metadata(directory.path().join("old")).unwrap();
    prepare(&mut operations, b"old", 0o644);
    assert_eq!(
        fs::read(directory.path().join("old")).unwrap(),
        b"an older and longer version"
    );
    write(&mut operations, b"old");
    let identity = publish(&mut operations, b"old", 0o644).unwrap();
    let published = check("old", 0o644);
    assert_ne!(published.ino(), before.ino());
    assert_eq!(identity, Some((published.dev(), published.ino())));
    assert_eq!(
        fs::read(directory.path().join("outside")).unwrap(),
        b"an older and longer version"
    );

    // A symlink or FIFO at the name is replaced by a file; the symlink's
    // target is left alone.
    fs::write(directory.path().join("victim"), b"victim").unwrap();
    for planted in ["symlink", "fifo"] {
        let destination = directory.path().join(planted);
        match planted {
            "symlink" => {
                std::os::unix::fs::symlink(directory.path().join("victim"), &destination).unwrap()
            }
            _ => {
                let path = std::ffi::CString::new(destination.as_os_str().as_bytes()).unwrap();
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            }
        }
        prepare(&mut operations, planted.as_bytes(), 0o644);
        write(&mut operations, planted.as_bytes());
        publish(&mut operations, planted.as_bytes(), 0o644).unwrap();
        assert!(
            fs::symlink_metadata(&destination).unwrap().is_file(),
            "{planted}"
        );
        check(planted, 0o644);
    }
    assert_eq!(
        fs::read(directory.path().join("victim")).unwrap(),
        b"victim"
    );

    // A directory at the name is refused when the stage would replace it.
    fs::create_dir(directory.path().join("dir")).unwrap();
    prepare(&mut operations, b"dir", 0o644);
    write(&mut operations, b"dir");
    let error = publish(&mut operations, b"dir", 0o644).unwrap_err();
    assert!(error.to_string().contains("is a directory"), "{error}");
    assert!(fs::symlink_metadata(directory.path().join("dir"))
        .unwrap()
        .is_dir());
}

#[test]
fn a_ranged_sidecar_is_created_in_its_staged_mode_and_published_from_that_read() {
    // A new sidecar is created read-write, so that it is read through its
    // own descriptor too, in the staged mode the sender chose; the metadata
    // read then decides the publication's chmod, the times are set
    // regardless, set-id bits are applied, and the identity reported is the
    // inode created. A leftover this receiver does not hold is replaced,
    // never resumed, and a directory at the target is refused as before.
    use std::os::unix::io::AsRawFd;
    let directory = crate::test_support::tempdir().unwrap();
    let copy_id = [5; 16];
    let mut operations = destination_ops(directory.path());
    let target = |path: &'static [u8]| PartialTarget { path, id: &copy_id };
    let prepare = |operations: &mut FsOps, path, mode| {
        operations
            .prepare(
                target(path),
                PrepareOptions {
                    size: 8,
                    inplace: false,
                    mode,
                    attempt: 0,
                    create_if_missing: true,
                    group: None,
                    update: None,
                },
            )
            .unwrap()
    };
    let write = |operations: &mut FsOps, path| {
        operations
            .write_range(
                target(path),
                false,
                0,
                0,
                content_digest(b"contents"),
                b"contents",
            )
            .unwrap();
    };
    let meta = |mode| Meta {
        inode_metadata: None,
        mode,
        uid: 0,
        gid: 0,
        mtime: 1_000_000_000,
        mtime_nsec: 123_456_789,
    };
    let publish = |operations: &mut FsOps, path, mode| {
        operations.finalize(
            path,
            false,
            &copy_id,
            &meta(mode),
            flags::MODE | flags::TIMES | flags::REPORT_IDENTITY,
            TargetCondition::Any,
        )
    };

    // Staged mode 0644: no chmod is needed, and the staged file was opened
    // read-write. Set-id bits are applied at publication.
    assert_eq!(prepare(&mut operations, b"plain", 0o644).partial_size, None);
    let (sidecar, _) = rooted_partial_target(
        &operations.destination_mutation_target(b"plain").unwrap(),
        &copy_id,
    )
    .unwrap();
    let sidecar = directory.path().join(sidecar.to_path_buf());
    assert_eq!(fs::metadata(&sidecar).unwrap().mode() & 0o777, 0o644);
    {
        let root = operations.destination_root.clone().unwrap();
        let relative = RelativePath::new(
            sidecar
                .strip_prefix(directory.path())
                .unwrap()
                .as_os_str()
                .as_bytes(),
        )
        .unwrap();
        let cached = operations
            .cached_clone(
                FileLocation::Rooted {
                    root: root.identity(),
                    relative,
                },
                0,
                true,
            )
            .unwrap()
            .expect("prepared descriptor is cached");
        let access = unsafe { libc::fcntl(cached.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE;
        assert_eq!(access, libc::O_RDWR);
    }
    write(&mut operations, b"plain");
    let identity = publish(&mut operations, b"plain", 0o4755).unwrap();
    let published = fs::metadata(directory.path().join("plain")).unwrap();
    assert_eq!(identity, Some((published.dev(), published.ino())));
    assert_eq!(published.mode() & 0o7777, 0o4755);
    assert_eq!(
        (published.mtime(), published.mtime_nsec()),
        (1_000_000_000, 123_456_789)
    );
    assert_eq!(
        fs::read(directory.path().join("plain")).unwrap(),
        b"contents"
    );
    assert!(!sidecar.exists());

    // A leftover this receiver does not hold is replaced, and the file it
    // was is left as it is.
    let (leftover, _) = rooted_partial_target(
        &operations.destination_mutation_target(b"left").unwrap(),
        &copy_id,
    )
    .unwrap();
    let leftover = directory.path().join(leftover.to_path_buf());
    fs::write(&leftover, b"earlier attempt wrote this").unwrap();
    let kept = File::open(&leftover).unwrap();
    assert_eq!(prepare(&mut operations, b"left", 0o644).partial_size, None);
    write(&mut operations, b"left");
    publish(&mut operations, b"left", 0o644).unwrap();
    assert_eq!(
        fs::read(directory.path().join("left")).unwrap(),
        b"contents"
    );
    let mut earlier = Vec::new();
    (&kept).read_to_end(&mut earlier).unwrap();
    assert_eq!(earlier, b"earlier attempt wrote this");

    // A read-only final mode: the sidecar keeps owner access, so it can
    // still be written and verified, and publication sets the final mode. Root is never refused, so the
    // case proves nothing there.
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(
            prepare(&mut operations, b"readonly", 0o444).partial_size,
            None
        );
        let (partial, _) = rooted_partial_target(
            &operations.destination_mutation_target(b"readonly").unwrap(),
            &copy_id,
        )
        .unwrap();
        assert_eq!(
            fs::metadata(directory.path().join(partial.to_path_buf()))
                .unwrap()
                .mode()
                & 0o777,
            0o644
        );
        let mut other = destination_ops(directory.path());
        write(&mut other, b"readonly");
        publish(&mut other, b"readonly", 0o444).unwrap();
        let published = fs::metadata(directory.path().join("readonly")).unwrap();
        assert_eq!(published.mode() & 0o7777, 0o444);
        assert_eq!(
            fs::read(directory.path().join("readonly")).unwrap(),
            b"contents"
        );
    }

    // A worker without the creating descriptor reopens the sidecar by name
    // and must check what it got before touching its metadata: a hard link
    // planted at the name is refused, and the file it leads to keeps its
    // mode and times.
    prepare(&mut operations, b"swapped", 0o644);
    write(&mut operations, b"swapped");
    let (partial, _) = rooted_partial_target(
        &operations.destination_mutation_target(b"swapped").unwrap(),
        &copy_id,
    )
    .unwrap();
    let partial = directory.path().join(partial.to_path_buf());
    let unrelated = directory.path().join("unrelated");
    fs::write(&unrelated, b"unrelated").unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o600)).unwrap();
    let before = fs::metadata(&unrelated).unwrap();
    fs::remove_file(&partial).unwrap();
    fs::hard_link(&unrelated, &partial).unwrap();
    let mut other = destination_ops(directory.path());
    let error = publish(&mut other, b"swapped", 0o644).unwrap_err();
    assert!(error.to_string().contains("singly-linked"), "{error}");
    let after = fs::metadata(&unrelated).unwrap();
    assert_eq!(after.mode() & 0o7777, 0o600);
    assert_eq!(
        (after.mtime(), after.mtime_nsec()),
        (before.mtime(), before.mtime_nsec())
    );
    assert!(!directory.path().join("swapped").exists());
    fs::remove_file(&partial).unwrap();

    // A directory at the target name is refused with the same message.
    fs::create_dir(directory.path().join("dir")).unwrap();
    prepare(&mut operations, b"dir", 0o644);
    write(&mut operations, b"dir");
    let error = publish(&mut operations, b"dir", 0o644).unwrap_err();
    assert!(error.to_string().contains("is a directory"), "{error}");
}

#[cfg(target_os = "linux")]
#[test]
fn directories_are_listed_before_stats_once_enough_of_their_names_are_asked_for() {
    // Sixteen names in one directory make it worth a listing; fewer do not;
    // absolute paths are left to the stat itself, and files at the root
    // count for the root.
    let mut requests = HashMap::new();
    let mut paths: Vec<PathBytes> = (0..16).map(|i| format!("d/f{i}").into_bytes()).collect();
    paths.extend((0..15).map(|i| format!("e/f{i}").into_bytes()));
    paths.extend((0..16).map(|i| format!("r{i}").into_bytes()));
    paths.extend((0..20).map(|i| format!("/abs/f{i}").into_bytes()));
    let mut listed = directories_to_list(&paths, &mut requests);
    listed.sort();
    assert_eq!(listed, vec![(&b""[..], 16), (&b"d"[..], 16)]);

    // Names count across batches: one more name in `e` makes sixteen. A
    // directory that has been listed is not offered again.
    requests.insert(b"d".to_vec(), None);
    let paths: Vec<PathBytes> = vec![b"e/f15".to_vec(), b"d/f16".to_vec()];
    assert_eq!(
        directories_to_list(&paths, &mut requests),
        vec![(&b"e"[..], 16)]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_capped_nfs_listing_is_retried_when_more_names_are_requested() {
    let temporary = crate::test_support::tempdir().unwrap();
    let directory = temporary.path().join("d");
    fs::create_dir(&directory).unwrap();
    let paths: Vec<_> = (0..=LISTING_MIN_NAMES * LISTING_ENTRIES_PER_NAME)
        .map(|i| {
            let name = format!("f{i}");
            File::create(directory.join(&name)).unwrap();
            format!("d/{name}").into_bytes()
        })
        .collect();
    let root = Arc::new(Root::open(temporary.path()).unwrap());
    root.assume_nfs_for_test();
    let mut requests = HashMap::new();
    let (first, rest) = paths.split_at(LISTING_MIN_NAMES);
    list_nfs_directories_before_stats(&root, first, &mut requests, Parallelism::Pool);
    assert_eq!(requests[b"d".as_slice()], Some(LISTING_MIN_NAMES));
    list_nfs_directories_before_stats(
        &root,
        &rest[..LISTING_MIN_NAMES],
        &mut requests,
        Parallelism::Pool,
    );
    assert_eq!(requests[b"d".as_slice()], None);
}

#[cfg(target_os = "linux")]
#[test]
fn local_roots_skip_listing_bookkeeping() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = Arc::new(Root::open(directory.path()).unwrap());
    if root.on_network_file_system() {
        return;
    }
    let paths = (0..LISTING_MIN_NAMES)
        .map(|i| format!("d/f{i}").into_bytes())
        .collect::<Vec<_>>();
    let mut requests = HashMap::new();
    list_nfs_directories_before_stats(&root, &paths, &mut requests, Parallelism::Pool);
    assert!(requests.is_empty());
}

#[test]
fn payload_integrity_checks_are_explicit() {
    use crate::hashing::{HashAlgorithm, HashPolicy};
    let directory = crate::test_support::tempdir().unwrap();
    let path = b"target";
    let copy_id = [3; 16];
    let mut operations = destination_ops(directory.path());
    operations.set_hash_policy(HashPolicy::default());
    operations
        .prepare(
            PartialTarget { path, id: &copy_id },
            PrepareOptions {
                size: 3,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget { path, id: &copy_id },
            false,
            0,
            0,
            [19; 32],
            b"old",
        )
        .unwrap();
    for algorithm in [
        HashAlgorithm::Blake3,
        HashAlgorithm::Sha256,
        HashAlgorithm::Md5,
        HashAlgorithm::Xxh3,
    ] {
        operations.set_hash_policy(HashPolicy {
            algorithm,
            transfer_integrity: true,
            transfer_hash_type: None,
        });
        assert!(operations
            .write_range(
                PartialTarget { path, id: &copy_id },
                false,
                0,
                0,
                [19; 32],
                b"new"
            )
            .is_err());
        operations
            .write_range(
                PartialTarget { path, id: &copy_id },
                false,
                0,
                0,
                algorithm.hash(b"new"),
                b"new",
            )
            .unwrap();
    }
}

#[test]
fn expected_hash_failure_preserves_existing_destination() {
    use crate::hashing::{Digest, HashAlgorithm, HashPolicy};
    let directory = crate::test_support::tempdir().unwrap();
    let target = directory.path().join("target");
    fs::write(&target, b"old").unwrap();
    let path = b"target";
    let copy_id = [7; 16];
    let mut operations = destination_ops(directory.path());
    operations.set_hash_policy(HashPolicy::default());
    operations
        .prepare(
            PartialTarget { path, id: &copy_id },
            PrepareOptions {
                size: 3,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget { path, id: &copy_id },
            false,
            0,
            0,
            [0; 32],
            b"new",
        )
        .unwrap();
    let meta = Meta {
        inode_metadata: None,
        mode: 0o600,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    let expected = Digest::hash_bytes(HashAlgorithm::Md5, b"bad").into();
    assert!(operations
        .finalize_expected(
            Some(&expected),
            path,
            false,
            &copy_id,
            &meta,
            0,
            crate::proto::ScannedDestination::Unknown,
            TargetCondition::Any
        )
        .is_err());
    assert_eq!(fs::read(&target).unwrap(), b"old");
    let expected = Digest::hash_bytes(HashAlgorithm::Md5, b"new").into();
    operations
        .finalize_expected(
            Some(&expected),
            path,
            false,
            &copy_id,
            &meta,
            0,
            crate::proto::ScannedDestination::Unknown,
            TargetCondition::Any,
        )
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new");
}

fn test_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    crate::test_support::temp_dir().join(format!(
        "syq-fsops-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A worker whose destination root is the existing directory `root`,
/// reached by that spelling. Its methods take paths relative to `root`.
fn destination_ops(root: &Path) -> FsOps {
    FsOps::rooted_for_test(root)
}

fn make_fifo(path: &Path, mode: libc::mode_t) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), mode) }, 0);
}

pub(crate) fn registered_source_worker(
    selections: &[&Path],
) -> (FsOps, Vec<RegisteredPath>, FsOps) {
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&Request::RegisterSourceRoots {
        base: SourceRootBase::default(),
        selections: selections
            .iter()
            .map(|path| SourceRootSelection {
                path: path.as_os_str().as_bytes().to_vec(),
                follow_root: false,
            })
            .collect(),
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        shared_workers: 0,
        independent_handoff_workers: 0,
    });
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    let selections = roots.iter().map(|root| root.selection.clone()).collect();
    let mut worker = FsOps::with_descriptor_session(session);
    worker.initialize_sources(&roots).unwrap();
    // Return the control endpoint so tests retain the complete session
    // lifecycle in addition to each worker's own root and leaf clones.
    (worker, selections, control)
}

/// The connections of a process share the sources that the first one opened,
/// until the session closes. One that is to have others opens its own.
#[test]
fn connections_share_opened_sources_while_the_session_is_open() {
    let temporary = crate::test_support::tempdir().unwrap();
    let (directory, file) = (temporary.path().join("d"), temporary.path().join("f"));
    fs::create_dir(&directory).unwrap();
    fs::write(&file, b"data").unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let request = crate::test_support::register_source_roots(&[&directory, &file], 0);
    let Response::SourceRootsRegistered(roots) = control.handle(&request) else {
        panic!("the sources were not registered");
    };
    let connect = |roots: &[RegisteredSourceRoot]| {
        let mut worker = FsOps::with_descriptor_session(session.clone());
        worker.initialize_sources(roots).map(|()| worker)
    };
    let worker = connect(&roots).unwrap();
    assert!(Arc::ptr_eq(&worker.source_roots, &control.source_roots));
    // A source is shared only as what it was registered as.
    let mut different = roots.clone();
    different[1].expected_leaf.as_mut().unwrap().ino ^= 1;
    assert!(connect(&different).is_err());
    assert!(connect(&roots).is_ok());
    // Other sources are opened, and are the ones shared from then on.
    let other = connect(&roots[1..]).unwrap();
    assert!(!Arc::ptr_eq(&other.source_roots, &control.source_roots));
    assert_eq!(other.source_roots.len(), 1);
    session.close();
    assert!(connect(&roots[1..]).is_err());
    // Those that have them keep them.
    let named = (Vec::new(), Some(roots[1].selection.clone()));
    let named = worker.named_roots(vec![named], (&[], false), Default::default(), false);
    let mut found = Vec::new();
    let mut sink = |batch| {
        found.extend(batch);
        Ok(())
    };
    let mut warn = |warning: crate::proto::ScanWarning| panic!("{warning}");
    let scan = named
        .unwrap()
        .scan_next(&mut sink, None, &mut |_| Ok(()), &mut warn);
    scan.unwrap();
    assert_eq!(found.len(), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_receiver_refuses_inplace_copy_without_touching_files() {
    let temporary = crate::test_support::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    fs::write(&source, b"new bytes").unwrap();
    fs::create_dir(&destination).unwrap();
    let existing = destination.join("existing");
    fs::write(&existing, b"old bytes").unwrap();
    let original_inode = existing.metadata().unwrap().ino();
    let (mut worker, sources, _control) = registered_source_worker(&[&source]);
    worker.destination_root = Some(Arc::new(Root::open(&destination).unwrap()));
    for name in [b"existing".as_slice(), b"missing"] {
        let response = worker.handle(&Request::CopyLocal {
            replace_partial: false,
            source: sources[0].clone(),
            dst: name.to_vec(),
            inplace: true,
            allow_sequential_nfs_fallback: false,
            allow_sequential_local_fallback: false,
            copy_id: [38; 16],
            size: 9,
            mode: 0o600,
            group: None,
            update: None,
        });
        assert!(
            matches!(response, Response::CopyLocalUnsupported),
            "{response:?}"
        );
    }
    assert_eq!(fs::read(&existing).unwrap(), b"old bytes");
    assert_eq!(existing.metadata().unwrap().ino(), original_inode);
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 1);
    assert_eq!(fs::read(&source).unwrap(), b"new bytes");
}

#[cfg(target_os = "linux")]
#[test]
fn staging_on_fat_requires_the_matching_filesystem_even_after_a_link_refusal() {
    let dir = crate::test_support::tempdir().unwrap();
    let root = Root::open(dir.path()).unwrap();
    let name = RelativePath::new(b"pending").unwrap();
    root.assume_profile_for_test(Profile::LOCAL);
    assert!(partial::fat_directory(&root, &name).is_none());
    root.assume_profile_for_test(Profile {
        hard_links: false,
        ..Profile::LOCAL
    });
    let parent = File::open(dir.path()).unwrap();
    let kind = file_system_of(&parent).unwrap().facts().kind;
    let selected = partial::fat_directory(&root, &name);
    if matches!(kind, fs_caps::FAT_KIND | "exfat") {
        let found = selected.unwrap();
        let wanted = parent.metadata().unwrap();
        assert_eq!((found.dev(), found.ino()), (wanted.dev(), wanted.ino()));
    } else {
        assert!(selected.is_none());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn mounted_nfs_reads_use_one_reader_per_eligible_file() {
    use super::partial::nfs_read_copy as eligible;
    let nfs = FileSystemTraits {
        is_nfs: true,
        network: true,
        ..FileSystemTraits::default()
    };
    let disk = FileSystemTraits {
        local_userspace_copy: true,
        ..FileSystemTraits::default()
    };
    let limit = 144 << 20;
    let ample = || 8 << 30;
    let tight = || 160 << 20;
    let fresh = || true;
    assert!(eligible(nfs, disk, limit + 1, true, true, fresh, tight));
    assert!(!eligible(nfs, disk, limit + 1, false, true, fresh, tight));
    assert!(!eligible(nfs, disk, limit + 1, true, false, fresh, tight));
    assert!(eligible(nfs, disk, limit, true, true, fresh, ample));
    assert!(!eligible(nfs, disk, limit + 1, true, true, fresh, ample));
    assert!(!eligible(nfs, disk, 1 << 20, false, true, fresh, ample));
    assert!(!eligible(nfs, disk, 1 << 20, true, false, fresh, ample));
    assert!(!eligible(disk, disk, 1 << 20, true, true, fresh, ample));
    assert!(!eligible(nfs, disk, limit, true, true, || false, ample));
    for dest in [
        FileSystemTraits::default(),
        nfs,
        FileSystemTraits {
            network: true,
            ..disk
        },
        FileSystemTraits {
            is_nfs: true,
            ..disk
        },
    ] {
        assert!(!eligible(nfs, dest, 1 << 20, true, true, fresh, ample));
    }

    // Both sides of the memory boundary must check for partials before
    // the kernel copy can create a temporary name in this directory.
    for (available, single) in [((256 << 20) - 1, true), (256 << 20, false)] {
        let mut listed = false;
        let scan = || {
            listed = true;
            true
        };
        assert_eq!(
            eligible(nfs, disk, limit + 1, true, true, scan, || available),
            single
        );
        assert!(listed);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cross_fs_userspace_copy_is_limited_to_measured_pairs_and_sizes() {
    use super::partial::cross_fs_userspace_copy as eligible;
    use fs_caps::{BTRFS_SUPER_MAGIC, XFS_SUPER_MAGIC, ZFS_SUPER_MAGIC};
    for (source, destination) in [
        (ZFS_SUPER_MAGIC, XFS_SUPER_MAGIC),
        (XFS_SUPER_MAGIC, ZFS_SUPER_MAGIC),
    ] {
        let multiple = |size, staged_auto_or_one| {
            eligible(source, destination, size, true, staged_auto_or_one)
        };
        assert!(multiple(2 << 20, false));
        assert!(!multiple((2 << 20) + 1, false));
        assert!(multiple((2 << 20) + 1, true));
        assert!(multiple(64 << 20, true));
        assert!(multiple((64 << 20) + 4096, true));
        assert!(multiple(128 << 20, true));
        assert!(!multiple((128 << 20) + 1, true));
        assert!(!multiple(1 << 30, true));
        assert!(!multiple(128 << 20, false));
        assert!(!eligible(source, destination, 128 << 20, false, true));
        assert!(!eligible(source, destination, 2 << 20, false, true));
    }
    let tmpfs = libc::TMPFS_MAGIC as u32;
    assert!(eligible(tmpfs, XFS_SUPER_MAGIC, 2 << 30, false, true));
    assert!(!eligible(tmpfs, XFS_SUPER_MAGIC, 2 << 20, true, true));
    assert!(!eligible(tmpfs, XFS_SUPER_MAGIC, 2 << 20, false, false));
    for pair in [
        (XFS_SUPER_MAGIC, XFS_SUPER_MAGIC),
        (ZFS_SUPER_MAGIC, ZFS_SUPER_MAGIC),
        (ZFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC),
        (tmpfs, ZFS_SUPER_MAGIC),
        (XFS_SUPER_MAGIC, tmpfs),
        (0, XFS_SUPER_MAGIC),
    ] {
        assert!(!eligible(pair.0, pair.1, 2 << 20, true, false));
        assert!(!eligible(pair.0, pair.1, 2 << 20, true, true));
        assert!(!eligible(pair.0, pair.1, 2 << 20, false, true));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_copy_rejects_eof_before_the_planned_size() {
    let temporary = crate::test_support::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    fs::write(&source, b"short").unwrap();
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("file"), b"old complete file").unwrap();
    let (mut worker, sources, _control) = registered_source_worker(&[&source]);
    worker.destination_root = Some(Arc::new(Root::open(&destination).unwrap()));
    let result = worker.copy_local(
        &sources[0],
        b"file",
        CopyLocalPolicy {
            replace_partial: false,
            inplace: false,
            allow_sequential_nfs_fallback: false,
            allow_sequential_local_fallback: true,
            progress: &mut |_| Ok(()),
            group: None,
            update: None,
        },
        &[37; 16],
        100,
        0o600,
    );
    assert!(result.is_err(), "a short copy cannot be finalized");
    assert_eq!(
        fs::read(destination.join("file")).unwrap(),
        b"old complete file"
    );
}

#[test]
fn oversized_reads_are_rejected_before_allocation() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("marker"), b"original").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let marker = selections[0].join(b"marker").unwrap();
    let path = selected.join("marker").as_os_str().as_bytes().to_vec();

    let response = worker.handle(&Request::ReadRange {
        path: path.clone(),
        source: Some(marker.clone()),
        attempt: 0,
        off: 0,
        len: u32::MAX,
    });
    assert!(
        matches!(&response, Response::EndpointError(error) if error.message.contains("exceed")),
        "{response:?}"
    );

    // Each read stays under the limit; together they exceed it.
    let half = u32::try_from(MAX_READ_BYTES / 2 + 1).unwrap();
    let read = SmallRead {
        path: path.clone(),
        source: Some(marker.clone()),
        attempt: 0,
        len: half,
    };
    let response = worker.handle(&Request::ReadSmallBatch(vec![read.clone(), read]));
    assert!(
        matches!(&response, Response::EndpointError(error) if error.message.contains("exceed")),
        "{response:?}"
    );

    // A read within the limit still reaches the file.
    let response = worker.handle(&Request::ReadRange {
        path,
        source: Some(marker),
        attempt: 0,
        off: 0,
        len: 8,
    });
    assert!(matches!(response, Response::Block { data, .. } if data == b"original"));
}

#[test]
fn existing_regular_open_does_not_follow_leaf_symlinks() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let file = dir.join("file");
    let link = dir.join("link");
    fs::write(&file, b"data").unwrap();
    symlink(&file, &link).unwrap();

    let regular_opened = open_existing_regular(&file, false).is_ok();
    let link_rejected = open_existing_regular(&link, false).is_err();
    fs::remove_dir_all(&dir).unwrap();

    assert!(regular_opened);
    assert!(link_rejected);
}

#[test]
fn restricted_inplace_updates_are_confined_and_replace_an_existing_target() {
    let dir = test_dir();
    let root_path = dir.join("root");
    let outside = dir.join("outside");
    fs::create_dir_all(&root_path).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let target = root_path.join("file");
    let sentinel = outside.join("sentinel");
    fs::write(&target, b"old").unwrap();
    fs::write(&sentinel, b"outside").unwrap();
    symlink(&outside, root_path.join("escape")).unwrap();

    // A restricted session names files relative to its root once mapped.
    let target_bytes = b"file".as_slice();
    let copy_id = [7; 16];
    let inode = fs::metadata(&target).unwrap().ino();
    let mut operations = FsOps::test_restricted(&root_path);
    operations
        .prepare(
            PartialTarget {
                path: target_bytes,
                id: &copy_id,
            },
            PrepareOptions {
                size: 3,
                inplace: true,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: target_bytes,
                id: &copy_id,
            },
            true,
            0,
            0,
            content_digest(b"new"),
            b"new",
        )
        .unwrap();
    operations
        .finalize(
            target_bytes,
            true,
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            0,
            TargetCondition::Any,
        )
        .unwrap();

    // Only a new file is written in place: the existing one is replaced.
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert_ne!(fs::metadata(&target).unwrap().ino(), inode);
    assert!(operations
        .prepare(
            PartialTarget {
                path: b"escape/sentinel",
                id: &copy_id,
            },
            PrepareOptions {
                size: 1,
                inplace: true,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"outside");
    fs::remove_dir_all(&dir).unwrap();
}

/// A restricted receiver's session holds its root open: a root renamed
/// away and replaced by a link during a mutation leaves the mutation in the
/// directory it opened, and a parent replaced by a link is refused. Neither
/// reaches the link's target.
#[test]
fn confinement_matrix_restricted_receiver_survives_root_and_parent_swaps() {
    const CHILD_ENV: &str = "SYQ_TEST_RESTRICTED_MUTATION_CHILD";
    const ROOT_ENV: &str = "SYQ_TEST_RESTRICTED_MUTATION_ROOT";
    const EXPECT_ENV: &str = "SYQ_TEST_RESTRICTED_MUTATION_SUCCEEDS";
    const TEST_NAME: &str =
        "fsops::tests::confinement_matrix_restricted_receiver_survives_root_and_parent_swaps";

    if std::env::var_os(CHILD_ENV).is_some() {
        let root_path = PathBuf::from(std::env::var_os(ROOT_ENV).unwrap());
        let mut operations = FsOps::test_restricted(&root_path);
        let target = root_path.join("target/parent/escaped");
        let Response::Applied(errors) = operations.handle(&Request::Apply {
            ops: vec![Op::Mkdir {
                path: target.as_os_str().as_bytes().to_vec(),
                mode: 0o755,
                condition: TargetCondition::Any,
            }],
        }) else {
            panic!("expected an Apply response")
        };
        assert_eq!(
            errors[0].is_ok(),
            std::env::var_os(EXPECT_ENV).is_some(),
            "{:?}",
            errors[0]
        );
        return;
    }

    for swap_root in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root_path = temporary.path().join("root");
        let displaced = temporary.path().join("displaced-root");
        let outside = temporary.path().join("outside");
        fs::create_dir_all(root_path.join("target/parent")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("sentinel"), b"outside").unwrap();
        let ready = temporary.path().join("mutation-ready");
        let continuation = temporary.path().join("mutation-continue");

        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ENV, "1")
            .env(ROOT_ENV, &root_path)
            .env("SYQ_TEST_DESTINATION_MUTATION_SUFFIX", "parent/escaped")
            .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &continuation);
        if swap_root {
            command.env(EXPECT_ENV, "1");
        }
        let mut child = command.spawn_guarded().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() && std::time::Instant::now() < deadline {
            assert!(
                child.try_wait().unwrap().is_none(),
                "mutation child exited before its race window"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready.exists(), "mutation race window timed out");

        if swap_root {
            fs::rename(&root_path, &displaced).unwrap();
            symlink(&outside, &root_path).unwrap();
        } else {
            fs::rename(
                root_path.join("target/parent"),
                root_path.join("target/displaced-parent"),
            )
            .unwrap();
            symlink(&outside, root_path.join("target/parent")).unwrap();
        }
        fs::write(&continuation, b"continue").unwrap();

        assert!(
            child.wait().unwrap().success(),
            "mutation child failed for swap_root={swap_root}"
        );
        assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"outside");
        assert!(!outside.join("escaped").exists());
        assert_eq!(
            displaced.join("target/parent/escaped").is_dir(),
            swap_root,
            "swap_root={swap_root}"
        );
    }
}

#[test]
fn operator_directory_walk_follows_owned_links_and_reports_missing_suffixes() {
    let dir = test_dir();
    let real = dir.join("real/nested");
    fs::create_dir_all(&real).unwrap();
    symlink("real", dir.join("relative-link")).unwrap();
    symlink(dir.join("real"), dir.join("absolute-link")).unwrap();

    let expected = fs::metadata(&real).unwrap();
    for selected in [
        dir.join("relative-link/nested"),
        dir.join("absolute-link/nested"),
    ] {
        let (_, anchor) = select_operator_directory(
            selected.as_os_str().as_bytes(),
            false,
            OperatorSymlinkPolicy::TrustedOwner,
        )
        .unwrap();
        let anchor = anchor.unwrap();
        assert_eq!((anchor.dev, anchor.ino), (expected.dev(), expected.ino()));
    }
    assert!(select_operator_directory(
        dir.join("relative-link/missing/deeper")
            .as_os_str()
            .as_bytes(),
        true,
        OperatorSymlinkPolicy::TrustedOwner,
    )
    .unwrap()
    .1
    .is_none());
    assert!(select_operator_directory(
        dir.join("relative-link/missing").as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::TrustedOwner,
    )
    .is_err());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn operator_directory_walk_can_refuse_every_symlink() {
    let dir = test_dir();
    fs::create_dir_all(dir.join("real")).unwrap();
    symlink("real", dir.join("link")).unwrap();

    let error = select_operator_directory(
        dir.join("link").as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::Refuse,
    )
    .err()
    .expect("no-follow policy must refuse an owned symlink");
    assert!(error.to_string().contains("pass --follow"), "{error:#}");

    let (_, anchor) = select_operator_directory(
        dir.join("link").as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::FollowAll,
    )
    .unwrap();
    assert!(anchor.is_some());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ancestry_requires_an_available_source_directory() {
    let temp = crate::test_support::tempdir().unwrap();
    let session = DescriptorSessionSlot::default();
    let ticket = session.register(File::open(temp.path()).unwrap()).unwrap();
    let mut ops = FsOps::new();
    ops.check_operator_directory(
        temp.path().as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::Refuse,
        false,
    )
    .unwrap();
    let metadata = fs::metadata(temp.path()).unwrap();
    let directory = (metadata.dev(), metadata.ino());
    let check = || {
        ops.check_operator_directory_ancestry(
            &[DirectoryAncestryCheck {
                source_root: ticket.clone(),
                source_is_directory: true,
                suffixes: vec![Vec::new()],
            }],
            &[],
            None,
        )
    };
    assert_eq!(
        check().unwrap(),
        vec![SourceDirectoryRelations {
            relations: vec![DirectoryRelation::Same],
            shared: DirectoryRelation::Separate,
            directory,
        }]
    );

    if unsafe { libc::geteuid() } != 0 {
        let socket = ticket.broker_path();
        let parent = socket.parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o000)).unwrap();
        let result = check();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(error_is_kind(
            &result.unwrap_err(),
            io::ErrorKind::PermissionDenied
        ));
    } else {
        eprintln!("skipping permission denial: running as root");
    }

    session.close();
    assert!(error_is_kind(
        &check().unwrap_err(),
        io::ErrorKind::NotFound
    ));
}

#[test]
fn retained_operator_directory_reports_source_ancestry_without_following_suffix_links() {
    let dir = test_dir();
    let source = dir.join("source");
    let child = source.join("child");
    let sibling = dir.join("sibling");
    fs::create_dir_all(&child).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    symlink(&source, sibling.join("link-to-source")).unwrap();
    let source = File::open(&source).unwrap();

    let select = |path: &Path, allow_missing| {
        select_operator_directory(
            path.as_os_str().as_bytes(),
            allow_missing,
            OperatorSymlinkPolicy::Refuse,
        )
        .unwrap()
        .0
    };
    assert_eq!(
        select(&dir.join("source"), false)
            .relation_to_source(&source, b"")
            .unwrap(),
        DirectoryRelation::Same
    );
    assert_eq!(
        select(&child, false)
            .relation_to_source(&source, b"")
            .unwrap(),
        DirectoryRelation::Descendant
    );
    assert_eq!(
        select(&dir.join("source/missing/deeper"), true)
            .relation_to_source(&source, b"")
            .unwrap(),
        DirectoryRelation::Descendant
    );
    assert_eq!(
        select(&sibling, false)
            .relation_to_source(&source, b"link-to-source")
            .unwrap(),
        DirectoryRelation::Separate,
        "a generated destination suffix must not follow a symlink"
    );
    assert_eq!(
        select(&child, false)
            .relation_to_source(&source, b"..")
            .unwrap(),
        DirectoryRelation::Same
    );

    assert_eq!(
        select(&dir, false)
            .relation_to_source(&source, b"")
            .unwrap(),
        DirectoryRelation::Ancestor
    );

    fs::remove_dir_all(&dir).unwrap();
}

/// A source's relation to the shared directories together is the first
/// relation that refuses pruning, or that cannot be checked, found by
/// comparing each pair, with each directory and ancestry walked only once.
/// A bind mount of `source` at `target` for one test, removed when dropped.
/// Only Linux has these calls, and only a superuser may make one.
struct BindMount(#[allow(dead_code)] PathBuf);

impl BindMount {
    #[cfg(target_os = "linux")]
    fn new(source: &Path, target: &Path) -> Option<Self> {
        if !is_superuser() {
            return None;
        }
        let source = std::ffi::CString::new(source.as_os_str().as_bytes()).unwrap();
        let target_name = std::ffi::CString::new(target.as_os_str().as_bytes()).unwrap();
        let mounted = unsafe {
            libc::mount(
                source.as_ptr(),
                target_name.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) == 0
        };
        mounted.then(|| Self(target.to_path_buf()))
    }

    #[cfg(not(target_os = "linux"))]
    fn new(_source: &Path, _target: &Path) -> Option<Self> {
        None
    }
}

#[cfg(target_os = "linux")]
impl Drop for BindMount {
    fn drop(&mut self) {
        let target = std::ffi::CString::new(self.0.as_os_str().as_bytes()).unwrap();
        unsafe { libc::umount(target.as_ptr()) };
    }
}

/// The shared walk gives every source the relations master's per-pair check
/// gave it, over generated sources and destinations: nested and overlapping
/// roots, `.` and `..`, missing and non-directory components, symlinks,
/// another device, and, where the test may mount, a bind-mounted directory.
#[test]
fn shared_ancestry_matches_masters_pairwise_check() {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    for directory in ["dst/a/b/c", "dst/a/d", "dst/e", "src/x/y", "src/z"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::write(root.join("dst/a/b/file"), b"file").unwrap();
    symlink(root.join("src"), root.join("dst/link")).unwrap();
    symlink("..", root.join("dst/a/up")).unwrap();
    let mut sources = vec![
        ("", true),
        ("dst", true),
        ("dst/a", true),
        ("dst/a/b", true),
        ("dst/a/b/c", true),
        ("dst/e", true),
        ("src", true),
        ("src/x", true),
        ("src/x/y", true),
        // Exact files, represented by their parents.
        ("dst/a/b", false),
        ("dst", false),
        ("src", false),
    ]
    .into_iter()
    .map(|(path, is_directory)| (root.join(path), is_directory))
    .collect::<Vec<_>>();
    let mut suffixes: Vec<&str> = vec![
        "",
        ".",
        "a",
        "a/b",
        "a/b/c",
        "a/b/c/new",
        "a/d",
        "e",
        "missing",
        "missing/deeper",
        "a/../e",
        "a/b/../../e",
        "missing/../a",
        "..",
        "../src",
        "../src/x",
        "link",
        "link/x",
        "a/up",
        "a/up/a",
        "a/b/file",
        "a/b/file/x",
    ];
    // Another device: the walks compare devices as well as inodes.
    let other_device = Path::new("/dev/shm")
        .metadata()
        .ok()
        .filter(|other| other.is_dir() && other.dev() != root.metadata().unwrap().dev())
        .and_then(|_| tempfile::Builder::new().tempdir_in("/dev/shm").ok());
    if let Some(other) = &other_device {
        fs::create_dir_all(other.path().join("p/q")).unwrap();
        symlink(other.path(), root.join("dst/shm")).unwrap();
        sources.push((other.path().to_path_buf(), true));
        sources.push((other.path().join("p"), true));
        suffixes.extend(["shm", "shm/p", "shm/p/new"]);
    }
    // A bind mount gives one directory a second place: on Linux as root,
    // typically under `unshare --user --map-root-user --mount`. Elsewhere the
    // directory stays empty, an ordinary case.
    let bound = root.join("dst/a/bound");
    fs::create_dir(&bound).unwrap();
    let _bind = BindMount::new(&root.join("src"), &bound);
    let mounted = _bind.is_some();
    suffixes.extend(["a/bound", "a/bound/x", "a/bound/x/new"]);
    // One can also be named by its second place, whose parents are others.
    sources.push((bound.clone(), true));
    if mounted {
        sources.push((bound.join("x"), true));
        sources.push((bound.join("x/y"), true));
    }

    let session = DescriptorSessionSlot::default();
    let tickets: Vec<_> = sources
        .iter()
        .map(|(path, _)| session.register(File::open(path).unwrap()).unwrap())
        .collect();
    let mut ops = FsOps::new();
    ops.check_operator_directory(
        root.join("dst").as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::Refuse,
        false,
    )
    .unwrap();
    let pairwise = |source: &Path, is_directory: bool, suffix: &str| {
        super::operator::pairwise_relation_for_test(
            ops.operator_selection.as_ref().unwrap(),
            &File::open(source).unwrap(),
            is_directory,
            suffix.as_bytes(),
        )
        .unwrap()
    };
    use DirectoryRelation::*;
    let refusing = |relation: DirectoryRelation| matches!(relation, Same | Descendant | Ancestor);
    // Same in-order random choices on every run.
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let mut compared = 0;
    for _ in 0..400 {
        let chosen: Vec<_> = (0..1 + next(5))
            .map(|_| {
                let index = next(sources.len());
                let (path, is_directory) = &sources[index];
                let own: Vec<&str> = (0..next(3))
                    .map(|_| suffixes[next(suffixes.len())])
                    .collect();
                (path.clone(), *is_directory, own, index)
            })
            .collect();
        let shared: Vec<&str> = (0..next(7))
            .map(|_| suffixes[next(suffixes.len())])
            .collect();
        let mut distinct = Vec::new();
        for suffix in &shared {
            if !distinct.contains(suffix) {
                distinct.push(*suffix);
            }
        }
        let checks: Vec<_> = chosen
            .iter()
            .map(|(_, is_directory, own, index)| DirectoryAncestryCheck {
                source_root: tickets[*index].clone(),
                source_is_directory: *is_directory,
                suffixes: own
                    .iter()
                    .map(|suffix| suffix.as_bytes().to_vec())
                    .collect(),
            })
            .collect();
        let shared_bytes: Vec<PathBytes> = distinct
            .iter()
            .map(|suffix| suffix.as_bytes().to_vec())
            .collect();
        let combined = ops
            .check_operator_directory_ancestry(&checks, &shared_bytes, None)
            .unwrap();
        for ((path, is_directory, own, _), combined) in chosen.iter().zip(combined) {
            let context =
                format!("{path:?} directory={is_directory} own={own:?} shared={distinct:?}");
            let own_relations: Vec<_> = own
                .iter()
                .map(|suffix| pairwise(path, *is_directory, suffix))
                .collect();
            assert_eq!(combined.relations, own_relations, "{context}");
            let per_root: Vec<_> = distinct
                .iter()
                .map(|suffix| pairwise(path, *is_directory, suffix))
                .collect();
            let expected = per_root
                .iter()
                .copied()
                .find(|relation| refusing(*relation))
                .unwrap_or(if per_root.contains(&SourceUnsearchable) {
                    SourceUnsearchable
                } else {
                    Separate
                });
            assert_eq!(combined.shared, expected, "{context} per root {per_root:?}");
            // Master's coordinator read one list, the source's own paths
            // and then the copied roots it lacked, refusing on the first
            // that refused; an ancestor or an unsearchable source counted
            // only for a copied root.
            let mut master = Vec::new();
            for suffix in own.iter().chain(distinct.iter()) {
                if !master.iter().any(|(listed, _)| listed == suffix) {
                    master.push((*suffix, distinct.contains(suffix)));
                }
            }
            let decide = |relations: &mut dyn Iterator<Item = (DirectoryRelation, bool)>| {
                let mut unsearchable = false;
                for (relation, prune) in relations {
                    match relation {
                        Same | Descendant => return (true, unsearchable),
                        Ancestor if prune => return (true, unsearchable),
                        SourceUnsearchable if prune => unsearchable = true,
                        _ => {}
                    }
                }
                (false, unsearchable)
            };
            let before = decide(
                &mut master
                    .iter()
                    .map(|(suffix, prune)| (pairwise(path, *is_directory, suffix), *prune)),
            );
            let after = decide(
                &mut combined
                    .relations
                    .iter()
                    .map(|relation| (*relation, false))
                    .chain([(combined.shared, true)]),
            );
            assert_eq!(after.0, before.0, "refused, {context}");
            if !before.0 {
                assert_eq!(after.1, before.1, "unsearchable, {context}");
            }
            compared += 1;
        }
    }
    assert!(compared > 1000, "{compared}");
    eprintln!(
        "compared {compared} sources; other device: {}; bind mount: {mounted}",
        other_device.is_some()
    );
}

#[test]
fn shared_ancestry_matches_comparing_each_pair() {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    for directory in ["dst/kept/inner", "dst/other", "external/sub", "parent"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::write(root.join("dst/kept/file"), b"file").unwrap();
    fs::write(root.join("dst/file"), b"file").unwrap();
    symlink(root.join("external"), root.join("dst/link")).unwrap();
    let session = DescriptorSessionSlot::default();
    let source = |path: &str, source_is_directory| DirectoryAncestryCheck {
        source_root: session
            .register(File::open(root.join(path)).unwrap())
            .unwrap(),
        source_is_directory,
        suffixes: Vec::new(),
    };
    let checks = vec![
        source("dst/kept", true),
        source("dst/kept/inner", true),
        source("dst", true),
        source(".", true),
        source("external", true),
        source("external/sub", true),
        // Exact files in dst/kept and in dst.
        source("dst/kept", false),
        source("dst", false),
    ];
    let shared: Vec<PathBytes> = ["missing", "other", "kept", "link", "file", "kept/inner"]
        .into_iter()
        .map(|suffix| suffix.as_bytes().to_vec())
        .collect();
    let mut ops = FsOps::new();
    ops.check_operator_directory(
        root.join("dst").as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::Refuse,
        false,
    )
    .unwrap();
    let combined = |shared: &[PathBytes]| {
        ops.check_operator_directory_ancestry(&checks, shared, None)
            .unwrap()
            .into_iter()
            .map(|relations| relations.shared)
            .collect::<Vec<_>>()
    };
    let pairs = |shared: &[PathBytes]| {
        let checks: Vec<_> = checks
            .iter()
            .cloned()
            .map(|check| DirectoryAncestryCheck {
                suffixes: shared.to_vec(),
                ..check
            })
            .collect();
        ops.check_operator_directory_ancestry(&checks, &[], None)
            .unwrap()
            .into_iter()
            .map(|relations| {
                let refusing = relations.relations.iter().find(|relation| {
                    matches!(
                        relation,
                        DirectoryRelation::Same
                            | DirectoryRelation::Descendant
                            | DirectoryRelation::Ancestor
                    )
                });
                match refusing {
                    Some(relation) => *relation,
                    None if relations
                        .relations
                        .contains(&DirectoryRelation::SourceUnsearchable) =>
                    {
                        DirectoryRelation::SourceUnsearchable
                    }
                    None => DirectoryRelation::Separate,
                }
            })
            .collect::<Vec<_>>()
    };
    use DirectoryRelation::*;
    assert_eq!(
        combined(&shared),
        [Same, Ancestor, Descendant, Descendant, Separate, Separate, Ancestor, Separate]
    );
    // Each order of the shared directories reports its own first relation.
    let mut reversed = shared.clone();
    reversed.reverse();
    assert_eq!(combined(&reversed)[1], Same);
    for shared in [&shared, &reversed, &shared[..2].to_vec(), &Vec::new()] {
        assert_eq!(combined(shared), pairs(shared), "{shared:?}");
    }

    if is_superuser() {
        return;
    }
    // A source whose ancestry stops below the root cannot be cleared of lying
    // beneath an existing shared directory.
    let blocked = root.join("parent/blocked");
    fs::create_dir(&blocked).unwrap();
    let unsearchable = source("parent/blocked", true);
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o600)).unwrap();
    let relations =
        ops.check_operator_directory_ancestry(std::slice::from_ref(&unsearchable), &shared, None);
    let missing = ops.check_operator_directory_ancestry(
        std::slice::from_ref(&unsearchable),
        &shared[..1],
        None,
    );
    // A shared directory whose ancestry stops below the root fails the check,
    // unless it is itself the source.
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(relations.unwrap()[0].shared, SourceUnsearchable);
    assert_eq!(missing.unwrap()[0].shared, Separate);
    let kept = root.join("dst/kept");
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o600)).unwrap();
    let same = ops.check_operator_directory_ancestry(&checks[..1], &shared[..3], None);
    let other = ops.check_operator_directory_ancestry(&checks[4..5], &shared[..3], None);
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(same.unwrap()[0].shared, Same);
    assert!(error_is_kind(
        &other.unwrap_err(),
        io::ErrorKind::PermissionDenied
    ));
}

#[test]
fn missing_operator_directory_is_created_under_retained_ancestor() {
    let dir = test_dir();
    fs::create_dir_all(dir.join("parent")).unwrap();
    fs::create_dir_all(dir.join("outside")).unwrap();
    let (mut selection, anchor) = select_operator_directory(
        dir.join("parent/missing/deeper").as_os_str().as_bytes(),
        true,
        OperatorSymlinkPolicy::TrustedOwner,
    )
    .unwrap();
    assert!(anchor.is_none());

    fs::rename(dir.join("parent"), dir.join("selected-and-moved")).unwrap();
    symlink(dir.join("outside"), dir.join("parent")).unwrap();
    selection.create_missing(0o755, false).unwrap();

    assert!(dir.join("selected-and-moved/missing/deeper").is_dir());
    assert!(!dir.join("outside/missing").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn concurrent_operator_directory_creation_reuses_the_real_directory() {
    let dir = test_dir();
    fs::create_dir_all(dir.join("parent")).unwrap();
    let selected = dir.join("parent/missing/deeper");
    let (mut first, first_anchor) = select_operator_directory(
        selected.as_os_str().as_bytes(),
        true,
        OperatorSymlinkPolicy::TrustedOwner,
    )
    .unwrap();
    let (mut second, second_anchor) = select_operator_directory(
        selected.as_os_str().as_bytes(),
        true,
        OperatorSymlinkPolicy::TrustedOwner,
    )
    .unwrap();
    assert!(first_anchor.is_none());
    assert!(second_anchor.is_none());

    let (first_anchor, first_created) = first.create_missing(0o755, false).unwrap();
    let (second_anchor, second_created) = second.create_missing(0o755, false).unwrap();
    assert_eq!(
        (first_anchor.dev, first_anchor.ino),
        (second_anchor.dev, second_anchor.ino)
    );
    // Only the first created it; the second found it there.
    assert!(first_created);
    assert!(!second_created);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn new_operator_directory_rejects_a_concurrently_created_final_component() {
    let dir = test_dir();
    fs::create_dir_all(dir.join("parent")).unwrap();
    let selected = dir.join("parent/new");
    let (mut selection, anchor) = select_operator_directory(
        selected.as_os_str().as_bytes(),
        true,
        OperatorSymlinkPolicy::TrustedOwner,
    )
    .unwrap();
    assert!(anchor.is_none());

    fs::create_dir(&selected).unwrap();
    let error = selection.create_missing(0o755, true).unwrap_err();
    assert!(error
        .to_string()
        .contains("appeared after the new-path precondition"));

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn exclusive_directory_creation_requires_a_new_name_before_trailing_dots() {
    let tmp = crate::test_support::tempdir().unwrap();
    let select = |name: &str| {
        let path = tmp.path().join(name);
        select_operator_directory(
            path.as_os_str().as_bytes(),
            true,
            OperatorSymlinkPolicy::Refuse,
        )
        .unwrap()
        .0
    };
    for path in ["missing/..", "missing/../."] {
        let error = select(path).create_missing(0o755, true).unwrap_err();
        assert!(error_is_kind(&error, io::ErrorKind::AlreadyExists));
        assert!(!tmp.path().join("missing").exists());
    }
    let (mut first, mut second) = (select("new/./."), select("new/./."));
    assert!(first.create_missing(0o755, true).unwrap().1);
    let error = second.create_missing(0o755, true).unwrap_err();
    assert!(error_is_kind(&error, io::ErrorKind::AlreadyExists));
}

#[test]
fn existing_regular_open_does_not_block_on_fifo() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let fifo = dir.join("fifo");
    make_fifo(&fifo, 0o600);

    let started = std::time::Instant::now();
    let read_result = open_existing_regular(&fifo, false);
    let write_result = open_existing_regular(&fifo, true);
    fs::remove_dir_all(&dir).unwrap();

    assert!(read_result.is_err());
    assert!(write_result.is_err());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "opening a FIFO must not wait for a reader"
    );
}

#[test]
fn matching_condition_can_replace_a_same_type_special_file() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let fifo = dir.join("fifo");
    make_fifo(&fifo, 0o644);
    let before = fs::symlink_metadata(&fifo).unwrap();

    // Its time changes; its permissions, which the request does not
    // select, stay as they were, not the 0600 the request proposes.
    let errors = destination_ops(&dir).apply(&[Op::Mknod {
        path: b"fifo".to_vec(),
        mode: file_type_bits(before.mode()) | 0o600,
        rdev: 0,
        condition: TargetCondition::Matches {
            dev: before.dev(),
            ino: before.ino(),
        },
        meta: Meta {
            mode: 0o600,
            mtime: 1_600_000_000,
            ..Default::default()
        },
        flags: flags::TIMES,
    }]);
    let after = fs::symlink_metadata(&fifo).unwrap();
    // A request that would change nothing leaves the entry as it is.
    let unchanged = destination_ops(&dir).apply(&[Op::Mknod {
        path: b"fifo".to_vec(),
        mode: file_type_bits(before.mode()) | 0o600,
        rdev: 0,
        condition: TargetCondition::Matches {
            dev: after.dev(),
            ino: after.ino(),
        },
        meta: Meta {
            mode: 0o600,
            mtime: 1_600_000_000,
            ..Default::default()
        },
        flags: flags::TIMES,
    }]);
    let kept = fs::symlink_metadata(&fifo).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    assert_eq!(errors, vec![Ok(Applied::Done)]);
    assert!(after.file_type().is_fifo());
    assert_ne!(after.ino(), before.ino());
    assert_eq!(after.mode() & 0o777, 0o644);
    assert_eq!(after.mtime(), 1_600_000_000);
    assert_eq!(unchanged, vec![Ok(Applied::Done)]);
    assert_eq!(kept.ino(), after.ino());
}

#[test]
fn safe_partial_must_have_one_link() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let file = dir.join("partial");
    let alias = dir.join("alias");
    fs::write(&file, b"data").unwrap();
    fs::hard_link(&file, &alias).unwrap();

    let opened = open_existing_regular(&file, true).unwrap();
    let rejected = !is_safe_partial(&opened.metadata().unwrap());
    drop(opened);
    fs::remove_dir_all(&dir).unwrap();

    assert!(rejected);
}

#[test]
fn unlink_never_recurses_into_a_directory() {
    let dir = crate::test_support::temp_dir().join(format!("syq-unlink-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("d/inside")).unwrap();
    fs::write(dir.join("f"), b"f").unwrap();
    let mut ops = destination_ops(&dir);
    let path = |n: &str| n.as_bytes().to_vec();
    let errs = ops.apply(&[
        Op::Unlink { path: path("d") },
        Op::Unlink { path: path("f") },
        Op::Unlink {
            path: path("missing"),
        },
    ]);
    assert!(errs[0]
        .as_ref()
        .err()
        .map(WireError::as_str)
        .is_some_and(|e| e.contains("is now a directory")));
    assert!(
        dir.join("d/inside").is_dir(),
        "the directory and its contents survive"
    );
    assert!(errs[1].is_ok() && !dir.join("f").exists());
    assert!(errs[2].is_ok(), "a vanished leaf is not an error");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_batch_keeps_requested_inode_metadata_and_bounds_its_reply() {
    let tree = crate::test_support::tempdir().unwrap();
    fs::write(tree.path().join("leaf"), b"data").unwrap();
    let paths = vec![path_bytes(&tree.path().join("leaf"))];
    let mut ops = FsOps::new();
    ops.inode_preservation = crate::inode_metadata::Selection {
        acls: true,
        xattrs: true,
        atimes: true,
        crtimes: cfg!(target_os = "macos"),
        ..Default::default()
    };
    let expected = ops.stat_many_request(&paths, None, false).unwrap();
    let response = ops.handle(&Request::PlanBatch {
        directories: vec![],
        others: paths.clone(),
        strict_metadata: false,
    });
    let Response::BatchPlan {
        others: Some(entries),
        ..
    } = response
    else {
        panic!("{response:?}")
    };
    let actual = entries[0]
        .as_ref()
        .unwrap()
        .inode_metadata
        .as_ref()
        .unwrap();
    assert_eq!(
        Some(actual),
        expected[0].as_ref().unwrap().inode_metadata.as_ref()
    );
    let mut entries = ops.stat_many(&paths, false);
    let mut bytes = crate::proto::METADATA_BATCH_BYTES;
    assert!(!ops.capture_plan_entries(&paths, &mut entries, &mut bytes));
}

#[test]
fn plan_batch_only_stats_leaves_below_ready_directories() {
    let root = test_dir();
    let ready = root.join("ready");
    let leaf = ready.join("leaf");
    fs::create_dir_all(&ready).unwrap();
    fs::write(&leaf, b"data").unwrap();
    let mut ops = FsOps::new();
    let request = |directory: &Path| Request::PlanBatch {
        directories: vec![path_bytes(directory)],
        others: vec![path_bytes(&leaf), path_bytes(&directory.join("other"))],
        strict_metadata: false,
    };

    let Response::BatchPlan {
        directories,
        others,
    } = ops.handle(&request(&ready))
    else {
        panic!("expected a batch plan");
    };
    assert_eq!(directories[0].as_ref().unwrap().kind, Kind::Dir);
    assert_eq!(others.unwrap()[0].as_ref().unwrap().kind, Kind::File);

    let Response::BatchPlan {
        directories,
        others,
        ..
    } = ops.handle(&request(&root.join("missing")))
    else {
        panic!("expected a batch plan");
    };
    // There is nothing in that one, whatever is elsewhere.
    assert!(directories[0].is_none());
    let others = others.unwrap();
    assert_eq!(others[0].as_ref().unwrap().kind, Kind::File);
    assert!(others[1].is_none());

    let Response::BatchPlan { others, .. } = ops.handle(&request(&leaf)) else {
        panic!("expected a batch plan");
    };
    assert!(others.is_none(), "leaf stats must wait for the directory");

    fs::set_permissions(&ready, fs::Permissions::from_mode(0o500)).unwrap();
    let Response::BatchPlan {
        directories,
        others,
        ..
    } = ops.handle(&request(&ready))
    else {
        panic!("expected a batch plan");
    };
    assert_eq!(directories[0].as_ref().unwrap().kind, Kind::Dir);
    assert!(
        others.is_none(),
        "leaf stats must wait until the directory is writable"
    );
    fs::set_permissions(&ready, fs::Permissions::from_mode(0o700)).unwrap();

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn partial_name_is_private_and_fits_name_max() {
    let id = [7u8; 16];
    let short = partial_path(Path::new("file"), &id).unwrap();
    let short_name = short.file_name().unwrap();
    assert!(short_name.to_string_lossy().starts_with(".file.syq-tmp."));
    assert!(is_partial_name(short_name));

    let long = PathBuf::from("n".repeat(240));
    let partial = partial_path(&long, &id).unwrap();
    let name = partial.file_name().unwrap();
    assert!(name.as_bytes().len() <= COMMON_NAME_MAX);
    assert!(is_partial_name(name));
    assert_ne!(
        partial,
        partial_path_with_name_max(&long, &[9; 16], COMMON_NAME_MAX).unwrap()
    );
}

#[test]
fn partial_names_disambiguate_truncated_basenames_and_reject_old_format() {
    let first = PathBuf::from(format!("{}a", "n".repeat(240)));
    let second = PathBuf::from(format!("{}b", "n".repeat(240)));
    for limit in [25, 26, 80, 255] {
        let a = partial_path_with_name_max(&first, &[1; 16], limit).unwrap();
        let b = partial_path_with_name_max(&second, &[1; 16], limit).unwrap();
        assert_ne!(a, b);
        assert!(a.file_name().unwrap().as_bytes().len() <= limit);
        assert!(is_partial_name(a.file_name().unwrap()));
    }
    assert!(!is_partial_name(OsStr::new(
        ".file.syq-part.aaaaaaaaaaaaaaaaaaaaaaaaaa"
    )));
    assert!(!is_partial_name(OsStr::new(
        ".file.syq-tmp.aaaaaaaaaaaaaaa"
    )));
    assert!(!is_partial_name(OsStr::new(
        ".file.syq-tmp.aaaaaaaaaaaaaaa8"
    )));
}

#[test]
fn partial_names_distinguish_aliased_parent_spellings() {
    for (left, right) in [("sub/file", "SUB/file"), ("é/file", "e\u{301}/file")] {
        for limit in [25, 80, 255] {
            let a = partial_path_with_name_max(Path::new(left), &[7; 16], limit).unwrap();
            let b = partial_path_with_name_max(Path::new(right), &[7; 16], limit).unwrap();
            assert_ne!(
                a.file_name(),
                b.file_name(),
                "same leaf in aliased parents must have distinct staging names"
            );
        }
    }
}

#[test]
fn partial_name_honors_filesystems_with_smaller_name_max() {
    let id = [8u8; 16];
    let final_path = PathBuf::from("dir").join("n".repeat(120));
    let partial = partial_path_with_name_max(&final_path, &id, 143).unwrap();
    let name = partial.file_name().unwrap();
    assert!(name.as_bytes().len() <= 143);
    assert!(is_partial_name(name));
    assert_ne!(
        partial,
        partial_path_with_name_max(&final_path, &[9; 16], 143).unwrap()
    );
}

#[test]
fn shortened_partial_name_preserves_utf8_boundaries() {
    let id = [10u8; 16];
    let final_path = PathBuf::from("dir").join("界".repeat(80));
    let partial = partial_path_with_name_max(&final_path, &id, 143).unwrap();
    let name = partial.file_name().unwrap();

    assert!(name.as_bytes().len() <= 143);
    assert!(name.to_str().is_some());
    assert!(is_partial_name(name));
}

#[test]
fn destination_activation_does_not_change_process_cwd() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let before = std::env::current_dir().unwrap();
    let mut operations = FsOps::new();

    operations
        .install_destination(File::open(&dir).unwrap(), b"logical")
        .unwrap();

    assert_eq!(std::env::current_dir().unwrap(), before);
    let response = operations.handle(&Request::Canonicalize {
        path: b"logical".to_vec(),
    });
    assert!(
        matches!(response, Response::EndpointError(error) if error.message.contains(
            "canonicalize is not valid after destination capability activation"
        ))
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// A destination mutation is refused until the session holds an
/// authority for it: a registered root or a restricted receiver's root. The
/// same request is served once either exists.
#[test]
fn destination_mutations_need_a_registered_or_restricted_root() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let target = dir.join("made");
    let target_bytes = target.as_os_str().as_bytes().to_vec();
    let mkdir = |path: PathBytes| Request::Apply {
        ops: vec![Op::Mkdir {
            path,
            mode: 0o755,
            condition: TargetCondition::Any,
        }],
    };
    let put = Request::PutSmallBatch(vec![SmallPut {
        path: target_bytes.clone(),
        copy_id: [3; 16],
        data: b"new".to_vec(),
        hash: content_digest(b"new"),
        meta: Meta {
            inode_metadata: None,
            mode: 0o600,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: 0,
        inplace: false,
        condition: TargetCondition::Absent,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    }]);

    let mut unrooted = FsOps::new();
    for request in [mkdir(target_bytes.clone()), put] {
        let response = unrooted.handle(&request);
        assert!(
            matches!(
                &response,
                Response::Err(message) if message.contains("before a destination root")
            ),
            "{response:?}"
        );
    }
    let errors = unrooted.apply(&[Op::Mkdir {
        path: target_bytes.clone(),
        mode: 0o755,
        condition: TargetCondition::Any,
    }]);
    assert_eq!(
        errors[0].as_ref().err().map(WireError::as_str),
        Some(UNROOTED_MUTATION)
    );
    assert!(!target.exists());

    let mut restricted = FsOps::test_restricted(&dir);
    let response = restricted.handle(&mkdir(target_bytes.clone()));
    assert!(
        matches!(&response, Response::Applied(errors) if errors == &vec![Ok(Applied::Done)]),
        "{response:?}"
    );
    assert!(target.is_dir());
    fs::remove_dir(&target).unwrap();

    let mut rooted = FsOps::new();
    rooted
        .install_destination(File::open(&dir).unwrap(), b"logical")
        .unwrap();
    let response = rooted.handle(&mkdir(b"logical/made".to_vec()));
    assert!(
        matches!(&response, Response::Applied(errors) if errors == &vec![Ok(Applied::Done)]),
        "{response:?}"
    );
    assert!(target.is_dir());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn put_small_stages_with_final_mode_and_truncates_reused_sidecar() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut rooted = FsOps::new();
    rooted
        .install_destination(File::open(dir.path()).unwrap(), b"logical")
        .unwrap();
    let copy_id: CopyId = [7; 16];
    // A sidecar left by an interrupted run must be truncated before the new
    // content is written, since the new content can be shorter.
    let sidecar = partial_path_with_name_max(Path::new("logical/file"), &copy_id, 255).unwrap();
    let stale = dir.path().join(sidecar.file_name().unwrap());
    fs::write(&stale, b"stale content that is longer").unwrap();
    fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
    let put = |path: &[u8], mode: u32, flags: u8| SmallPut {
        path: path.to_vec(),
        copy_id,
        data: b"new".to_vec(),
        hash: content_digest(b"new"),
        meta: Meta {
            inode_metadata: None,
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags,
        inplace: false,
        condition: TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    };
    let response = rooted.handle(&Request::PutSmallBatch(vec![
        put(b"logical/file", 0o640, flags::RECEIVER_MODE),
        put(b"logical/private", 0o640, 0),
    ]));
    assert!(
        matches!(&response, Response::Applied(errors) if errors == &vec![Ok(Applied::Done), Ok(Applied::Done)]),
        "{response:?}"
    );
    assert!(!stale.exists(), "stale sidecar must be published away");
    let file = dir.path().join("file");
    assert_eq!(fs::read(&file).unwrap(), b"new");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o7777, 0o640);
    // Without a requested mode the sidecar's private mode is published.
    let private = dir.path().join("private");
    assert_eq!(fs::read(&private).unwrap(), b"new");
    assert_eq!(fs::metadata(&private).unwrap().mode() & 0o7777, 0o600);
}

/// A file published over one with set-ID bits takes its mode, keeping the
/// setuid bit only with that file's owner and the setgid bit only with its
/// group, as the new file has them, whether the receiver looks the file up
/// or the sender's scan found its mode; where the receiver looks, the mode
/// is the one it finds, and where the filesystem does not show owners
/// faithfully both bits go.
#[test]
fn a_replacement_keeps_set_id_bits_only_with_the_owner_and_group_they_were_for() {
    let dir = crate::test_support::tempdir().unwrap();
    // The new file takes this process's group in a directory that has it.
    let own_group = unsafe { libc::getegid() };
    std::os::unix::fs::chown(dir.path(), None, Some(own_group)).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let mut rooted = FsOps::new();
    rooted
        .install_destination(File::open(dir.path()).unwrap(), b"logical")
        .unwrap();
    let other_group = {
        let mut groups = vec![0 as libc::gid_t; 256];
        let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        groups
            .into_iter()
            .take(count.max(0) as usize)
            .find(|group| *group != own_group)
    };
    let put = |name: &str, scanned| SmallPut {
        path: format!("logical/{name}").into_bytes(),
        copy_id: [9; 16],
        data: b"new".to_vec(),
        hash: content_digest(b"new"),
        meta: Meta {
            inode_metadata: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: flags::RECEIVER_MODE,
        inplace: false,
        condition: TargetCondition::Any,
        replaces: false,
        scanned,
        clone_of: None,
        expected_hash: None,
    };
    let existing = |name: &str, mode: u32, group: Option<u32>| {
        let path = dir.path().join(name);
        fs::write(&path, b"old").unwrap();
        std::os::unix::fs::chown(&path, None, group).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, mode);
    };
    let mode = |name: &str| fs::metadata(dir.path().join(name)).unwrap().mode() & 0o7777;
    let publish = |rooted: &mut FsOps, puts: Vec<SmallPut>| {
        let count = puts.len();
        let response = rooted.handle(&Request::PutSmallBatch(puts));
        assert!(
            matches!(&response, Response::Applied(errors) if errors == &vec![Ok(Applied::Done); count]),
            "{response:?}"
        );
    };
    let looked_up = ScannedDestination::Unknown;
    let scanned = ScannedDestination::File(0o6755);

    let mut cases = vec![
        ("ours-looked-up", 0o6755, None, looked_up, 0o6755),
        ("ours-scanned", 0o6755, None, scanned, 0o6755),
        // The scan saw set-ID bits the file no longer has.
        ("cleared-since-scanned", 0o755, None, scanned, 0o755),
        // Or execute bits: the file takes the mode it has when looked at.
        ("unexecutable-since-scanned", 0o6644, None, scanned, 0o6644),
    ];
    if let Some(group) = other_group {
        // On Linux a new file takes this process's group, not that of its
        // directory, unless the directory is setgid; on macOS the
        // directory's.
        let theirs = dir.path().join("their-directory");
        fs::create_dir(&theirs).unwrap();
        std::os::unix::fs::chown(&theirs, None, Some(group)).unwrap();
        fs::set_permissions(&theirs, fs::Permissions::from_mode(0o755)).unwrap();
        let in_their_directory = if cfg!(target_os = "linux") {
            0o6755
        } else {
            0o4755
        };
        cases.extend([
            ("theirs-looked-up", 0o6755, Some(group), looked_up, 0o4755),
            ("theirs-scanned", 0o6755, Some(group), scanned, 0o4755),
            (
                "their-directory/ours",
                0o6755,
                Some(own_group),
                looked_up,
                in_their_directory,
            ),
        ]);
    }
    for (name, mode, group, _, _) in &cases {
        existing(name, *mode, *group);
    }
    publish(
        &mut rooted,
        cases
            .iter()
            .map(|(name, _, _, scanned, _)| put(name, *scanned))
            .collect(),
    );
    for (name, _, _, _, expected) in &cases {
        assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"new", "{name}");
        assert_eq!(mode(name), *expected, "{name}");
    }

    let _distrusted = crate::fsops::distrust_owners_for_test();
    existing("untrusted-looked-up", 0o6755, None);
    existing("untrusted-scanned", 0o6755, None);
    publish(
        &mut rooted,
        vec![
            put("untrusted-looked-up", looked_up),
            put("untrusted-scanned", scanned),
        ],
    );
    assert_eq!(mode("untrusted-looked-up"), 0o755);
    assert_eq!(mode("untrusted-scanned"), 0o755);
}

#[test]
fn staged_file_mode_withholds_bits_that_could_widen_access_before_publication() {
    let meta = |mode: u32| Meta {
        inode_metadata: None,
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    // Without group preservation the sidecar carries the final bits, so
    // publication needs no chmod.
    assert_eq!(staged_file_mode(&meta(0o644), flags::MODE), 0o644);
    // A mode the receiver has not chosen yet is no final mode.
    assert_eq!(
        staged_file_mode(&meta(0o640), flags::RECEIVER_MODE),
        PRIVATE_PARTIAL_MODE
    );
    // Special bits wait until the content is written.
    assert_eq!(staged_file_mode(&meta(0o4755), flags::MODE), 0o755);
    // Group preservation can change the group after creation, so group
    // bits must not be granted to the group the kernel assigns.
    assert_eq!(
        staged_file_mode(&meta(0o640), flags::MODE | flags::GROUP),
        PRIVATE_PARTIAL_MODE
    );
    // Without a requested mode the sidecar stays private.
    assert_eq!(staged_file_mode(&meta(0o640), 0), PRIVATE_PARTIAL_MODE);
    assert_eq!(
        staged_file_mode(&meta(0o640), flags::TIMES),
        PRIVATE_PARTIAL_MODE
    );
    // With an ACL the final group bits are the ACL mask, which may grant
    // the owning group more than the ACL does, so the sidecar stays private.
    let with_acl = Meta {
        inode_metadata: Some(Box::new(crate::inode_metadata::InodeMetadata {
            acls: Some(crate::inode_metadata::PosixAcls {
                access: Some(Vec::new()),
                default: None,
            }),
            ..Default::default()
        })),
        ..meta(0o660)
    };
    assert_eq!(
        staged_file_mode(&with_acl, flags::MODE),
        PRIVATE_PARTIAL_MODE
    );
    assert_eq!(staged_mode(0o660, flags::MODE, true), PRIVATE_PARTIAL_MODE);
    assert_eq!(staged_mode(0o660, flags::MODE, false), 0o660);
}

/// A Linux POSIX ACL as the kernel stores it: (tag, permissions, id) entries.
#[cfg(target_os = "linux")]
pub(super) fn posix_acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in entries {
        acl.extend(tag.to_le_bytes());
        acl.extend(permissions.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    acl
}

#[cfg(target_os = "linux")]
fn access_acl(file: &File) -> Option<Vec<u8>> {
    let path = CString::new(crate::sys::proc_fd_path(file)).unwrap();
    let mut value = vec![0u8; 4096];
    let count = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if count < 0 {
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENODATA)
        );
        return None;
    }
    value.truncate(count as usize);
    Some(value)
}

/// Set a POSIX ACL xattr on `path`, or say why the test is skipped when the
/// test filesystem has no POSIX ACLs.
#[cfg(target_os = "linux")]
pub(super) fn set_acl_or_skip(path: &Path, name: &std::ffi::CStr, acl: &[u8]) -> bool {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    if unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        )
    } == 0
    {
        return true;
    }
    let error = io::Error::last_os_error();
    assert_eq!(error.raw_os_error(), Some(libc::EOPNOTSUPP), "{error}");
    eprintln!("skipping: the test filesystem has no POSIX ACLs ({error})");
    false
}

/// What an ACL grants a named user once its mask applies.
#[cfg(target_os = "linux")]
fn granted_to_user(acl: &[u8], uid: u32) -> u16 {
    let entries = acl[4..].chunks_exact(8).map(|entry| {
        (
            u16::from_le_bytes([entry[0], entry[1]]),
            u16::from_le_bytes([entry[2], entry[3]]),
            u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
        )
    });
    let mask = entries
        .clone()
        .find(|(tag, _, _)| *tag == 0x10)
        .map_or(7, |(_, permissions, _)| permissions);
    entries
        .filter(|(tag, _, id)| *tag == 0x02 && *id == uid)
        .map(|(_, permissions, _)| permissions & mask)
        .sum()
}

#[cfg(target_os = "linux")]
#[test]
fn acls_are_set_before_the_mode_so_inherited_entries_stay_masked() {
    use std::os::unix::fs::DirBuilderExt;
    // A stage is created private, so the entries it inherits from the
    // destination directory's default ACL are masked. Setting its final mode
    // before the source's ACL widens that mask, and the inherited entries
    // grant access until the ACL replaces them. Files and directories go
    // through different metadata steps; both must set the ACL first, and
    // leave exactly the mode and ACL they did before.
    const INHERITED: u32 = 54_321;
    const SOURCE_USER: u32 = 54_322;
    const ANY: u32 = u32::MAX;
    let temporary = crate::test_support::tempdir().unwrap();
    let parent = temporary.path().join("parent");
    fs::create_dir(&parent).unwrap();
    let default = posix_acl(&[
        (0x01, 7, ANY),
        (0x02, 6, INHERITED),
        (0x04, 0, ANY),
        (0x10, 6, ANY),
        (0x20, 0, ANY),
    ]);
    if !set_acl_or_skip(&parent, c"system.posix_acl_default", &default) {
        return;
    }
    let source = |mode: u32| {
        posix_acl(&[
            (0x01, (mode >> 6) as u16 & 7, ANY),
            (0x02, 4, SOURCE_USER),
            (0x04, 4, ANY),
            (0x10, (mode >> 3) as u16 & 7, ANY),
            (0x20, mode as u16 & 7, ANY),
        ])
    };
    let mut exposed = Vec::new();
    for (name, directory, mode, has_acl) in [
        ("file", false, 0o640, true),
        ("setuid", false, 0o4750, true),
        ("plain", false, 0o640, false),
        ("directory", true, 0o750, true),
        ("plain-directory", true, 0o750, false),
    ] {
        let path = parent.join(name);
        let stage = if directory {
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            File::open(&path).unwrap()
        } else {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap()
        };
        let inherited = access_acl(&stage).expect("the stage inherits an ACL");
        assert_eq!(granted_to_user(&inherited, INHERITED), 0, "{name}");
        let meta = Meta {
            inode_metadata: Some(Box::new(crate::inode_metadata::InodeMetadata {
                acls: Some(crate::inode_metadata::PosixAcls {
                    access: has_acl.then(|| source(0o777)),
                    default: None,
                }),
                ..Default::default()
            })),
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        };
        let granted = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let observed = granted.clone();
        ACCESS_CHANGED.set(Some(Box::new(move |file: &File| {
            observed
                .borrow_mut()
                .push(access_acl(file).map_or(0, |acl| granted_to_user(&acl, INHERITED)));
        })));
        let current = stage.metadata().unwrap();
        let applied = if directory {
            set_meta_handle_known(&stage, &meta, flags::MODE, &current).map(drop)
        } else {
            set_meta_written_file_for_publication(&stage, &meta, flags::MODE, &current, None)
        };
        ACCESS_CHANGED.set(None);
        applied.unwrap();
        assert_eq!(stage.metadata().unwrap().mode() & 0o7777, mode, "{name}");
        assert_eq!(access_acl(&stage), has_acl.then(|| source(mode)), "{name}");
        let granted = granted.borrow();
        assert!(!granted.is_empty(), "{name}");
        if granted.iter().any(|&permissions| permissions != 0) {
            exposed.push(format!("{name}: {granted:?}"));
        }
    }
    assert!(
        exposed.is_empty(),
        "the inherited entry was granted permissions on the way: {exposed:?}"
    );
}

/// A file's ACL with the owner, mask and other entries of `mode`, a named
/// user granted `r--`, and the owning group `r--`.
#[cfg(target_os = "linux")]
fn acl_for_mode(mode: u32) -> Vec<u8> {
    posix_acl(&[
        (0x01, (mode >> 6) as u16 & 7, u32::MAX),
        (0x02, 4, 54_322),
        (0x04, 4, u32::MAX),
        (0x10, (mode >> 3) as u16 & 7, u32::MAX),
        (0x20, mode as u16 & 7, u32::MAX),
    ])
}

#[cfg(target_os = "linux")]
fn meta_with_access_acl(mode: u32, access: Option<Vec<u8>>) -> Meta {
    Meta {
        inode_metadata: Some(Box::new(crate::inode_metadata::InodeMetadata {
            acls: Some(crate::inode_metadata::PosixAcls {
                access,
                default: None,
            }),
            ..Default::default()
        })),
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn acl_and_xattr_writes_follow_held_file_and_directory_handles_after_rename() {
    use crate::inode_metadata::{capture, Selection};

    let tree = crate::test_support::tempdir().unwrap();
    let root = Root::open(tree.path()).unwrap();
    let source = tree.path().join("source");
    fs::write(&source, []).unwrap();
    #[cfg(target_os = "linux")]
    if !set_acl_or_skip(&source, c"system.posix_acl_access", &acl_for_mode(0o750)) {
        return;
    }
    #[cfg(target_os = "macos")]
    assert!(std::process::Command::new("/bin/chmod")
        .args(["+a", "user:nobody allow read"])
        .arg(&source)
        .status_guarded()
        .unwrap()
        .success());

    let read = |path: &Path| {
        let selection = Selection {
            acls: true,
            xattrs: true,
            ..Default::default()
        };
        let file = File::open(path).unwrap();
        let mode = file.metadata().unwrap().mode();
        capture(&file, mode, selection, Default::default())
            .unwrap()
            .unwrap()
    };
    let mut desired = read(&source);
    let attrs = desired.xattrs.as_mut().unwrap();
    attrs
        .values
        .push((b"user.org.syq.marker".to_vec(), b"held".to_vec()));
    attrs.values.sort();
    let meta = Meta {
        inode_metadata: Some(desired.clone()),
        mode: 0o750,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    for name in ["file", "directory"] {
        let path = tree.path().join(name);
        let moved = path.with_extension("moved");
        let relative = RelativePath::new(name.as_bytes()).unwrap();
        let create = || {
            if name == "file" {
                fs::write(&path, [])
            } else {
                fs::create_dir(&path)
            }
        };
        create().unwrap();
        let handle = if name == "file" {
            root.open_metadata(&relative)
        } else {
            root.open_directory_for_metadata(&relative)
        }
        .unwrap();
        let opened = handle.metadata().unwrap();
        fs::rename(&path, &moved).unwrap();
        create().unwrap();
        let replacement = read(&path);

        set_meta_handle_known(&handle, &meta, flags::MODE, &opened).unwrap();

        for (path, expected) in [(&moved, &desired), (&path, &replacement)] {
            let actual = read(path);
            assert_eq!(actual.acls, expected.acls, "{}", path.display());
            assert_eq!(actual.macos_acl, expected.macos_acl, "{}", path.display());
            assert_eq!(actual.xattrs, expected.xattrs, "{}", path.display());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_mode_is_set_where_setting_an_acl_leaves_it_alone() {
    // A FUSE daemon such as s3fs can keep an ACL apart from the mode, so
    // setting the source's ACL need not set the permission bits. The mode
    // must still end as requested, for a new stage and for an existing
    // file that had another mode.
    let temporary = crate::test_support::tempdir().unwrap();
    let probe = temporary.path().join("probe");
    fs::write(&probe, b"").unwrap();
    if !set_acl_or_skip(&probe, c"system.posix_acl_access", &acl_for_mode(0o640)) {
        return;
    }
    let mut wrong = Vec::new();
    for (name, created) in [("new stage", 0o600), ("existing file", 0o644)] {
        let path = temporary.path().join(name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(created)
            .open(&path)
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(created)).unwrap();
        let meta = meta_with_access_acl(0o640, Some(acl_for_mode(0o777)));
        let current = file.metadata().unwrap();
        crate::inode_metadata::ACL_KEEPS_MODE.set(true);
        let applied = if name == "new stage" {
            set_meta_written_file_for_publication(&file, &meta, flags::MODE, &current, None)
        } else {
            set_meta_file(&file, &meta, flags::MODE)
        };
        crate::inode_metadata::ACL_KEEPS_MODE.set(false);
        applied.unwrap();
        let mode = file.metadata().unwrap().mode() & 0o7777;
        if mode != 0o640 || access_acl(&file) != Some(acl_for_mode(0o640)) {
            wrong.push(format!("{name}: {mode:o}"));
        }
    }
    assert!(wrong.is_empty(), "the requested 640 was not set: {wrong:?}");
}

/// The attributes of a file count only if it is still the one that was scanned,
/// and has not changed since: a copy could keep those of another otherwise.
#[test]
fn attributes_of_a_file_that_changed_since_the_scan_are_refused() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = |name: &str| temporary.path().join(name);
    let (file, other, link) = (path("file"), path("other"), path("link"));
    let (mut source, selections, _control) = registered_source_worker(&[temporary.path()]);
    source.inode_preservation = crate::inode_metadata::Selection {
        xattrs: true,
        ..Default::default()
    };
    let capture =
        |entry: Entry| source.capture_scan_metadata(b"", Some(&selections[0]), false, &mut [entry]);
    // Change times come from a clock that ticks: go on until one has changed.
    let changed_mode = {
        let file = file.clone();
        move || {
            let time = || fs::metadata(&file).map(|now| (now.ctime(), now.ctime_nsec()));
            let before = time().unwrap();
            while time().unwrap() == before {
                fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    };
    let rename = |from: &Path| {
        let (from, to) = (from.to_path_buf(), file.clone());
        move || fs::rename(from, to).unwrap()
    };
    type Change = Box<dyn FnOnce()>;
    let changes: [(&str, bool, Change); 4] = [
        ("replaced", false, Box::new(rename(&other))),
        ("replaced by a link", false, Box::new(rename(&link))),
        ("changed", false, Box::new(changed_mode.clone())),
        ("changed after the reading", true, Box::new(changed_mode)),
    ];
    for (what, late, change) in changes {
        let _ = fs::remove_file(&file);
        fs::write(&file, b"contents").unwrap();
        fs::write(&other, b"contents").unwrap();
        let _ = fs::remove_file(&link);
        symlink("other", &link).unwrap();
        let entry = lstat_entry(b"file".to_vec(), &file).unwrap();
        capture(entry.clone()).unwrap();
        if late {
            entry::AFTER_READING.set(Some(change));
        } else {
            change();
        }
        let error = format!("{:#}", capture(entry).unwrap_err());
        assert!(
            error.contains("changed before or while reading inode metadata"),
            "{what}: {error}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn acl_preservation_reads_a_files_access_acl_once() {
    // Under -A every file's access ACL is compared before it is changed.
    // One read serves both the comparison and the decision to remove one.
    let temporary = crate::test_support::tempdir().unwrap();
    let probe = temporary.path().join("probe");
    fs::write(&probe, b"").unwrap();
    if !set_acl_or_skip(&probe, c"system.posix_acl_access", &acl_for_mode(0o640)) {
        return;
    }
    let mut reads = Vec::new();
    for (name, has, wanted) in [
        ("neither has an ACL", false, false),
        ("the source's ACL is added", false, true),
        ("the file's ACL is removed", true, false),
        ("the ACL is replaced", true, true),
    ] {
        let path = temporary.path().join(name);
        fs::write(&path, b"contents").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        if has {
            assert!(set_acl_or_skip(
                &path,
                c"system.posix_acl_access",
                &posix_acl(&[
                    (0x01, 6, u32::MAX),
                    (0x02, 6, 54_321),
                    (0x04, 0, u32::MAX),
                    (0x10, 6, u32::MAX),
                    (0x20, 0, u32::MAX),
                ])
            ));
        }
        let file = File::open(&path).unwrap();
        let meta = meta_with_access_acl(0o640, wanted.then(|| acl_for_mode(0o777)));
        crate::inode_metadata::ACCESS_ACL_READS.set(0);
        set_meta_file(&file, &meta, flags::MODE).unwrap();
        let count = crate::inode_metadata::ACCESS_ACL_READS.get();
        assert_eq!(
            access_acl(&file),
            wanted.then(|| acl_for_mode(0o640)),
            "{name}"
        );
        assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o640, "{name}");
        if count != 1 {
            reads.push(format!("{name}: {count}"));
        }
    }
    assert!(reads.is_empty(), "access ACL reads per file: {reads:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn removing_an_acl_never_widens_the_file_on_the_way() {
    // An existing file has an ACL the source lacks, with a mask (rw-) wider
    // than its owning group's entry (---) and than the requested group bits
    // (r--). Removing the ACL makes its mask the group bits until a chmod,
    // so the mode is narrowed first: nobody gets more than the file granted
    // before or grants after.
    const NAMED: u32 = 54_321;
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("file");
    fs::write(&path, b"contents").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let acl = posix_acl(&[
        (0x01, 6, u32::MAX),
        (0x02, 6, NAMED),
        (0x04, 0, u32::MAX),
        (0x10, 6, u32::MAX),
        (0x20, 0, u32::MAX),
    ]);
    if !set_acl_or_skip(&path, c"system.posix_acl_access", &acl) {
        return;
    }
    let file = File::open(&path).unwrap();
    // The owning group's grant: its entry under the mask, or the group bits.
    let group_grant = |file: &File| match access_acl(file) {
        Some(acl) => {
            let entry = |tag: u16| {
                acl[4..]
                    .chunks_exact(8)
                    .find(|entry| u16::from_le_bytes([entry[0], entry[1]]) == tag)
                    .map(|entry| u16::from_le_bytes([entry[2], entry[3]]))
            };
            entry(0x04).unwrap() & entry(0x10).unwrap_or(7)
        }
        None => (file.metadata().unwrap().mode() >> 3) as u16 & 7,
    };
    let granted = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let observed = granted.clone();
    ACCESS_CHANGED.set(Some(Box::new(move |file: &File| {
        let named = access_acl(file).map_or(0, |acl| granted_to_user(&acl, NAMED));
        observed.borrow_mut().push((named, group_grant(file)));
    })));
    let applied = set_meta_file(&file, &meta_with_access_acl(0o640, None), flags::MODE);
    ACCESS_CHANGED.set(None);
    applied.unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o640);
    assert_eq!(access_acl(&file), None);
    let granted = granted.borrow();
    assert!(!granted.is_empty());
    // Before: the named user rw-, the group nothing. After: the group r--.
    assert!(
        granted
            .iter()
            .all(|&(named, group)| named & !6 == 0 && group & !4 == 0),
        "(named user, owning group) grants on the way: {granted:?}"
    );
}

#[test]
fn small_copy_leaf_accepts_root_and_relative_prefixes_without_nested_paths() {
    for (prefix, path) in [
        (&b"/"[..], &b"/file"[..]),
        (b"/directory/", b"/directory/file"),
        (b".", b"./file"),
        (b"directory", b"directory/file"),
        (b"", b"file"),
    ] {
        assert_eq!(small_copy_leaf(prefix, path).unwrap(), b"file");
    }
    for (prefix, path) in [
        (&b"/"[..], &b"/nested/file"[..]),
        (b"/", b"//file"),
        (b"/", b"/.."),
        (b"/", b"/"),
        (b".", b"../file"),
        (b"directory", b"directory-other/file"),
        (b"directory", b"directory/nested/file"),
    ] {
        assert!(
            small_copy_leaf(prefix, path).is_err(),
            "{prefix:?}: {path:?}"
        );
    }
}

fn complete_small_copy(
    operations: &mut FsOps,
    (offer, contents): (SmallCopyRequest, Vec<Vec<u8>>),
) -> Response {
    match operations.handle(&Request::PrepareSmallFiles(offer)) {
        Response::SmallFilesPrepared { needed, .. } => {
            let payloads = contents
                .into_iter()
                .enumerate()
                .filter(|(i, _)| needed[*i])
                .map(|(i, data)| SmallCopyPayload {
                    index: i as u32,
                    hash: content_digest(&data),
                    data,
                })
                .collect();
            operations.handle(&Request::CopySmallFiles(payloads))
        }
        response => response,
    }
}

#[test]
fn small_copy_staging_failure_keeps_all_partials_for_retry() {
    const CHILD_ENV: &str = "SYQ_TEST_SMALL_COPY_STAGING_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fsops::tests::small_copy_staging_failure_keeps_all_partials_for_retry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "/two")
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "staging test child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let dir = crate::test_support::tempdir().unwrap();
    // macOS temp paths can traverse /var, a symlink to /private/var.
    // Exercise staging failure with a path the refusal policy accepts.
    let canonical = dir.path().canonicalize().unwrap();
    let prefix = canonical.as_os_str().as_bytes().to_vec();
    let request = SmallCopyRequest {
        reuse_block_size: Some(4 << 20),
        if_exists: crate::cli::IfExists::Update,
        matching_flags: flags::TIMES,
        hash_policy: Default::default(),
        copy_if: None,
        directory: prefix.clone(),
        create_directory: None,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        request_prefix: prefix.clone(),
        identity: SmallCopyIdentity {
            copy_id: [7; 16],
            dst_leaf: None,
        },
        flags: flags::TIMES,
        files: ["one", "two"]
            .into_iter()
            .map(|name| SmallCopyFile {
                expression_source: None,
                path: join(&prefix, name.as_bytes()),
                size: name.len() as u64,
                meta: Meta {
                    inode_metadata: None,
                    mode: 0o600,
                    uid: 0,
                    gid: 0,
                    mtime: 1_700_000_000,
                    mtime_nsec: 0,
                },
            })
            .collect(),
        payloads: Vec::new(),
    };
    // The child alone injects failure after the second sidecar is
    // complete. Timestamp rejection differs between Linux and macOS.
    let response = complete_small_copy(
        &mut FsOps::new(),
        (request.clone(), vec![b"one".to_vec(), b"two".to_vec()]),
    );
    assert!(
        matches!(
            response,
            Response::SmallFilesCopied(SmallCopyResponse {
                outcome: SmallCopyOutcome::StagingFailed(_),
                ..
            })
        ),
        "{response:?}"
    );
    let mut contents: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(is_partial_name(&entry.file_name()));
            fs::read(entry.path()).unwrap()
        })
        .collect();
    contents.sort();
    assert_eq!(contents, vec![b"one".to_vec(), b"two".to_vec()]);
    assert!(!dir.path().join("one").exists());
    assert!(!dir.path().join("two").exists());

    // A fresh control session can finish the same copy with the partials
    // present, without publishing duplicates or leaving temporary files.
    std::env::remove_var("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME");
    let response = complete_small_copy(
        &mut FsOps::new(),
        (request, vec![b"one".to_vec(), b"two".to_vec()]),
    );
    match response {
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::Published(results),
            ..
        }) => assert_eq!(
            results,
            vec![
                SmallCopyFileResult {
                    disposition: SmallCopyDisposition::Copied,
                    error: None,
                    repair: None,
                };
                2
            ]
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(dir.path().join("one")).unwrap(), b"one");
    assert_eq!(fs::read(dir.path().join("two")).unwrap(), b"two");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

/// The bounded copy stages regular files and leaves the session anchored;
/// a non-file target declines without mutations. The receiver enforces
/// bounds and leaf names, independently of coordinator eligibility.
#[test]
fn small_copy_publishes_regular_files_and_declines_other_types() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let prefix = dir.as_os_str().as_bytes().to_vec();
    let file = |name: &str, data: &[u8]| {
        (
            SmallCopyFile {
                expression_source: None,
                path: join(&prefix, name.as_bytes()),
                size: data.len() as u64,
                meta: Meta {
                    inode_metadata: None,
                    mode: 0o640,
                    uid: 0,
                    gid: 0,
                    mtime: 1_700_000_000,
                    mtime_nsec: 0,
                },
            },
            data.to_vec(),
        )
    };
    let request = |directory: PathBytes, files: Vec<(SmallCopyFile, Vec<u8>)>| {
        let (files, contents) = files.into_iter().unzip();
        (
            SmallCopyRequest {
                reuse_block_size: Some(4 << 20),
                if_exists: crate::cli::IfExists::Update,
                matching_flags: flags::TIMES,
                hash_policy: Default::default(),
                copy_if: None,
                directory,
                create_directory: None,
                symlink_policy: OperatorSymlinkPolicy::Refuse,
                request_prefix: prefix.clone(),
                identity: SmallCopyIdentity {
                    copy_id: [7; 16],
                    dst_leaf: None,
                },
                flags: flags::MODE | flags::TIMES,
                files,
                payloads: Vec::new(),
            },
            contents,
        )
    };
    let message = |response: &Response| match response {
        Response::Err(message) => message.clone(),
        Response::EndpointError(error) => error.message.clone(),
        other => panic!("{other:?}"),
    };

    let mut operations = FsOps::new();
    let response = complete_small_copy(
        &mut operations,
        request(
            prefix.clone(),
            vec![file("one", b"first"), file("two", b"")],
        ),
    );
    match response {
        Response::SmallFilesCopied(SmallCopyResponse {
            anchor,
            created: false,
            outcome: SmallCopyOutcome::Published(results),
        }) => {
            assert_eq!(
                results,
                vec![
                    SmallCopyFileResult {
                        disposition: SmallCopyDisposition::Copied,
                        error: None,
                        repair: None,
                    };
                    2
                ]
            );
            assert_eq!(anchor.ino, fs::metadata(&dir).unwrap().ino());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(dir.join("one")).unwrap(), b"first");
    assert_eq!(fs::read(dir.join("two")).unwrap(), b"");
    let metadata = fs::metadata(dir.join("one")).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o640);
    assert_eq!(metadata.mtime(), 1_700_000_000);
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != "one" && name != "two")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    assert!(operations.destination_root.is_some());
    let again = complete_small_copy(
        &mut operations,
        request(prefix.clone(), vec![file("three", b"x")]),
    );
    assert!(
        message(&again).contains("fresh control session"),
        "{again:?}"
    );
    assert!(!dir.join("three").exists());

    fs::create_dir(dir.join("directory")).unwrap();
    let mut declined = FsOps::new();
    let response = complete_small_copy(
        &mut declined,
        request(
            prefix.clone(),
            vec![file("three", b"x"), file("directory", b"replaced")],
        ),
    );
    assert!(
        matches!(
            &response,
            Response::SmallFilesCopied(SmallCopyResponse {
                outcome: SmallCopyOutcome::UnsupportedTarget,
                ..
            })
        ),
        "{response:?}"
    );
    assert!(!dir.join("three").exists());
    assert_eq!(fs::read(dir.join("one")).unwrap(), b"first");
    assert!(declined.destination_root.is_none() && declined.operator_selection.is_none());
    let canonical = declined.handle(&Request::Canonicalize {
        path: prefix.clone(),
    });
    assert!(matches!(canonical, Response::Path(_)), "{canonical:?}");

    let mut nested = file("x", b"x");
    nested.0.path = join(&prefix, b"sub/deep");
    let response = complete_small_copy(&mut FsOps::new(), request(prefix.clone(), vec![nested]));
    assert!(
        message(&response).contains("one entry beneath"),
        "{response:?}"
    );
    let response = complete_small_copy(
        &mut FsOps::new(),
        request(prefix.clone(), vec![file("dup", b"a"), file("dup", b"b")]),
    );
    assert!(message(&response).contains("twice"), "{response:?}");
    let response = complete_small_copy(&mut FsOps::new(), request(prefix.clone(), Vec::new()));
    assert!(message(&response).contains("limit"), "{response:?}");
    let response = complete_small_copy(
        &mut FsOps::new(),
        request(join(&prefix, b"absent"), vec![file("x", b"x")]),
    );
    assert!(!message(&response).is_empty());
    assert!(!dir.join("absent").exists() && !dir.join("x").exists());
    fs::remove_dir_all(&dir).unwrap();
}

fn offered_small_copy(prefix: &[u8], names: &[&[u8]]) -> SmallCopyRequest {
    SmallCopyRequest {
        reuse_block_size: Some(4 << 20),
        if_exists: crate::cli::IfExists::Update,
        matching_flags: flags::TIMES,
        hash_policy: crate::hashing::HashPolicy {
            transfer_integrity: true,
            ..Default::default()
        },
        copy_if: None,
        directory: prefix.to_vec(),
        create_directory: None,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        request_prefix: prefix.to_vec(),
        identity: SmallCopyIdentity {
            copy_id: [11; 16],
            dst_leaf: None,
        },
        flags: 0,
        files: names
            .iter()
            .map(|name| SmallCopyFile {
                path: join(prefix, name),
                size: 3,
                expression_source: None,
                meta: Meta {
                    inode_metadata: None,
                    mode: 0o600,
                    uid: 0,
                    gid: 0,
                    mtime: 1_700_000_000,
                    mtime_nsec: 0,
                },
            })
            .collect(),
        payloads: Vec::new(),
    }
}

#[test]
fn contents_offered_with_small_files_are_published_at_once() {
    let temporary = crate::test_support::tempdir().unwrap();
    let names: [&[u8]; 3] = [b"new", b"kept", b"old"];
    let mut offer = offered_small_copy(temporary.path().as_os_str().as_bytes(), &names);
    offer.flags = flags::TIMES;
    for (name, age) in [("kept", 0), ("old", 60)] {
        let path = temporary.path().join(name);
        fs::write(&path, b"***").unwrap();
        let time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000 - age);
        File::open(&path).unwrap().set_modified(time).unwrap();
    }
    let contents = [b"one", b"two", b"six"];
    offer.payloads = contents
        .iter()
        .enumerate()
        .map(|(index, data)| SmallCopyPayload {
            index: index as u32,
            data: data.to_vec(),
            hash: content_digest(*data),
        })
        .collect();

    // Contents damaged on the way reach no file, and the sender hears that
    // this session can go no further.
    let mut damaged = offer.clone();
    damaged.payloads[2].data = b"sex".to_vec();
    let response = FsOps::new().handle(&Request::PrepareSmallFiles(damaged));
    assert!(
        matches!(
            response,
            Response::SmallFilesCopied(SmallCopyResponse {
                outcome: SmallCopyOutcome::StagingFailed(_),
                ..
            })
        ),
        "{response:?}"
    );
    assert!(!temporary.path().join("new").exists());
    assert_eq!(fs::read(temporary.path().join("old")).unwrap(), b"***");

    // The file that passes the quick check keeps its contents.
    let response = FsOps::new().handle(&Request::PrepareSmallFiles(offer));
    let Response::SmallFilesCopied(SmallCopyResponse {
        outcome: SmallCopyOutcome::Published(results),
        ..
    }) = &response
    else {
        panic!("{response:?}");
    };
    assert_eq!(
        results
            .iter()
            .map(|result| (result.disposition, result.error.is_none()))
            .collect::<Vec<_>>(),
        [
            (SmallCopyDisposition::Copied, true),
            (SmallCopyDisposition::QuickChecked, true),
            (SmallCopyDisposition::Copied, true),
        ]
    );
    for (name, expected) in [("new", b"one"), ("kept", b"***"), ("old", b"six")] {
        assert_eq!(fs::read(temporary.path().join(name)).unwrap(), expected);
    }
}

#[test]
fn an_offer_creates_its_missing_directory() {
    let temporary = crate::test_support::tempdir().unwrap();
    let directory = temporary.path().join("new/inner");
    let prefix = directory.as_os_str().as_bytes();
    let payload = SmallCopyPayload {
        index: 0,
        data: b"one".to_vec(),
        hash: content_digest(b"one"),
    };
    let mut offer = offered_small_copy(prefix, &[b"file"]);

    // Without a mode the offer fails, and the session can go on.
    let mut operations = FsOps::new();
    let response = operations.handle(&Request::PrepareSmallFiles(offer.clone()));
    assert!(
        matches!(response, Response::EndpointError(_)),
        "{response:?}"
    );
    assert!(operations.operator_selection.is_none() && operations.destination_root.is_none());
    assert!(!temporary.path().join("new").exists());

    // Offered alone, then with its contents to a directory that is there.
    offer.create_directory = Some(0o750);
    let response = operations.handle(&Request::PrepareSmallFiles(offer.clone()));
    assert!(
        matches!(&response, Response::SmallFilesPrepared { needed, created: true, .. } if needed == &[true]),
        "{response:?}"
    );
    assert!(directory.is_dir() && fs::read_dir(&directory).unwrap().next().is_none());
    let response = operations.handle(&Request::CopySmallFiles(vec![payload.clone()]));
    let published = |response: &Response, new: bool| {
        matches!(response, Response::SmallFilesCopied(SmallCopyResponse {
            created,
            outcome: SmallCopyOutcome::Published(results),
            ..
        }) if *created == new && results[0].error.is_none())
    };
    assert!(published(&response, true), "{response:?}");
    assert_eq!(fs::read(directory.join("file")).unwrap(), b"one");
    offer.payloads = vec![payload];
    let response = FsOps::new().handle(&Request::PrepareSmallFiles(offer.clone()));
    assert!(published(&response, false), "{response:?}");

    fs::remove_dir_all(temporary.path().join("new")).unwrap();
    let response = FsOps::new().handle(&Request::PrepareSmallFiles(offer.clone()));
    assert!(published(&response, true), "{response:?}");
    assert_eq!(fs::read(directory.join("file")).unwrap(), b"one");
    let mode = fs::metadata(&directory).unwrap().mode() & 0o7777;
    assert_eq!(mode & !0o750, 0, "{mode:o}");

    // A failure once the directory is there says that it is, which one from
    // before does not.
    for exists in [false, true] {
        let place = temporary.path().join(format!("condition-{exists}"));
        if exists {
            fs::create_dir(&place).unwrap();
        }
        let mut offer = offered_small_copy(place.as_os_str().as_bytes(), &[b"file"]);
        offer.create_directory = Some(0o777);
        offer.copy_if = Some(("dst.exists or (1 / 0 = 0)".into(), 0));
        let response = FsOps::new().handle(&Request::PrepareSmallFiles(offer));
        let says_created = matches!(
            &response,
            Response::SmallFilesCopied(SmallCopyResponse {
                created: true,
                outcome: SmallCopyOutcome::StagingFailed(_),
                ..
            })
        );
        assert_eq!(says_created, !exists, "{response:?}");
        assert!(says_created || matches!(response, Response::EndpointError(_)));
        assert!(place.is_dir());
    }

    // One that cannot be created leaves the session as it was.
    let file = join(prefix, b"file");
    let mut offer = offered_small_copy(&join(&file, b"below"), &[b"file"]);
    offer.create_directory = Some(0o777);
    let mut operations = FsOps::new();
    let response = operations.handle(&Request::PrepareSmallFiles(offer));
    assert!(
        matches!(response, Response::EndpointError(_)),
        "{response:?}"
    );
    assert!(operations.operator_selection.is_none() && operations.destination_root.is_none());
}

#[test]
fn control_copy_creates_its_stage_exclusively() {
    let temporary = crate::test_support::tempdir().unwrap();
    let offer = offered_small_copy(temporary.path().as_os_str().as_bytes(), &[b"file"]);
    let path = temporary.path().join("file");
    let sidecar = partial_path(&path, &offer.identity.copy_id).unwrap();
    let stale = File::create(&sidecar).unwrap();
    stale
        .set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    let response = complete_small_copy(&mut FsOps::new(), (offer, vec![b"new".to_vec()]));
    assert!(
        matches!(response, Response::SmallFilesCopied(SmallCopyResponse {
        outcome: SmallCopyOutcome::Published(ref results), ..
    }) if results.len() == 1 && results[0].error.is_none()),
        "{response:?}"
    );
    assert_eq!(fs::read(path).unwrap(), b"new");
    assert_eq!(stale.metadata().unwrap().len(), 0);
}

/// An unchanged file whose metadata the receiver cannot change in place,
/// here because it has another name, is replaced from its payload within
/// the small-file copy: the shortcut asks for that payload rather than
/// declining the batch, and the other name keeps the old file.
#[test]
fn small_copy_replaces_an_unchanged_file_it_cannot_change_in_place() {
    let dir = crate::test_support::tempdir().unwrap();
    let prefix = dir.path().as_os_str().as_bytes();
    let existing = dir.path().join("existing");
    fs::write(&existing, b"old").unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();
    fs::File::options()
        .write(true)
        .open(&existing)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
        .unwrap();
    let outside = crate::test_support::tempdir().unwrap();
    fs::hard_link(&existing, outside.path().join("alias")).unwrap();
    let before = fs::metadata(&existing).unwrap().ino();
    let mut offer = offered_small_copy(prefix, &[b"existing"]);
    offer.flags = flags::MODE | flags::TIMES;
    let mut operations = FsOps::new();
    let response = complete_small_copy(&mut operations, (offer, vec![b"old".to_vec()]));
    match &response {
        Response::SmallFilesCopied(SmallCopyResponse {
            outcome: SmallCopyOutcome::Published(results),
            ..
        }) => assert!(
            results.iter().all(|result| result.error.is_none()),
            "{response:?}"
        ),
        _ => panic!("{response:?}"),
    }
    let after = fs::metadata(&existing).unwrap();
    assert_ne!(after.ino(), before);
    assert_eq!(after.mode() & 0o7777, 0o600);
    assert_eq!(fs::read(&existing).unwrap(), b"old");
    let alias = fs::metadata(outside.path().join("alias")).unwrap();
    assert_eq!((alias.ino(), alias.mode() & 0o7777), (before, 0o644));
}

#[test]
fn small_copy_declines_multiblock_reuse_before_preparing_any_output() {
    let dir = crate::test_support::tempdir().unwrap();
    let prefix = dir.path().as_os_str().as_bytes();
    fs::write(dir.path().join("existing"), b"old").unwrap();
    let mut offer = offered_small_copy(prefix, &[b"new", b"existing"]);
    offer.reuse_block_size = Some(64 << 10);
    for file in &mut offer.files {
        file.size = 200 << 10;
    }
    let mut operations = FsOps::new();
    let response = operations.handle(&Request::PrepareSmallFiles(offer.clone()));
    assert!(
        matches!(
            response,
            Response::SmallFilesCopied(SmallCopyResponse {
                outcome: SmallCopyOutcome::NeedsBlockReuse,
                ..
            })
        ),
        "{response:?}"
    );
    assert!(operations.destination_root.is_none());
    assert!(operations.operator_selection.is_none());
    assert!(operations.prepared_small_copy.is_none());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert_eq!(fs::read(dir.path().join("existing")).unwrap(), b"old");

    // Declining leaves the same control session usable, and whole-file
    // replacement can still request the payloads for the entire offer.
    offer.reuse_block_size = None;
    let response = operations.handle(&Request::PrepareSmallFiles(offer));
    assert!(
        matches!(response, Response::SmallFilesPrepared { ref needed, .. } if needed == &[true, true]),
        "{response:?}"
    );
}

#[test]
fn small_copy_rejects_invalid_payloads_before_writing_and_consumes_the_offer() {
    let t = crate::test_support::tempdir().unwrap();
    let prefix = t.path().as_os_str().as_bytes();
    let offer = offered_small_copy(prefix, &[b"one", b"two"]);
    let payload = |index, data: &[u8]| SmallCopyPayload {
        index,
        data: data.to_vec(),
        hash: content_digest(data),
    };
    let mut corrupt = payload(1, b"two");
    corrupt.hash = content_digest(b"bad");
    for invalid in [
        vec![payload(0, b"one")],
        vec![payload(0, b"one"), payload(0, b"one")],
        vec![payload(0, b"one"), payload(2, b"two")],
        vec![payload(0, b"one"), payload(1, b"short")],
        vec![payload(0, b"one"), corrupt],
    ] {
        let mut operations = FsOps::new();
        assert!(
            matches!(operations.handle(&Request::PrepareSmallFiles(offer.clone())),
            Response::SmallFilesPrepared { needed, .. } if needed == [true, true])
        );
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
        let response = operations.handle(&Request::CopySmallFiles(invalid));
        assert!(
            matches!(response, Response::EndpointError(_) | Response::Err(_)),
            "{response:?}"
        );
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
        let response = operations.handle(&Request::CopySmallFiles(vec![
            payload(0, b"one"),
            payload(1, b"two"),
        ]));
        assert!(
            matches!(response, Response::EndpointError(_) | Response::Err(_)),
            "{response:?}"
        );
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
    }
}

#[test]
fn small_copy_keeps_the_prepared_directory_when_its_name_is_replaced() {
    let t = crate::test_support::tempdir().unwrap();
    let selected = t.path().join("selected");
    let moved = t.path().join("moved");
    fs::create_dir(&selected).unwrap();
    let mut operations = FsOps::new();
    let offer = offered_small_copy(selected.as_os_str().as_bytes(), &[b"one"]);
    assert!(matches!(
        operations.handle(&Request::PrepareSmallFiles(offer)),
        Response::SmallFilesPrepared { .. }
    ));
    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&selected).unwrap();
    let response = operations.handle(&Request::CopySmallFiles(vec![SmallCopyPayload {
        index: 0,
        data: b"one".to_vec(),
        hash: content_digest(b"one"),
    }]));
    assert!(
        matches!(response, Response::SmallFilesCopied(SmallCopyResponse {
        outcome: SmallCopyOutcome::Published(results), ..
    }) if results.iter().all(|result| result.error.is_none()))
    );
    assert_eq!(fs::read(moved.join("one")).unwrap(), b"one");
    assert!(!selected.join("one").exists());
    assert!(operations.prepared_small_copy.is_none());
}

#[test]
fn destination_observation_uses_the_adopted_root_not_its_old_name() {
    let dir = test_dir();
    let selected = dir.join("selected");
    fs::create_dir_all(&selected).unwrap();
    fs::write(selected.join("marker"), b"original").unwrap();
    let root = Arc::new(Root::from_directory(File::open(&selected).unwrap()).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(root);
    operations.destination_prefix = Some(b"logical".to_vec());

    fs::rename(&selected, dir.join("moved")).unwrap();
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("marker"), b"replacement").unwrap();

    let stats = operations.stat_many(&[b"marker".to_vec()], false);
    assert_eq!(stats[0].as_ref().unwrap().size, 8);
    let Response::FileHash { size, hash } = operations.file_hash(b"marker", None).unwrap() else {
        panic!("unexpected hash response");
    };
    assert_eq!(size, 8);
    assert_eq!(hash, content_digest(b"original"));

    assert!(operations.file_hash(b"../outside", None).is_err());
    assert!(operations.stat_many(&[b"../outside".to_vec()], false)[0].is_none());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn unmatched_basis_creates_private_empty_stage_without_copying_old_bytes() {
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("basis");
    fs::write(&path, b"old contents").unwrap();
    let copy_id = [42; 16];
    let mut operations = destination_ops(directory.path());
    operations
        .hash_and_hold(
            b"basis",
            &copy_id,
            MIN_HASH_BLOCK_BYTES,
            12,
            TargetCondition::Any,
        )
        .unwrap();
    operations
        .seed_basis(
            PartialTarget {
                path: b"basis",
                id: &copy_id,
            },
            12,
            MIN_HASH_BLOCK_BYTES,
            Some(&[] as &[(u64, u64)]),
            0,
        )
        .unwrap();
    let partial = partial_path(&path, &copy_id).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"old contents");
    assert_eq!(fs::read(&partial).unwrap(), vec![0; 12]);
    assert_eq!(
        fs::metadata(&partial).unwrap().permissions().mode() & 0o777,
        PRIVATE_PARTIAL_MODE
    );
    assert!(operations.held_basis.is_none());
}

#[test]
fn destination_file_state_uses_the_adopted_root_and_refuses_symlink_parents() {
    let dir = test_dir();
    let selected = dir.join("selected");
    let moved = dir.join("moved");
    let outside = dir.join("outside");
    fs::create_dir_all(&selected).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(selected.join("basis"), b"held").unwrap();
    fs::write(selected.join("inplace"), b"original").unwrap();
    let root = Arc::new(Root::from_directory(File::open(&selected).unwrap()).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(root);
    operations.destination_prefix = Some(path_bytes(&selected));

    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("basis"), b"replacement").unwrap();
    fs::write(selected.join("inplace"), b"replacement").unwrap();

    let copy_id = [31; 16];
    // A sidecar at the name an in-place file's stage uses. An existing file
    // is never written in place, so the in-place preparation below replaces
    // it with a new stage in the adopted root.
    let stale_name = partial_path(&selected.join("inplace"), &copy_id).unwrap();
    let stale = moved.join(stale_name.file_name().unwrap());
    fs::write(&stale, b"stale").unwrap();
    let (hashes, held_len) = operations
        .hash_and_hold(
            b"basis",
            &copy_id,
            MIN_HASH_BLOCK_BYTES,
            4,
            TargetCondition::Any,
        )
        .unwrap();
    assert_eq!(hashes, vec![content_digest(b"held")]);
    assert_eq!(held_len, 4);
    operations
        .seed_basis(
            PartialTarget {
                path: b"basis",
                id: &copy_id,
            },
            4,
            MIN_HASH_BLOCK_BYTES,
            None,
            0,
        )
        .unwrap();
    let basis_name = partial_path(&selected.join("basis"), &copy_id).unwrap();
    let basis_partial = moved.join(basis_name.file_name().unwrap());
    assert_eq!(fs::read(&basis_partial).unwrap(), b"held");
    assert_eq!(
        operations
            .hash_blocks(
                HashTarget {
                    path: b"basis",
                    source: None,
                },
                HashOptions {
                    off: 0,
                    which: Which::Partial,
                    block: MIN_HASH_BLOCK_BYTES,
                    len: 4,
                    attempt: 0,
                },
                &copy_id,
            )
            .unwrap(),
        vec![content_digest(b"held")]
    );

    operations
        .hash_and_hold(
            b"basis",
            &copy_id,
            MIN_HASH_BLOCK_BYTES,
            4,
            TargetCondition::Any,
        )
        .unwrap();
    operations
        .finish_basis(
            b"basis",
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags::MODE,
            TargetCondition::Any,
        )
        .unwrap();
    assert_eq!(
        fs::metadata(moved.join("basis")).unwrap().mode() & 0o777,
        0o600
    );
    assert_ne!(
        fs::metadata(selected.join("basis")).unwrap().mode() & 0o777,
        0o600
    );

    assert!(stale.exists());
    operations
        .prepare(
            PartialTarget {
                path: b"inplace",
                id: &copy_id,
            },
            PrepareOptions {
                size: 2,
                inplace: true,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    assert_eq!(fs::read(moved.join("inplace")).unwrap(), b"original");
    assert_ne!(fs::read(&stale).unwrap(), b"stale");
    assert_eq!(fs::read(selected.join("inplace")).unwrap(), b"replacement");

    symlink(&outside, moved.join("redirect")).unwrap();
    assert!(operations
        .prepare(
            PartialTarget {
                path: b"redirect/escaped",
                id: &copy_id,
            },
            PrepareOptions {
                size: 1,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .is_err());
    assert!(operations
        .hash_blocks(
            HashTarget {
                path: b"redirect/escaped",
                source: None,
            },
            HashOptions {
                off: 0,
                which: Which::Final,
                block: MIN_HASH_BLOCK_BYTES,
                len: 1,
                attempt: 0,
            },
            &copy_id,
        )
        .is_err());
    assert!(!outside.join("escaped").exists());
    fs::write(dir.join("beside"), b"beside").unwrap();
    assert!(operations
        .hash_and_hold(
            b"../beside",
            &copy_id,
            MIN_HASH_BLOCK_BYTES,
            6,
            TargetCondition::Any
        )
        .is_err());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn destination_writes_publish_inside_the_adopted_root() {
    let dir = test_dir();
    let selected = dir.join("selected");
    let moved = dir.join("moved");
    let outside = dir.join("outside");
    fs::create_dir_all(&selected).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(selected.join("existing"), b"old").unwrap();
    fs::write(selected.join("inplace"), b"old").unwrap();
    let root = Arc::new(Root::from_directory(File::open(&selected).unwrap()).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(root);
    operations.destination_prefix = Some(path_bytes(&selected));

    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("small"), b"replacement-root").unwrap();
    fs::write(selected.join("existing"), b"replacement-root").unwrap();
    fs::write(selected.join("inplace"), b"replacement-root").unwrap();

    let meta = Meta {
        inode_metadata: None,
        mode: 0o600,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    let copy_id = [41; 16];
    operations
        .put_small(&SmallPut {
            path: b"small".to_vec(),
            copy_id,
            data: b"small-data".to_vec(),
            hash: content_digest(b"small-data"),
            meta: meta.clone(),
            flags: 0,
            inplace: false,
            condition: TargetCondition::Absent,
            replaces: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        })
        .unwrap();
    assert_eq!(fs::read(moved.join("small")).unwrap(), b"small-data");
    assert_eq!(
        fs::read(selected.join("small")).unwrap(),
        b"replacement-root"
    );

    let existing = fs::metadata(moved.join("existing")).unwrap();
    operations
        .put_small(&SmallPut {
            path: b"existing".to_vec(),
            copy_id,
            data: b"new".to_vec(),
            hash: content_digest(b"new"),
            meta: meta.clone(),
            flags: 0,
            inplace: false,
            condition: TargetCondition::Matches {
                dev: existing.dev(),
                ino: existing.ino(),
            },
            replaces: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        })
        .unwrap();
    assert_eq!(fs::read(moved.join("existing")).unwrap(), b"new");
    assert_ne!(
        fs::metadata(moved.join("existing")).unwrap().ino(),
        existing.ino()
    );
    assert_eq!(
        fs::read(selected.join("existing")).unwrap(),
        b"replacement-root"
    );

    operations
        .prepare(
            PartialTarget {
                path: b"ranged",
                id: &copy_id,
            },
            PrepareOptions {
                size: 6,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: b"ranged",
                id: &copy_id,
            },
            false,
            0,
            0,
            content_digest(b"ranged"),
            b"ranged",
        )
        .unwrap();
    operations
        .finalize(
            b"ranged",
            false,
            &copy_id,
            &meta,
            0,
            TargetCondition::Absent,
        )
        .unwrap();
    assert_eq!(fs::read(moved.join("ranged")).unwrap(), b"ranged");
    assert!(!selected.join("ranged").exists());

    operations
        .prepare(
            PartialTarget {
                path: b"inplace",
                id: &copy_id,
            },
            PrepareOptions {
                size: 7,
                inplace: true,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: b"inplace",
                id: &copy_id,
            },
            true,
            0,
            0,
            content_digest(b"inplace"),
            b"inplace",
        )
        .unwrap();
    operations
        .finalize(b"inplace", true, &copy_id, &meta, 0, TargetCondition::Any)
        .unwrap();
    assert_eq!(fs::read(moved.join("inplace")).unwrap(), b"inplace");
    assert_eq!(
        fs::read(selected.join("inplace")).unwrap(),
        b"replacement-root"
    );

    symlink(&outside, moved.join("redirect")).unwrap();
    assert!(operations
        .put_small(&SmallPut {
            path: b"redirect/escaped".to_vec(),
            copy_id,
            data: b"bad".to_vec(),
            hash: content_digest(b"bad"),
            meta,
            flags: 0,
            inplace: false,
            condition: TargetCondition::Absent,
            replaces: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        })
        .is_err());
    assert!(!outside.join("escaped").exists());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rooted_ranged_write_does_not_follow_a_swapped_parent() {
    let dir = test_dir();
    let root_path = dir.join("root");
    let outside = dir.join("outside");
    fs::create_dir_all(root_path.join("parent")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("file"), b"outside").unwrap();
    let root = Arc::new(Root::open(&root_path).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(root);
    operations.destination_prefix = Some(path_bytes(&root_path));
    let copy_id = [42; 16];

    operations
        .prepare(
            PartialTarget {
                path: b"parent/file",
                id: &copy_id,
            },
            PrepareOptions {
                size: 4,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: b"parent/file",
                id: &copy_id,
            },
            false,
            0,
            0,
            content_digest(b"safe"),
            b"safe",
        )
        .unwrap();
    fs::rename(root_path.join("parent"), root_path.join("parked")).unwrap();
    symlink(&outside, root_path.join("parent")).unwrap();

    // The cached descriptor remains the parked sidecar, while reopening
    // the swapped parent for finalization fails rather than following it.
    operations
        .write_range(
            PartialTarget {
                path: b"parent/file",
                id: &copy_id,
            },
            false,
            0,
            0,
            content_digest(b"held"),
            b"held",
        )
        .unwrap();
    assert!(operations
        .finalize(
            b"parent/file",
            false,
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            0,
            TargetCondition::Absent,
        )
        .is_err());
    let original_partial = partial_path(&root_path.join("parent/file"), &copy_id).unwrap();
    let parked_partial = root_path
        .join("parked")
        .join(original_partial.file_name().unwrap());
    assert_eq!(fs::read(parked_partial).unwrap(), b"held");
    assert_eq!(fs::read(outside.join("file")).unwrap(), b"outside");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rooted_finalize_rejects_replacement_of_the_opened_partial() {
    let dir = test_dir();
    let root_path = dir.join("root");
    fs::create_dir_all(&root_path).unwrap();
    let root = Arc::new(Root::open(&root_path).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(root);
    operations.destination_prefix = Some(path_bytes(&root_path));
    let copy_id = [43; 16];

    operations
        .prepare(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            PrepareOptions {
                size: 4,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            false,
            0,
            0,
            content_digest(b"safe"),
            b"safe",
        )
        .unwrap();
    let partial = partial_path(&root_path.join("file"), &copy_id).unwrap();
    let displaced = root_path.join("displaced-partial");
    fs::rename(&partial, &displaced).unwrap();
    fs::write(&partial, b"attacker").unwrap();

    assert!(operations
        .finalize(
            b"file",
            false,
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            0,
            TargetCondition::Absent,
        )
        .is_err());
    assert!(!root_path.join("file").exists());
    assert_eq!(fs::read(&partial).unwrap(), b"attacker");
    assert_eq!(fs::read(&displaced).unwrap(), b"safe");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rooted_partial_hash_rejects_opened_and_named_inode_mismatch() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let named = dir.join("partial");
    fs::write(&named, b"old").unwrap();
    let root = Root::open(&dir).unwrap();
    let relative = RelativePath::new(b"partial").unwrap();
    let opened = root.open_regular_read(&relative).unwrap();

    fs::rename(&named, dir.join("old-partial")).unwrap();
    fs::write(&named, b"new").unwrap();

    assert!(require_safe_rooted_named_partial(&root, &relative, &named, &opened).is_err());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rooted_descriptor_cache_distinguishes_roots_with_the_same_relative_name() {
    let dir = test_dir();
    let first = dir.join("first");
    let second = dir.join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("same"), b"first").unwrap();
    fs::write(second.join("same"), b"second").unwrap();
    let first_root = Root::open(&first).unwrap();
    let second_root = Root::open(&second).unwrap();
    let relative = RelativePath::new(b"same").unwrap();
    let mut operations = FsOps::new();
    let copy_id = [61; 16];
    let held = |root| stages::For {
        scope: 0,
        root,
        target: &relative,
        copy_id: &copy_id,
        inplace: true,
    };
    for (root, path) in [(&first_root, &first), (&second_root, &second)] {
        let file = File::options().write(true).open(path.join("same")).unwrap();
        stages::hold(held(root), &relative, file.into(), None, false, u64::MAX).unwrap();
    }

    let first_inode = operations
        .cached_held(Path::new("same"), held(&first_root), &relative, 0)
        .unwrap()
        .0
        .file()
        .metadata()
        .unwrap()
        .ino();
    let second_inode = operations
        .cached_held(Path::new("same"), held(&second_root), &relative, 0)
        .unwrap()
        .0
        .file()
        .metadata()
        .unwrap()
        .ino();
    stages::take(held(&first_root));
    stages::take(held(&second_root));

    assert_ne!(first_inode, second_inode);
    assert_eq!(operations.fds.len(), 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn retained_basis_cannot_be_consumed_under_another_root() {
    let dir = test_dir();
    let first = dir.join("first");
    let second = dir.join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("basis"), b"same").unwrap();
    fs::write(second.join("basis"), b"same").unwrap();
    let first_root = Arc::new(Root::open(&first).unwrap());
    let second_root = Arc::new(Root::open(&second).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(first_root);
    operations.destination_prefix = Some(b"logical".to_vec());
    let copy_id = [32; 16];

    operations
        .hash_and_hold(
            b"basis",
            &copy_id,
            MIN_HASH_BLOCK_BYTES,
            4,
            TargetCondition::Any,
        )
        .unwrap();
    operations.destination_root = Some(second_root);
    assert!(operations
        .finish_basis(
            b"basis",
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags::MODE,
            TargetCondition::Any,
        )
        .is_err());
    assert_ne!(
        fs::metadata(first.join("basis")).unwrap().mode() & 0o777,
        0o600
    );
    assert_ne!(
        fs::metadata(second.join("basis")).unwrap().mode() & 0o777,
        0o600
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn destination_apply_uses_the_adopted_root_not_its_old_name() {
    let dir = test_dir();
    let selected = dir.join("selected");
    fs::create_dir_all(selected.join("empty")).unwrap();
    fs::write(selected.join("remove"), b"remove").unwrap();
    fs::write(selected.join("repair"), b"repair").unwrap();
    let repair_before = fs::symlink_metadata(selected.join("repair")).unwrap();
    let (selection, anchor) = select_operator_directory(
        selected.as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::Refuse,
    )
    .unwrap();
    assert!(anchor.is_some());
    let root = Arc::new(Root::from_directory(selection.directory).unwrap());
    let mut operations = FsOps::new();
    operations.destination_root = Some(root);
    operations.destination_prefix = Some(path_bytes(&selected));

    let moved = dir.join("moved");
    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("sentinel"), b"replacement").unwrap();

    let meta = |mode| Meta {
        inode_metadata: None,
        mode,
        uid: 0,
        gid: 0,
        mtime: 1_700_000_000,
        mtime_nsec: 123_456_789,
    };
    let errors = operations.apply(&[
        Op::Mkdir {
            path: b"created".to_vec(),
            mode: 0o755,
            condition: TargetCondition::Any,
        },
        Op::Mkdir {
            path: b"nested/parent/created".to_vec(),
            mode: 0o755,
            condition: TargetCondition::Any,
        },
        // A symlink gets its metadata as it is created.
        Op::Symlink {
            path: b"link".to_vec(),
            target: b"target".to_vec(),
            condition: TargetCondition::Any,
            meta: meta(0),
            flags: flags::TIMES,
        },
        Op::Mknod {
            path: b"pipe".to_vec(),
            mode: MODE_FIFO | 0o600,
            rdev: 0,
            condition: TargetCondition::Any,
            meta: Default::default(),
            flags: 0,
        },
        Op::Unlink {
            path: b"remove".to_vec(),
        },
        Op::Rmdir {
            path: b"empty".to_vec(),
        },
        Op::SetFileMetaIfSame {
            path: b"repair".to_vec(),
            condition: TargetCondition::MatchesFingerprint {
                dev: repair_before.dev(),
                ino: repair_before.ino(),
                ctime: repair_before.ctime(),
                ctime_nsec: repair_before.ctime_nsec() as u32,
            },
            meta: meta(0o640),
            flags: flags::MODE,
        },
        Op::SetMeta {
            path: Vec::new(),
            meta: meta(0o701),
            flags: flags::MODE | flags::TIMES,
            condition: TargetCondition::Any,
            directory: true,
        },
    ]);
    assert_eq!(errors.len(), 8);
    assert!(errors.iter().all(Result::is_ok), "{errors:?}");
    assert_eq!(
        fs::symlink_metadata(moved.join("link")).unwrap().mtime(),
        1_700_000_000
    );

    assert!(moved.join("created").is_dir());
    assert!(moved.join("nested/parent/created").is_dir());
    assert_eq!(
        fs::read_link(moved.join("link")).unwrap(),
        Path::new("target")
    );
    assert!(fs::symlink_metadata(moved.join("pipe"))
        .unwrap()
        .file_type()
        .is_fifo());
    assert!(!moved.join("remove").exists());
    assert!(!moved.join("empty").exists());
    assert_eq!(
        fs::symlink_metadata(moved.join("repair")).unwrap().mode() & 0o777,
        0o640
    );
    assert_eq!(fs::symlink_metadata(&moved).unwrap().mode() & 0o777, 0o701);
    assert_eq!(fs::read(selected.join("sentinel")).unwrap(), b"replacement");
    assert_eq!(fs::read_dir(&selected).unwrap().count(), 1);

    let outside = dir.join("outside");
    fs::write(&outside, b"outside").unwrap();
    let errors = operations.apply(&[
        Op::Unlink {
            path: b"../outside".to_vec(),
        },
        Op::Remove {
            path: b"created".to_vec(),
        },
    ]);
    assert!(errors.iter().all(Result::is_err));
    assert_eq!(fs::read(&outside).unwrap(), b"outside");
    assert!(moved.join("created").is_dir());

    let outside_directory = dir.join("outside-directory");
    fs::create_dir(&outside_directory).unwrap();
    symlink(&outside_directory, moved.join("redirect")).unwrap();
    let errors = operations.apply(&[Op::Mkdir {
        path: b"redirect/escaped".to_vec(),
        mode: 0o755,
        condition: TargetCondition::Any,
    }]);
    assert!(errors[0].is_err());
    assert!(!outside_directory.join("escaped").exists());

    fs::set_permissions(&moved, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rooted_mkdir_race_accepts_only_an_existing_real_directory() {
    let dir = test_dir();
    let selected = dir.join("selected");
    let outside = dir.join("outside");
    fs::create_dir_all(selected.join("winner")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, selected.join("link")).unwrap();
    let root = Arc::new(Root::from_directory(File::open(&selected).unwrap()).unwrap());
    let target = |path: &[u8]| RootedTarget {
        root: root.clone(),
        relative: RelativePath::new(path).unwrap(),
        label: PathBuf::from(OsStr::from_bytes(path)),
        create_missing_parents: true,
    };

    assert!(
        create_rooted_directory_or_existing(&target(b"winner"), 0o755, true)
            .unwrap()
            .is_none()
    );
    assert!(create_rooted_directory_or_existing(&target(b"link"), 0o755, true).is_err());
    assert!(fs::read_dir(&outside).unwrap().next().is_none());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn seed_basis_copies_only_selected_final_blocks_and_hashes_current_bytes() {
    let block = MIN_HASH_BLOCK_BYTES;
    for truncate in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let path = temporary.path().join("file");
        let id = [12; 16];
        let len = 4 * block + 7;
        let mut data = vec![17; len as usize];
        fs::write(&path, &data).unwrap();
        let mut ops = destination_ops(temporary.path());
        ops.hash_and_hold(b"file", &id, block, len, TargetCondition::Any)
            .unwrap();
        // The hint is stale: hashes must describe the buffers copied now.
        data[block as usize..2 * block as usize].fill(91);
        let donor = File::options().write(true).open(&path).unwrap();
        donor
            .write_all_at(&data[block as usize..2 * block as usize], block)
            .unwrap();
        if truncate {
            donor.set_len(2 * block).unwrap();
        }
        let selected = [(block, 2 * block), (3 * block, len)];
        let reused = ops
            .seed_basis(
                PartialTarget {
                    path: b"file",
                    id: &id,
                },
                len,
                block,
                Some(&selected),
                0,
            )
            .unwrap();
        assert!(reused.selected_final);
        let mut expected = vec![0; len as usize];
        expected[block as usize..2 * block as usize]
            .copy_from_slice(&data[block as usize..2 * block as usize]);
        let mut hashes = vec![content_digest(&data[block as usize..2 * block as usize])];
        if !truncate {
            expected[3 * block as usize..].copy_from_slice(&data[3 * block as usize..]);
            hashes.extend(
                data[3 * block as usize..]
                    .chunks(block as usize)
                    .map(content_digest),
            );
        }
        assert_eq!(reused.hashes, hashes);
        assert_eq!(
            fs::read(partial_path(&path, &id).unwrap()).unwrap(),
            expected
        );
    }
}

#[test]
fn seed_basis_final_hint_does_not_limit_partial_donors() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("file");
    let id = [13; 16];
    fs::write(&path, b"wrong final").unwrap();
    let donor = temporary.path().join(".file.syq-tmp.abcdefghijklmnop");
    fs::write(&donor, b"valid donor").unwrap();
    fs::set_permissions(&donor, fs::Permissions::from_mode(0o600)).unwrap();
    let mut ops = destination_ops(temporary.path());
    for attempt in 0..2 {
        let reused = ops
            .seed_basis(
                PartialTarget {
                    path: b"file",
                    id: &id,
                },
                11,
                MIN_HASH_BLOCK_BYTES,
                Some(&[]),
                attempt,
            )
            .unwrap();
        assert!(!reused.selected_final);
        assert_eq!(reused.hashes, vec![content_digest(b"valid donor")]);
        assert_eq!(
            fs::read(partial_path(&path, &id).unwrap()).unwrap(),
            b"valid donor"
        );
    }
}

#[test]
fn seed_basis_rejects_invalid_ranges_before_creating_a_partial() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("file");
    let id = [14; 16];
    let block = MIN_HASH_BLOCK_BYTES;
    let mut ops = destination_ops(temporary.path());
    for ranges in [
        vec![(0, 0)],
        vec![(1, block)],
        vec![(0, block + 1)],
        vec![(0, 4 * block)],
        vec![(block, 2 * block), (0, block)],
        vec![(0, 2 * block), (block, 3 * block)],
    ] {
        assert!(
            ops.seed_basis(
                PartialTarget {
                    path: b"file",
                    id: &id
                },
                3 * block,
                block,
                Some(&ranges),
                0
            )
            .is_err(),
            "{ranges:?}"
        );
        assert!(!partial_path(&path, &id).unwrap().exists());
    }
}

#[test]
fn seed_basis_ignores_a_previous_jobs_hold() {
    let temporary = crate::test_support::tempdir().unwrap();
    let earlier = temporary.path().join("earlier");
    let later = temporary.path().join("later");
    fs::write(&earlier, b"earlier bytes").unwrap();
    fs::write(
        temporary.path().join(".later.syq-tmp.abcdefghijklmnop"),
        b"later bytes",
    )
    .unwrap();
    let mut ops = destination_ops(temporary.path());
    let id = [8; 16];
    ops.hash_and_hold(
        b"earlier",
        &id,
        MIN_HASH_BLOCK_BYTES,
        13,
        TargetCondition::Any,
    )
    .unwrap();
    // A source-side failure would leave this earlier hold unconsumed.
    let hashes = ops
        .seed_basis(
            PartialTarget {
                path: b"later",
                id: &id,
            },
            11,
            MIN_HASH_BLOCK_BYTES,
            None,
            0,
        )
        .unwrap();
    assert_eq!(hashes.hashes, vec![content_digest(b"later bytes")]);
    assert_eq!(
        fs::read(partial_path(&later, &id).unwrap()).unwrap(),
        b"later bytes"
    );
}

#[test]
fn seed_basis_without_a_usable_donor_returns_no_reusable_blocks() {
    for unsuitable in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let target = temporary.path().join("file");
        let donor = temporary.path().join(".file.syq-tmp.abcdefghijklmnop");
        fs::write(&donor, b"old bytes").unwrap();
        let mut ops = FsOps::new();
        ops.destination_root = Some(Arc::new(
            Root::from_directory(File::open(temporary.path()).unwrap()).unwrap(),
        ));
        ops.destination_prefix = Some(path_bytes(temporary.path()));
        let path = b"file".to_vec();
        let id = [10; 16];
        let len = 2 * MIN_HASH_BLOCK_BYTES;
        let preparation = ops
            .prepare(
                PartialTarget {
                    path: &path,
                    id: &id,
                },
                PrepareOptions {
                    size: len,
                    inplace: false,
                    mode: 0o600,
                    attempt: 0,
                    create_if_missing: true,
                    group: None,
                    update: None,
                },
            )
            .unwrap();
        assert!(preparation.has_candidates);
        fs::remove_file(&donor).unwrap();
        if unsuitable {
            fs::create_dir(&donor).unwrap();
        }
        let hashes = ops
            .seed_basis(
                PartialTarget {
                    path: &path,
                    id: &id,
                },
                len,
                MIN_HASH_BLOCK_BYTES,
                None,
                0,
            )
            .unwrap();
        assert!(
            hashes.hashes.is_empty(),
            "fresh zero-filled output is not a donor"
        );
        let partial = partial_path(&target, &id).unwrap();
        assert_eq!(fs::metadata(&partial).unwrap().len(), len);
        assert!(!target.exists());
        // On a retry the existing private output is a real basis,
        // including blocks whose contents happen to be all zeros.
        let hashes = ops
            .seed_basis(
                PartialTarget {
                    path: &path,
                    id: &id,
                },
                len,
                MIN_HASH_BLOCK_BYTES,
                None,
                1,
            )
            .unwrap();
        assert_eq!(
            hashes.hashes,
            vec![content_digest(&vec![0; MIN_HASH_BLOCK_BYTES as usize]); 2]
        );
    }
}

#[test]
fn seed_basis_hashes_retry_bytes_without_rewriting_them() {
    let temporary = crate::test_support::tempdir().unwrap();
    let target = temporary.path().join("file");
    let id = [9; 16];
    let partial = partial_path(&target, &id).unwrap();
    fs::write(&partial, b"retry bytes").unwrap();
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    File::options()
        .write(true)
        .open(&partial)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    let before = fs::metadata(&partial).unwrap();
    let mut ops = destination_ops(temporary.path());
    // The sidecar an earlier attempt of this copy created in this receiver,
    // which holds it.
    let target_relative = RelativePath::new(b"file").unwrap();
    let relative = RelativePath::new(partial.file_name().unwrap().as_bytes()).unwrap();
    let root = ops.destination_root.clone().unwrap();
    let held = stages::For {
        scope: 0,
        root: &root,
        target: &target_relative,
        copy_id: &id,
        inplace: false,
    };
    let file = File::options()
        .read(true)
        .write(true)
        .open(&partial)
        .unwrap();
    stages::hold(held, &relative, file.into(), None, true, u64::MAX).unwrap();
    // Retried bytes are compared with source block hashes, independently
    // of the hash used to check transported payloads.
    ops.set_hash_policy(crate::hashing::HashPolicy {
        algorithm: crate::hashing::HashAlgorithm::Blake3,
        transfer_integrity: true,
        transfer_hash_type: Some(crate::hashing::HashAlgorithm::Sha256),
    });
    let hashes = ops
        .seed_basis(
            PartialTarget {
                path: b"file",
                id: &id,
            },
            11,
            MIN_HASH_BLOCK_BYTES,
            None,
            1,
        )
        .unwrap();
    let after = fs::metadata(&partial).unwrap();
    assert_eq!(hashes.hashes, vec![content_digest(b"retry bytes")]);
    assert_eq!(after.modified().unwrap(), before.modified().unwrap());
    assert_eq!(after.ino(), before.ino());
    assert_eq!(fs::read(partial).unwrap(), b"retry bytes");
    stages::take(held);
}

#[test]
fn a_sidecar_this_receiver_does_not_hold_is_only_a_donor() {
    // The copy's sidecar left by a receiver that has since ended, or a file
    // someone renamed to its name: a retry creates a new sidecar, copies only
    // the old one's bytes into it, and never writes the old file.
    let temporary = crate::test_support::tempdir().unwrap();
    let target = temporary.path().join("file");
    let id = [19; 16];
    let partial = partial_path(&target, &id).unwrap();
    fs::write(&partial, b"retry bytes").unwrap();
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    let old = File::open(&partial).unwrap();
    let before = old.metadata().unwrap();
    let mut ops = destination_ops(temporary.path());
    let target_of = || PartialTarget {
        path: b"file",
        id: &id,
    };
    let seeded = ops
        .seed_basis(target_of(), 11, MIN_HASH_BLOCK_BYTES, None, 1)
        .unwrap();
    // Its bytes were offered to the new sidecar as a donor's.
    assert_eq!(seeded.hashes, vec![content_digest(b"retry bytes")]);
    let created = fs::metadata(&partial).unwrap();
    assert_ne!(created.ino(), before.ino());
    // Writes go to the new sidecar, never to the old file.
    ops.write_range(
        target_of(),
        false,
        1,
        0,
        content_digest(b"fresh bytes"),
        b"fresh bytes",
    )
    .unwrap();
    assert_eq!(fs::read(&partial).unwrap(), b"fresh bytes");
    let mut old_bytes = Vec::new();
    (&old).read_to_end(&mut old_bytes).unwrap();
    assert_eq!(old_bytes, b"retry bytes");
    assert_eq!(old.metadata().unwrap().mtime(), before.mtime());
}

#[cfg(target_os = "linux")]
#[test]
fn seeding_never_writes_old_bytes_into_a_leftover_someone_may_hold_open() {
    // A whole-file attempt that failed for want of space leaves an empty
    // sidecar in the file's final mode, and anyone that mode admits may have
    // opened it. A later attempt seeds from the old file, or from an earlier
    // copy's partial (here one that appeared after the attempt failed, as
    // another copy's would). It must not write those bytes through that
    // inode, but into a new private sidecar, and the published file must
    // have only the new contents and the wanted mode.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let secret = b"only the old file holds these bytes";
    for donor in ["final", "partial"] {
        let temporary = crate::test_support::tempdir().unwrap();
        let path = temporary.path().join("file");
        let id = [21; 16];
        let target = || PartialTarget {
            path: b"file",
            id: &id,
        };
        let mut old: Vec<u8> = (0..8 * block).map(|i| (i % 251) as u8 | 1).collect();
        for chunk in old[3 * block..4 * block].chunks_mut(secret.len()) {
            chunk.copy_from_slice(&secret[..chunk.len()]);
        }
        let mut new = old.clone();
        new[3 * block..4 * block].fill(0x5a);
        fs::write(&path, &old).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut ops = destination_ops(temporary.path());
        super::partial::FALLOCATE_ERRNO.set(Some(libc::ENOSPC));
        let prepared = ops.prepare(
            target(),
            PrepareOptions {
                size: new.len() as u64,
                inplace: false,
                mode: 0o644,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        );
        super::partial::FALLOCATE_ERRNO.set(None);
        assert!(prepared.is_err(), "{donor}: {prepared:?}");
        let sidecar = partial_path(&path, &id).unwrap();
        let reader = File::open(&sidecar).unwrap();
        assert_eq!(reader.metadata().unwrap().len(), 0, "{donor}");
        if donor == "partial" {
            let earlier = partial_path(&path, &[22; 16]).unwrap();
            fs::write(&earlier, &old).unwrap();
            fs::set_permissions(&earlier, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let read_all = |file: &File| {
            let mut bytes = vec![0; file.metadata().unwrap().len() as usize];
            file.read_exact_at(&mut bytes, 0).unwrap();
            bytes
        };
        let holds_secret =
            |bytes: Vec<u8>| bytes.windows(secret.len()).any(|bytes| bytes == secret);
        // Another worker of the same copy retries the file.
        let mut ops = destination_ops(temporary.path());
        let seeded = ops
            .seed_basis(target(), new.len() as u64, block as u64, None, 1)
            .unwrap();
        assert!(
            !holds_secret(read_all(&reader)),
            "{donor}: seeded through the held descriptor"
        );
        let algorithm = ops.hash_policy.algorithm;
        assert_eq!(seeded.hashes.len(), 8, "{donor}");
        for (index, chunk) in new.chunks(block).enumerate() {
            if seeded.hashes[index] != algorithm.hash(chunk) {
                ops.write_range(
                    target(),
                    false,
                    1,
                    (index * block) as u64,
                    content_digest(chunk),
                    chunk,
                )
                .unwrap();
            }
        }
        let meta = Meta {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            inode_metadata: None,
        };
        ops.finalize(
            b"file",
            false,
            &id,
            &meta,
            flags::MODE,
            TargetCondition::Any,
        )
        .unwrap();
        assert!(!holds_secret(read_all(&reader)), "{donor}");
        assert_eq!(
            fs::metadata(&path).unwrap().mode() & 0o7777,
            0o644,
            "{donor}"
        );
        assert_eq!(fs::read(&path).unwrap(), new, "{donor}");
        assert!(!sidecar.exists(), "{donor}");
    }
}

#[test]
fn a_retry_never_writes_into_a_sidecar_opened_while_its_mode_was_wider() {
    // The first attempt stages the file in its mode, 0644, so anyone may open
    // the sidecar. Then the source changes, and so does its mode. Permissions
    // are checked only at open, so a narrower retry must not write the new
    // contents through that inode, which a reader may hold open; a retry in
    // the same mode resumes from it. A retry on the same connection finds the
    // sidecar when it prepares, one on another connection among the
    // candidates it seeds from.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let secret = b"contents for the owner alone";
    let old: Vec<u8> = (0..2 * block).map(|i| (i % 251) as u8 | 1).collect();
    let mut new = old.clone();
    for chunk in new[block..].chunks_mut(secret.len()) {
        chunk.copy_from_slice(&secret[..chunk.len()]);
    }
    let read_all = |file: &File| {
        let mut bytes = vec![0; file.metadata().unwrap().len() as usize];
        file.read_exact_at(&mut bytes, 0).unwrap();
        bytes
    };
    let mut exposed = Vec::new();
    for connection in ["same", "another"] {
        for retry_mode in [0o600, 0o644] {
            let case = format!("{connection} connection, retry mode {retry_mode:o}");
            let temporary = crate::test_support::tempdir().unwrap();
            let path = temporary.path().join("file");
            let id = [41; 16];
            let target = || PartialTarget {
                path: b"file",
                id: &id,
            };
            let mut ops = destination_ops(temporary.path());
            let prepared = ops
                .prepare(
                    target(),
                    PrepareOptions {
                        size: old.len() as u64,
                        inplace: false,
                        mode: 0o644,
                        attempt: 0,
                        create_if_missing: true,
                        group: None,
                        update: None,
                    },
                )
                .unwrap();
            assert_eq!(prepared.partial_size, None, "{case}");
            for (index, chunk) in old.chunks(block).enumerate() {
                ops.write_range(
                    target(),
                    false,
                    0,
                    (index * block) as u64,
                    content_digest(chunk),
                    chunk,
                )
                .unwrap();
            }
            let sidecar = partial_path(&path, &id).unwrap();
            // As created under the usual umask.
            fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o644)).unwrap();
            let reader = File::open(&sidecar).unwrap();
            let staged = reader.metadata().unwrap().ino();
            let mut ops = if connection == "same" {
                ops
            } else {
                destination_ops(temporary.path())
            };
            // The retry as the worker makes it: resume from what Prepare
            // reports, otherwise write every range.
            let prepared = ops
                .prepare(
                    target(),
                    PrepareOptions {
                        size: new.len() as u64,
                        inplace: false,
                        mode: retry_mode,
                        attempt: 1,
                        create_if_missing: true,
                        group: None,
                        update: None,
                    },
                )
                .unwrap();
            let reusable = if prepared.partial_size.is_some() || prepared.has_candidates {
                ops.seed_basis(target(), new.len() as u64, block as u64, None, 1)
                    .unwrap()
                    .hashes
            } else {
                Vec::new()
            };
            let algorithm = ops.hash_policy.algorithm;
            let mut written = 0;
            for (index, chunk) in new.chunks(block).enumerate() {
                if reusable.get(index) != Some(&algorithm.hash(chunk)) {
                    ops.write_range(
                        target(),
                        false,
                        1,
                        (index * block) as u64,
                        content_digest(chunk),
                        chunk,
                    )
                    .unwrap();
                    written += 1;
                }
            }
            let resumed = fs::metadata(&sidecar).unwrap().ino() == staged;
            let meta = Meta {
                mode: retry_mode,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
                inode_metadata: None,
            };
            ops.finalize(
                b"file",
                false,
                &id,
                &meta,
                flags::MODE,
                TargetCondition::Any,
            )
            .unwrap();
            assert_eq!(fs::read(&path).unwrap(), new, "{case}");
            assert_eq!(
                fs::metadata(&path).unwrap().mode() & 0o7777,
                retry_mode,
                "{case}"
            );
            if retry_mode == 0o644 {
                // Anyone may open the published file anyway: resume.
                assert!(resumed, "{case}");
                assert_eq!(written, 1, "{case}");
            } else {
                if read_all(&reader)
                    .windows(secret.len())
                    .any(|bytes| bytes == secret)
                {
                    exposed.push(case);
                }
            }
        }
    }
    assert!(
        exposed.is_empty(),
        "the retry wrote through a descriptor opened at 0644: {exposed:?}"
    );
}

#[test]
fn on_a_device_with_fixed_wide_modes_a_retry_reuses_its_sidecar() {
    // Some filesystems report one fixed mode for every file, such as Linux
    // CIFS without POSIX extensions (0755 by default). Mode bits restrict
    // nobody there, so a retry reuses and resumes from the sidecar an
    // earlier attempt left however wide it looks, as before the rule that
    // replaces a wider one, once its connection has found that the device
    // cannot narrow a new file. The first attempt's connection finds that
    // creating its sidecar; another connection when it creates one of its
    // own, so a retry that is its first sidecar there replaces. Elsewhere
    // the rule holds: a sidecar wider than a narrower retry's mode is
    // replaced, and a same-mode retry resumes.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let old: Vec<u8> = (0..2 * block).map(|i| (i % 251) as u8 | 1).collect();
    let mut new = old.clone();
    new[block..].fill(0x5a);
    let mut wrong = Vec::new();
    for forced in [None, Some(0o755)] {
        for connection in ["same", "another", "another with a sidecar of its own"] {
            for retry_mode in [0o600, 0o644] {
                let shown = forced.map_or("none".into(), |mode: u32| format!("{mode:o}"));
                let case =
                    format!("forced {shown}, {connection} connection, retry mode {retry_mode:o}");
                FORCED_MODE.set(forced);
                let temporary = crate::test_support::tempdir().unwrap();
                let path = temporary.path().join("file");
                let id = [43; 16];
                let target = || PartialTarget {
                    path: b"file",
                    id: &id,
                };
                let prepare = |ops: &mut FsOps, mode, attempt, len: usize| {
                    ops.prepare(
                        target(),
                        PrepareOptions {
                            size: len as u64,
                            inplace: false,
                            mode,
                            attempt,
                            create_if_missing: true,
                            group: None,
                            update: None,
                        },
                    )
                    .unwrap()
                };
                let mut ops = destination_ops(temporary.path());
                prepare(&mut ops, 0o644, 0, old.len());
                for (index, chunk) in old.chunks(block).enumerate() {
                    ops.write_range(
                        target(),
                        false,
                        0,
                        (index * block) as u64,
                        content_digest(chunk),
                        chunk,
                    )
                    .unwrap();
                }
                let sidecar = partial_path(&path, &id).unwrap();
                fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o644)).unwrap();
                // Held open, the first sidecar's inode number cannot be given
                // to a replacement, as ext4 gives a freed one at once.
                let held = File::open(&sidecar).unwrap();
                let staged = held.metadata().unwrap().ino();
                let mut ops = if connection == "same" {
                    ops
                } else {
                    destination_ops(temporary.path())
                };
                if connection == "another with a sidecar of its own" {
                    let other = PartialTarget {
                        path: b"other",
                        id: &id,
                    };
                    let options = PrepareOptions {
                        size: 1,
                        inplace: false,
                        mode: 0o644,
                        attempt: 0,
                        create_if_missing: true,
                        group: None,
                        update: None,
                    };
                    ops.prepare(other, options).unwrap();
                }
                let prepared = prepare(&mut ops, retry_mode, 1, new.len());
                let reusable = if prepared.partial_size.is_some() || prepared.has_candidates {
                    ops.seed_basis(target(), new.len() as u64, block as u64, None, 1)
                        .unwrap()
                        .hashes
                } else {
                    Vec::new()
                };
                let algorithm = ops.hash_policy.algorithm;
                let mut written = 0;
                for (index, chunk) in new.chunks(block).enumerate() {
                    if reusable.get(index) != Some(&algorithm.hash(chunk)) {
                        ops.write_range(
                            target(),
                            false,
                            1,
                            (index * block) as u64,
                            content_digest(chunk),
                            chunk,
                        )
                        .unwrap();
                        written += 1;
                    }
                }
                let reused = fs::metadata(&sidecar).unwrap().ino() == staged;
                drop(held);
                let meta = Meta {
                    mode: retry_mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    mtime_nsec: 0,
                    inode_metadata: None,
                };
                ops.finalize(
                    b"file",
                    false,
                    &id,
                    &meta,
                    flags::MODE,
                    TargetCondition::Any,
                )
                .unwrap();
                FORCED_MODE.set(None);
                assert_eq!(fs::read(&path).unwrap(), new, "{case}");
                assert_eq!(
                    fs::metadata(&path).unwrap().mode() & 0o7777,
                    retry_mode,
                    "{case}"
                );
                let expected = match forced {
                    None => retry_mode == 0o644,
                    Some(_) => connection != "another",
                };
                if reused != expected || (reused && written != 1) {
                    wrong.push(format!("{case}: reused {reused}, wrote {written} blocks"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The sidecar `held` names at `relative`: the one held there, unless wider
/// than `widest`, or else a new one created exclusively in `mode`, as
/// `FsOps::open_stage` settles on one, at a name of the test's choosing.
fn open_held_or_new(
    ops: &mut FsOps,
    held: stages::For<'_>,
    relative: &RelativePath,
    label: &Path,
    mode: u32,
    widest: Option<u32>,
) -> Result<(crate::write_gate::HeldFile, OpenedPartial)> {
    let root = held.root;
    if let HeldStage::Reused(file, len) = ops.reuse_held_stage(held, relative, label, widest)? {
        return Ok((file, OpenedPartial::Reused(len)));
    }
    let policy = StagePolicy::new(Sidecar::Partial).mode(mode);
    let (file, created) = ops.create_stage_file(root, relative, label, policy)?;
    Ok((file.into(), OpenedPartial::Created(created)))
}

#[test]
fn a_refused_mode_probe_leaves_the_device_checked() {
    // Whether a file's mode may be changed can depend on that file's own
    // ACL (NFSv4 ACE4_WRITE_ACL), so one new file that came out wider and
    // whose chmod is refused says nothing about the device. A later retry
    // there must still replace a sidecar opened while it was wider.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let secret = b"contents for the owner alone";
    let old: Vec<u8> = (0..2 * block).map(|i| (i % 251) as u8 | 1).collect();
    let mut new = old.clone();
    for chunk in new[block..].chunks_mut(secret.len()) {
        chunk.copy_from_slice(&secret[..chunk.len()]);
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let mut ops = destination_ops(temporary.path());
    let root = Root::open(temporary.path()).unwrap();
    FORCED_MODE.set(Some(0o644));
    REFUSE_MODE_PROBE.set(true);
    let probe = RelativePath::new(b"probe").unwrap();
    let probed = open_held_or_new(
        &mut ops,
        stages::For {
            scope: 0,
            root: &root,
            target: &probe,
            copy_id: &[43; 16],
            inplace: false,
        },
        &probe,
        &temporary.path().join("probe"),
        0o600,
        Some(0o600),
    );
    FORCED_MODE.set(None);
    REFUSE_MODE_PROBE.set(false);
    probed.unwrap();
    // A retry on the same connection, with a narrower mode.
    let path = temporary.path().join("file");
    let id = [44; 16];
    let target = || PartialTarget {
        path: b"file",
        id: &id,
    };
    let options = |mode, attempt| PrepareOptions {
        size: old.len() as u64,
        inplace: false,
        mode,
        attempt,
        create_if_missing: true,
        group: None,
        update: None,
    };
    ops.prepare(target(), options(0o644, 0)).unwrap();
    for (index, chunk) in old.chunks(block).enumerate() {
        ops.write_range(
            target(),
            false,
            0,
            (index * block) as u64,
            content_digest(chunk),
            chunk,
        )
        .unwrap();
    }
    let sidecar = partial_path(&path, &id).unwrap();
    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o644)).unwrap();
    let reader = File::open(&sidecar).unwrap();
    let prepared = ops.prepare(target(), options(0o600, 1)).unwrap();
    let reusable = if prepared.partial_size.is_some() || prepared.has_candidates {
        ops.seed_basis(target(), new.len() as u64, block as u64, None, 1)
            .unwrap()
            .hashes
    } else {
        Vec::new()
    };
    let algorithm = ops.hash_policy.algorithm;
    for (index, chunk) in new.chunks(block).enumerate() {
        if reusable.get(index) != Some(&algorithm.hash(chunk)) {
            ops.write_range(
                target(),
                false,
                1,
                (index * block) as u64,
                content_digest(chunk),
                chunk,
            )
            .unwrap();
        }
    }
    let mut seen = vec![0; reader.metadata().unwrap().len() as usize];
    reader.read_exact_at(&mut seen, 0).unwrap();
    assert!(
        !seen.windows(secret.len()).any(|bytes| bytes == secret),
        "the retry wrote through a descriptor opened at 0644"
    );
}

#[test]
fn one_connections_probe_does_not_decide_for_another() {
    // A persistent receiving service handles every copy in one process for
    // days, and a device number freed by an unmount is given to the next
    // network, FUSE or tmpfs mount. So a device one connection found unable
    // to narrow a new file is not taken as such by another connection, which
    // finds out for itself.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = Root::open(temporary.path()).unwrap();
    let copy_id = [62; 16];
    let open = |ops: &mut FsOps, name: &str| {
        let relative = RelativePath::new(name.as_bytes()).unwrap();
        let (file, basis) = open_held_or_new(
            ops,
            stages::For {
                scope: 0,
                root: &root,
                target: &relative,
                copy_id: &copy_id,
                inplace: false,
            },
            &relative,
            &temporary.path().join(name),
            0o600,
            Some(0o600),
        )
        .unwrap();
        (file.metadata().unwrap().ino(), basis.basis_size().is_some())
    };
    // A sidecar an earlier attempt in this receiver created, and holds.
    let leftover = |name: &str| {
        let path = temporary.path().join(name);
        fs::write(&path, b"an earlier attempt").unwrap();
        let relative = RelativePath::new(name.as_bytes()).unwrap();
        let file = File::options().read(true).write(true).open(&path).unwrap();
        let held = stages::For {
            scope: 0,
            root: &root,
            target: &relative,
            copy_id: &copy_id,
            inplace: false,
        };
        // Held open, its inode number cannot be given to a replacement.
        stages::hold(held, &relative, file.into(), None, true, u64::MAX).unwrap()
    };
    FORCED_MODE.set(Some(0o755));
    let mut first = destination_ops(temporary.path());
    open(&mut first, "probe");
    let held = leftover("for-the-second");
    let mut second = destination_ops(temporary.path());
    let (inode, reused) = open(&mut second, "for-the-second");
    let replaced_by_second = !reused && inode != held.metadata().unwrap().ino();
    let held = leftover("for-the-first");
    let (inode, reused) = open(&mut first, "for-the-first");
    let reused_by_first = reused && inode == held.metadata().unwrap().ino();
    FORCED_MODE.set(None);
    assert!(
        replaced_by_second,
        "the second connection took the first's probe"
    );
    assert!(
        reused_by_first,
        "the first connection did not keep its probe"
    );
}

#[test]
fn only_a_device_that_ignores_a_chmod_skips_the_width_check() {
    // The probe marks a device only when a new file there stays wider after
    // a chmod to the mode it was created with succeeds. A file a directory's
    // inherited ACL widened can be narrowed, and a refused chmod proves
    // nothing, so their devices keep the check. A mark is for its own device
    // number alone.
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("new");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let dev = file.metadata().unwrap().dev();
    // Widened after creation, as an inherited ACL can widen a new file.
    let widen = || fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    widen();
    let mut ops = FsOps::new();
    let probed = ops.note_created_mode(&file, &file.metadata().unwrap(), 0o600);
    assert_eq!(probed.map(|probed| probed.mode() & 0o777), Some(0o600));
    assert_eq!(ops.fixed_wide_modes(dev), Some(false));
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    assert!(ops.wider_than(0o644, dev, Some(0o600)));
    // A refused chmod.
    widen();
    let mut ops = FsOps::new();
    REFUSE_MODE_PROBE.set(true);
    let probed = ops.note_created_mode(&file, &file.metadata().unwrap(), 0o600);
    REFUSE_MODE_PROBE.set(false);
    assert!(probed.is_none());
    assert_eq!(ops.fixed_wide_modes(dev), Some(false));
    assert!(ops.wider_than(0o644, dev, Some(0o600)));
    // Every file reports 0755 and a chmod does not show.
    let mut ops = FsOps::new();
    FORCED_MODE.set(Some(0o755));
    ops.note_created_mode(&file, &file.metadata().unwrap(), 0o600);
    FORCED_MODE.set(None);
    assert_eq!(ops.fixed_wide_modes(dev), Some(true));
    assert!(!ops.wider_than(0o644, dev, Some(0o600)));
    assert!(ops.wider_than(0o644, dev.wrapping_add(1), Some(0o600)));
    assert!(!ops.wider_than(0o600, dev.wrapping_add(1), Some(0o600)));
}

#[test]
fn a_held_stage_that_is_not_resumed_is_replaced_owner_only() {
    // Whoever opened a held sidecar while it was wider can read what is
    // written to it, so one wider than this attempt's mode is replaced, and
    // by an exclusive owner-only creation, whatever the policy allows a
    // stage that nothing was held for.
    let temporary = crate::test_support::tempdir().unwrap();
    let mut ops = destination_ops(temporary.path());
    let target = ops.destination_mutation_target(b"file").unwrap();
    let copy_id = [46; 16];
    let (relative, _) = rooted_partial_target(&target, &copy_id).unwrap();
    let path = temporary.path().join(relative.to_path_buf());
    fs::write(&path, b"an earlier attempt").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let held = File::options().read(true).write(true).open(&path).unwrap();
    let held_for = stages::of(0, &target, &copy_id, false);
    let held = stages::hold(held_for, &relative, held.into(), None, true, u64::MAX).unwrap();
    let policy = StagePolicy::new(Sidecar::Partial)
        .mode(0o644)
        .keeps_owner_access()
        .new_contents_only()
        .resume(Some(0o600));
    let stage = ops.open_stage(&target, &copy_id, policy).unwrap();
    assert!(matches!(stage.opened, OpenedPartial::Created(_)));
    let created = stage.file.metadata().unwrap();
    assert_ne!(created.ino(), held.metadata().unwrap().ino());
    assert_eq!(created.mode() & 0o777, 0o600);
    assert_eq!(created.len(), 0);
}

#[test]
fn a_new_stage_shows_the_mode_its_probe_left() {
    // Publication skips the chmod to the wanted mode when the stage's
    // metadata already shows it. A stage that came out wider than asked and
    // was narrowed by the device probe must not show the wider mode, or a
    // file wanted in that mode would be published narrower.
    let temporary = crate::test_support::tempdir().unwrap();
    let mut ops = destination_ops(temporary.path());
    let target = ops.destination_mutation_target(b"file").unwrap();
    WIDEN_NEW_STAGES.set(Some(0o644));
    let stage = ops.open_stage(&target, &[45; 16], StagePolicy::new(Sidecar::Stage));
    WIDEN_NEW_STAGES.set(None);
    let stage = stage.unwrap();
    assert_eq!(stage.file.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(stage.metadata().unwrap().mode() & 0o777, 0o600);
}

#[test]
fn partial_discovery_is_exact_and_directory_cache_is_bounded() {
    let temporary = crate::test_support::tempdir().unwrap();
    let ops = destination_ops(temporary.path());
    for index in 0..PARTIAL_DIRECTORY_CACHE_MAX + 2 {
        let directory = temporary.path().join(index.to_string());
        fs::create_dir(&directory).unwrap();
        let candidate = format!("{index}/.file.syq-tmp.abcdefghijklmnop").into_bytes();
        fs::write(directory.join(".file.syq-tmp.abcdefghijklmnop"), b"donor").unwrap();
        fs::write(directory.join(".syq-tmp.abcdefghijklmnop"), b"ambiguous").unwrap();
        let target = |name: &str| {
            ops.destination_mutation_target(format!("{index}/{name}").as_bytes())
                .unwrap()
        };
        let (file, other) = (target("file"), target("file-other"));
        assert_eq!(ops.candidate_partials(&file), vec![candidate]);
        assert!(ops.candidate_partials(&other).is_empty());
        let (directories, names) = ops.descriptor_session.partials.size();
        assert_eq!(directories, (index + 1).min(PARTIAL_DIRECTORY_CACHE_MAX));
        assert_eq!(names, directories);
    }
}

#[test]
fn partial_cache_production_limits_stay_intact() {
    assert_eq!(PARTIAL_DIRECTORY_CACHE_MAX, 64);
    assert_eq!(PARTIAL_CACHE_NAMES, 256 * PARTIAL_DIRECTORY_CACHE_MAX);
    assert_eq!(
        PartialDirectories::default().limits(),
        (PARTIAL_DIRECTORY_CACHE_MAX, PARTIAL_CACHE_NAMES)
    );
}

#[test]
fn partial_discovery_does_not_truncate_large_or_multi_buffer_directories() {
    // Preserve coverage for the historical 256-entry candidate truncation
    // boundary (255/256/257) and for multi-buffer directory reads (>64 KiB of
    // dirents on Linux via getdents64) under the production cache limits.
    let dir = crate::test_support::tempdir().unwrap();
    let ops = destination_ops(dir.path());
    let sizes = [255, 256, 257, 2048];
    let mut total = 0;
    for n in sizes {
        let folder = dir.path().join(n.to_string());
        fs::create_dir(&folder).unwrap();
        for i in 0..n {
            fs::write(folder.join(format!(".f{i}.syq-tmp.abcdefghijklmnop")), []).unwrap();
        }
        let absent = ops
            .destination_mutation_target(format!("{n}/absent").as_bytes())
            .unwrap();
        assert_eq!(
            ops.descriptor_session.partials.contains(&absent),
            Some(false)
        );
        for i in 0..n {
            let target = ops
                .destination_mutation_target(format!("{n}/f{i}").as_bytes())
                .unwrap();
            assert_eq!(
                ops.candidate_partials(&target),
                [format!("{n}/.f{i}.syq-tmp.abcdefghijklmnop").into_bytes()]
            );
        }
        total += n;
    }
    assert_eq!(ops.descriptor_session.partials.scans(), sizes.len());
    assert_eq!(ops.descriptor_session.partials.size(), (sizes.len(), total));
}

#[test]
fn partial_cache_evicts_directories_without_truncating_discovery() {
    let dir = crate::test_support::tempdir().unwrap();
    let ops = destination_ops(dir.path());
    let max_directories = 16;
    let max_names = 64;
    ops.descriptor_session
        .partials
        .set_limits_for_test(max_directories, max_names);
    let per_directory = max_names / max_directories;
    for n in [
        per_directory - 1,
        per_directory,
        per_directory + 1,
        max_names - 1,
        max_names,
        max_names + 1,
        max_names * 2,
        max_directories,
    ] {
        let folder = dir.path().join(n.to_string());
        fs::create_dir(&folder).unwrap();
        for i in 0..n {
            fs::write(folder.join(format!(".f{i}.syq-tmp.abcdefghijklmnop")), []).unwrap();
        }
        // Query a miss first. Every match must come from the index
        // regardless of the order the directory returned its entries.
        let absent = ops
            .destination_mutation_target(format!("{n}/absent").as_bytes())
            .unwrap();
        assert_eq!(
            ops.descriptor_session.partials.contains(&absent),
            Some(false)
        );
        for i in 0..n {
            let target = ops
                .destination_mutation_target(format!("{n}/f{i}").as_bytes())
                .unwrap();
            assert_eq!(
                ops.candidate_partials(&target),
                [format!("{n}/.f{i}.syq-tmp.abcdefghijklmnop").into_bytes()]
            );
        }
        // Move on to other directories. Repeated lookups in the same
        // directory do not tell us that a neighbouring listing is idle.
        for other in 0..max_directories * 2 {
            let path = format!("empty-{n}-{other}");
            fs::create_dir(dir.path().join(&path)).unwrap();
            let missing = ops
                .destination_mutation_target(format!("{path}/absent").as_bytes())
                .unwrap();
            assert_eq!(
                ops.descriptor_session.partials.contains(&missing),
                Some(false)
            );
            assert_eq!(
                ops.descriptor_session.partials.contains(&absent),
                Some(false)
            );
        }
        let (directories, cached) = ops.descriptor_session.partials.size();
        assert!(directories <= max_directories);
        assert!(cached <= max_names.max(n));
        if n > max_names {
            assert_eq!(cached, n);
        }
    }
}

#[test]
fn cycling_past_the_directory_bound_preserves_hits() {
    let dir = crate::test_support::tempdir().unwrap();
    let capacity = PARTIAL_DIRECTORY_CACHE_MAX;
    for i in 0..=4 * capacity {
        let path = dir.path().join(i.to_string());
        fs::create_dir(&path).unwrap();
        fs::write(path.join(".file.syq-tmp.abcdefghijklmnop"), []).unwrap();
    }
    for count in [
        capacity - 1,
        capacity,
        capacity + 1,
        88,
        2 * capacity - 1,
        2 * capacity,
        2 * capacity + 1,
        4 * capacity + 1,
    ] {
        let ops = destination_ops(dir.path());
        let partials = &ops.descriptor_session.partials;
        let targets = (0..count)
            .map(|i| {
                ops.destination_mutation_target(format!("{i}/file").as_bytes())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for pass in 0..8 {
            for target in &targets {
                // Discovery, preparation and publication for each file.
                assert_eq!(partials.contains(target), Some(true));
                assert_eq!(partials.names(target).unwrap().len(), 1);
                assert_eq!(partials.remove(target, |_| false), Some(true));
            }
            assert_eq!(partials.size().0, count.min(capacity));
            let misses = count.saturating_sub(capacity);
            // Even well past twice the capacity, demand real hits.
            let budget = (2 * misses).min(count - capacity / 4);
            assert!(
                partials.scans() <= count + pass * budget,
                "{count} directories, pass {pass}: {} scans",
                partials.scans()
            );
        }
    }
}

#[test]
fn interleaving_large_directories_scans_each_only_once() {
    let dir = crate::test_support::tempdir().unwrap();
    let ops = destination_ops(dir.path());
    let partials = &ops.descriptor_session.partials;
    let max_directories = 16;
    let max_names = 64;
    partials.set_limits_for_test(max_directories, max_names);
    // Each directory individually reaches the aggregate cache size.
    let sizes = [max_names - 1, max_names, max_names + 1];
    for n in sizes {
        let folder = dir.path().join(n.to_string());
        fs::create_dir(&folder).unwrap();
        for i in 0..n {
            fs::write(folder.join(format!(".f{i}.syq-tmp.abcdefghijklmnop")), []).unwrap();
        }
    }
    for i in 0..=max_names {
        for n in sizes {
            let target = ops
                .destination_mutation_target(format!("{n}/f{i}").as_bytes())
                .unwrap();
            assert_eq!(partials.contains(&target), Some(i < n));
            if i == 0 {
                // A worker comparing several groups of neighbours in
                // this directory must not age out another worker's scan.
                for _ in 0..1025 {
                    assert_eq!(partials.contains(&target), Some(true));
                }
            }
            if i < n {
                assert_eq!(partials.remove(&target, |_| true), Some(false));
            }
        }
        assert_eq!(partials.scans(), sizes.len());
    }
}

#[test]
fn unavailable_directory_is_not_an_observed_partial_or_an_empty_query() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut ops = destination_ops(dir.path());
    let observe = |ops: &mut FsOps| {
        ops.prepare(
            PartialTarget {
                path: b"later/file",
                id: &[9; 16],
            },
            PrepareOptions {
                size: 1,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: false,
                group: None,
                update: None,
            },
        )
        .unwrap()
    };
    let ask = |ops: &mut FsOps| {
        let request = |path: &[u8], len| ExistingRead {
            path: path.to_vec(),
            len,
            condition: TargetCondition::Any,
        };
        ops.hash_existing_batch(
            64 << 10,
            &[request(b"later/absent", 0), request(b"later/file", 1)],
            0,
        )
    };
    // Without a directory the absence-only query has no usable answer.
    assert!(ask(&mut ops)[0].is_err());
    let parent = dir.path().join("later");
    fs::create_dir(&parent).unwrap();
    fs::write(parent.join("file"), b"a").unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).unwrap();
    let seen = observe(&mut ops);
    let answers = ask(&mut ops);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    // A worker able to read a known file can still compare it even
    // when it cannot list the directory. Neither operation saw a donor.
    assert!(!seen.has_candidates);
    let hash = answers[1].as_ref().unwrap();
    assert!(!hash.partials);
    assert_eq!(hash.hashes.len(), 1);
    assert!(ask(&mut ops)[0].as_ref().is_ok_and(|h| !h.partials));
}

#[test]
fn failed_directory_discovery_is_unknown_and_retried() {
    let dir = crate::test_support::tempdir().unwrap();
    let ops = destination_ops(dir.path());
    fs::create_dir(dir.path().join("later")).unwrap();
    let target = ops.destination_mutation_target(b"later/name").unwrap();
    fs::remove_dir(dir.path().join("later")).unwrap();
    assert_eq!(ops.descriptor_session.partials.contains(&target), None);
    assert_eq!(ops.descriptor_session.partials.size(), (0, 0));
    fs::create_dir(dir.path().join("later")).unwrap();
    fs::write(
        dir.path().join("later/.name.syq-tmp.abcdefghijklmnop"),
        b"donor",
    )
    .unwrap();
    assert_eq!(
        ops.candidate_partials(&target),
        [b"later/.name.syq-tmp.abcdefghijklmnop".to_vec()]
    );
}

#[test]
fn workers_share_complete_partial_lists_and_forget_only_removed_names() {
    let dir = crate::test_support::tempdir().unwrap();
    let owner = destination_ops(dir.path());
    let partials = &owner.descriptor_session.partials;
    let target = owner.destination_mutation_target(b"foo").unwrap();
    for suffix in ["abcdefghijklmnop", "ponmlkjihgfedcba"] {
        fs::write(dir.path().join(format!(".foo.syq-tmp.{suffix}")), b"donor").unwrap();
    }
    fs::write(
        dir.path().join(".foobar.syq-tmp.abcdefghijklmnop"),
        b"other",
    )
    .unwrap();
    fs::write(dir.path().join(".syq-tmp.abcdefghijklmnop"), b"ambiguous").unwrap();
    std::thread::scope(|s| {
        for _ in 0..8 {
            let worker = FsOps::with_descriptor_session(owner.descriptor_session.clone());
            let target = &target;
            s.spawn(move || assert_eq!(worker.candidate_partials(target).len(), 2));
        }
    });
    assert_eq!(partials.size(), (1, 3));
    // Stand in for a live writer that prevents removing the second name.
    assert_eq!(
        partials.remove(&target, |name| name.ends_with(b"abcdefghijklmnop")),
        Some(true)
    );
    let another = FsOps::with_descriptor_session(owner.descriptor_session.clone());
    assert_eq!(
        another.candidate_partials(&target),
        [b".foo.syq-tmp.ponmlkjihgfedcba".to_vec()]
    );
    assert_eq!(partials.remove(&target, |_| true), Some(false));
    assert_eq!(partials.contains(&target), Some(false));
    // A different session still sees the two names left in this fixture.
    assert_eq!(FsOps::new().candidate_partials(&target).len(), 2);
}

#[test]
fn observation_only_prepare_does_not_create_a_sidecar() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let target = dir.join("file");
    let copy_id = [11; 16];
    let partial = partial_path(&target, &copy_id).unwrap();
    let mut operations = destination_ops(&dir);

    let observed = operations
        .prepare(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            PrepareOptions {
                size: 1024,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: false,
                group: None,
                update: None,
            },
        )
        .unwrap();
    assert_eq!(observed.partial_size, None);
    assert!(!partial.exists());

    operations
        .prepare(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            PrepareOptions {
                size: 1024,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    assert!(partial.exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn observation_only_prepare_preserves_unsafe_sidecars() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let target = dir.join("file");
    let copy_id = [12; 16];
    let partial = partial_path(&target, &copy_id).unwrap();
    let external = dir.join("external");
    fs::write(&external, b"sentinel").unwrap();
    let mut operations = destination_ops(&dir);
    let observe = |operations: &mut FsOps| {
        operations
            .prepare(
                PartialTarget {
                    path: b"file",
                    id: &copy_id,
                },
                PrepareOptions {
                    size: 1024,
                    inplace: false,
                    mode: 0o600,
                    attempt: 0,
                    create_if_missing: false,
                    group: None,
                    update: None,
                },
            )
            .unwrap()
    };

    symlink(&external, &partial).unwrap();
    let before = fs::symlink_metadata(&partial).unwrap();
    assert_eq!(observe(&mut operations).partial_size, None);
    let after = fs::symlink_metadata(&partial).unwrap();
    assert!(after.file_type().is_symlink());
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert_eq!(fs::read_link(&partial).unwrap(), external);
    fs::remove_file(&partial).unwrap();

    fs::hard_link(&external, &partial).unwrap();
    let before = fs::symlink_metadata(&partial).unwrap();
    assert_eq!(before.nlink(), 2);
    assert_eq!(observe(&mut operations).partial_size, None);
    let after = fs::symlink_metadata(&partial).unwrap();
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert_eq!(after.nlink(), 2);
    assert_eq!(fs::read(&external).unwrap(), b"sentinel");
    fs::remove_file(&partial).unwrap();

    make_fifo(&partial, 0o600);
    let before = fs::symlink_metadata(&partial).unwrap();
    assert!(before.file_type().is_fifo());
    assert_eq!(observe(&mut operations).partial_size, None);
    let after = fs::symlink_metadata(&partial).unwrap();
    assert!(after.file_type().is_fifo());
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn observation_only_rooted_prepare_preserves_an_unsafe_sidecar() {
    let dir = test_dir();
    let root_path = dir.join("root");
    fs::create_dir_all(&root_path).unwrap();
    let target = root_path.join("file");
    let copy_id = [13; 16];
    let partial = partial_path(&target, &copy_id).unwrap();
    symlink("unsafe-target", &partial).unwrap();
    let before = fs::symlink_metadata(&partial).unwrap();
    let mut operations = FsOps::test_restricted(&root_path);

    let observed = operations
        .prepare(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            PrepareOptions {
                size: 1024,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: false,
                group: None,
                update: None,
            },
        )
        .unwrap();

    assert_eq!(observed.partial_size, None);
    let after = fs::symlink_metadata(&partial).unwrap();
    assert!(after.file_type().is_symlink());
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert_eq!(fs::read_link(&partial).unwrap(), Path::new("unsafe-target"));
    fs::remove_dir_all(&dir).unwrap();
}

/// A filesystem's profile is read when a publication first asks for it, so
/// inspecting a filesystem syq only reads from never reads it: for NFS and
/// CephFS that would read the mount table.
#[cfg(target_os = "linux")]
#[test]
fn a_filesystems_profile_is_read_when_first_asked_for() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = File::open(directory.path()).unwrap();
    let (key, _) = opened_file_system(&file).unwrap();
    assert_eq!(inspect_file_system(&file, key).profile, None);
    let profile = super::fs_caps::profile(&file);
    let cached = file_systems().lock().unwrap()[&key].profile;
    assert!(cached.is_some());
    assert_eq!(super::fs_caps::profile(&file), profile);
}

#[cfg(target_os = "linux")]
#[test]
fn fresh_nfs_partial_is_not_allocated_or_sized_before_writes() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let path = dir.join("partial");
    let file = File::create(&path).unwrap();
    preallocate_new_file(
        &file,
        1024 * 1024,
        FileSystemTraits {
            is_nfs: true,
            ..FileSystemTraits::default()
        },
    )
    .unwrap();
    assert_eq!(file.metadata().unwrap().len(), 0);

    file.write_all_at(b"payload", 1024).unwrap();
    assert_eq!(file.metadata().unwrap().len(), 1031);
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn compressed_btrfs_partial_is_sized_without_reserving_space() {
    let dir = crate::test_support::tempdir().unwrap();
    let file = File::create(dir.path().join("partial")).unwrap();
    super::partial::FALLOCATE_ERRNO.set(Some(libc::ENOSPC));
    super::btrfs::FILE_FLAGS.set(Some(0));
    let result = preallocate_new_file(
        &file,
        1024 * 1024,
        FileSystemTraits {
            btrfs_compression: Some(super::btrfs::Compression::On),
            ..FileSystemTraits::default()
        },
    );
    super::partial::FALLOCATE_ERRNO.set(None);
    super::btrfs::FILE_FLAGS.set(None);
    result.unwrap();
    assert_eq!(file.metadata().unwrap().len(), 1024 * 1024);
    // Some filesystems charge a metadata block even for an entirely sparse file.
    let metadata = file.metadata().unwrap();
    assert!(metadata.blocks() * 512 < metadata.len());
    file.write_all_at(b"payload", 1024).unwrap();
    let mut payload = [0; 7];
    File::open(dir.path().join("partial"))
        .unwrap()
        .read_exact_at(&mut payload, 1024)
        .unwrap();
    assert_eq!(&payload, b"payload");
}

#[cfg(target_os = "linux")]
#[test]
fn ordinary_files_still_report_preallocation_failures() {
    let dir = crate::test_support::tempdir().unwrap();
    for btrfs_compression in [None, Some(super::btrfs::Compression::Off)] {
        let file = File::create(dir.path().join("partial")).unwrap();
        super::partial::FALLOCATE_ERRNO.set(Some(libc::ENOSPC));
        super::btrfs::FILE_FLAGS.set(Some(0));
        let result = preallocate_new_file(
            &file,
            1024 * 1024,
            FileSystemTraits {
                btrfs_compression,
                ..FileSystemTraits::default()
            },
        );
        super::partial::FALLOCATE_ERRNO.set(None);
        super::btrfs::FILE_FLAGS.set(None);
        let error = result.unwrap_err();
        assert!(error.chain().any(|cause| cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.raw_os_error() == Some(libc::ENOSPC))));
        assert_eq!(file.metadata().unwrap().len(), 0);
    }
}

#[test]
fn rooted_root_metadata_updates_once_then_becomes_a_noop() {
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let target = RootedTarget {
        root: Arc::new(Root::open(&dir).unwrap()),
        relative: RelativePath::new(b"").unwrap(),
        label: dir.clone(),
        create_missing_parents: false,
    };
    let current = fs::symlink_metadata(&dir).unwrap();
    let meta = Meta {
        inode_metadata: None,
        mode: current.mode(),
        uid: current.uid(),
        gid: current.gid(),
        mtime: 1_600_000_000,
        mtime_nsec: 0,
    };

    set_meta_rooted(
        &target,
        &meta,
        flags::MODE | flags::TIMES,
        TargetCondition::Any,
        true,
    )
    .unwrap();
    let before = fs::symlink_metadata(&dir).unwrap();
    assert_eq!((before.mtime(), before.mtime_nsec()), (meta.mtime, 0));

    std::thread::sleep(std::time::Duration::from_millis(10));
    set_meta_rooted(
        &target,
        &meta,
        flags::MODE | flags::TIMES,
        TargetCondition::Any,
        true,
    )
    .unwrap();
    let after = fs::symlink_metadata(&dir).unwrap();
    assert_eq!(
        (after.ctime(), after.ctime_nsec()),
        (before.ctime(), before.ctime_nsec())
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn directory_metadata_reaches_only_a_directory() {
    // A file or symlink found where a directory's metadata is to go, such
    // as one someone put there in its place, keeps its own metadata.
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let root = Arc::new(Root::open(&dir).unwrap());
    fs::write(dir.join("planted"), b"planted").unwrap();
    fs::set_permissions(dir.join("planted"), fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink("planted", dir.join("link")).unwrap();
    fs::create_dir(dir.join("directory")).unwrap();
    let planted = fs::symlink_metadata(dir.join("planted")).unwrap();
    let target = |name: &str| RootedTarget {
        root: root.clone(),
        relative: RelativePath::new(name.as_bytes()).unwrap(),
        label: dir.join(name),
        create_missing_parents: false,
    };
    let meta = Meta {
        inode_metadata: None,
        mode: 0o750,
        uid: planted.uid(),
        gid: planted.gid(),
        mtime: 1_500_000_000,
        mtime_nsec: 0,
    };
    let all = flags::MODE | flags::OWNER | flags::GROUP | flags::TIMES;
    for name in ["planted", "link"] {
        let error =
            set_meta_rooted(&target(name), &meta, all, TargetCondition::Any, true).unwrap_err();
        assert!(
            format!("{error:#}").contains("no longer a directory"),
            "{error:#}"
        );
    }
    let after = fs::symlink_metadata(dir.join("planted")).unwrap();
    assert_eq!(after.mode() & 0o7777, 0o644);
    assert_eq!(
        (after.mtime(), after.mtime_nsec()),
        (planted.mtime(), planted.mtime_nsec())
    );
    assert!(fs::symlink_metadata(dir.join("link"))
        .unwrap()
        .file_type()
        .is_symlink());

    set_meta_rooted(&target("directory"), &meta, all, TargetCondition::Any, true).unwrap();
    let directory = fs::symlink_metadata(dir.join("directory")).unwrap();
    assert_eq!(directory.mode() & 0o7777, 0o750);
    assert_eq!(directory.mtime(), 1_500_000_000);
    // Even an already-correct directory must satisfy the supplied condition.
    let error = set_meta_rooted(
        &target("directory"),
        &meta,
        all,
        TargetCondition::Absent,
        true,
    )
    .unwrap_err();
    assert!(is_condition_not_met(&error));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn directory_identity_is_checked_only_where_inode_numbers_are_kept() {
    // The identity the scan found binds a directory's metadata where the
    // filesystem keeps inode numbers. Elsewhere a number can change while
    // the directory stays, so only its type is checked.
    let dir = test_dir();
    fs::create_dir(&dir).unwrap();
    let root = Arc::new(Root::open(&dir).unwrap());
    fs::create_dir(dir.join("directory")).unwrap();
    fs::write(dir.join("planted"), b"planted").unwrap();
    let found = fs::symlink_metadata(dir.join("directory")).unwrap();
    let target = |name: &str| RootedTarget {
        root: root.clone(),
        relative: RelativePath::new(name.as_bytes()).unwrap(),
        label: dir.join(name),
        create_missing_parents: false,
    };
    let meta = Meta {
        inode_metadata: None,
        mode: 0o750,
        uid: found.uid(),
        gid: found.gid(),
        mtime: 1_500_000_000,
        mtime_nsec: 0,
    };
    // A number other than the directory's, as a filesystem that renumbers
    // reports it.
    let renumbered = TargetCondition::Matches {
        dev: found.dev(),
        ino: found.ino() + 1,
    };
    let apply = |name| set_meta_rooted(&target(name), &meta, flags::MODE, renumbered, true);
    root.assume_profile_for_test(Profile::LOCAL);
    assert!(apply("directory").is_err());
    root.assume_profile_for_test(Profile {
        link_counts_trusted: false,
        ..Profile::LOCAL
    });
    apply("directory").unwrap();
    let directory = fs::symlink_metadata(dir.join("directory")).unwrap();
    assert_eq!(directory.mode() & 0o7777, 0o750);
    let error = apply("planted").unwrap_err();
    assert!(
        format!("{error:#}").contains("no longer a directory"),
        "{error:#}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn compact_partial_name_is_recognized() {
    let name = OsStr::from_bytes(b".syq-tmp.aaaaaaaaaaaaaaaa");
    assert!(is_partial_name(name));
    assert!(!is_partial_name(OsStr::from_bytes(b".syq-tmp.notes")));

    let id = [9u8; 16];
    let parent_len = libc::PATH_MAX as usize - 27;
    let final_path = PathBuf::from("a".repeat(parent_len)).join("x");
    let partial = partial_path(&final_path, &id).unwrap();
    assert_eq!(partial.file_name().unwrap().as_bytes().len(), 25);
    assert!(is_partial_name(partial.file_name().unwrap()));

    let too_deep = PathBuf::from("a".repeat(parent_len + 1)).join("x");
    assert!(partial_path(&too_deep, &id).is_err());
}

#[test]
fn shared_block_hasher_handles_short_readers_consistently() {
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let mut data = vec![b'a'; block];
    data.extend(vec![b'b'; block]);
    data.extend(b"tail");
    let hashes = hash_reader(&mut &data[..], block as u64, (block * 4) as u64).unwrap();
    assert_eq!(
        hashes,
        vec![
            content_digest(&vec![b'a'; block]),
            content_digest(&vec![b'b'; block]),
            content_digest(b"tail"),
            content_digest(b""),
        ]
    );
    assert!(hash_reader(&mut &b"x"[..], 0, 1).is_err());
    assert!(hash_reader(&mut &b"x"[..], 1, 1).is_err());
}

#[test]
fn block_comparisons_reuse_bounded_reads_across_short_and_full_blocks() {
    use crate::hashing::HashAlgorithm::{Blake3, Md5, Sha256, Xxh3};

    struct ShortReads<'a>(&'a [u8]);
    impl Read for ShortReads<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            assert!(buf.len() <= HASH_READ_BYTES);
            let n = buf.len().min(17_003);
            self.0.read(&mut buf[..n])
        }
    }

    let data: Vec<_> = (0..3 * HASH_READ_BYTES + 47)
        .map(|n| (n % 251) as u8)
        .collect();
    for algorithm in [Blake3, Sha256, Md5, Xxh3] {
        let mut ops = FsOps::new();
        ops.hash_policy.algorithm = algorithm;
        // The largest permitted block must work even when only part of it
        // exists. Follow it with other files on the same connection.
        let block = crate::proto::MAX_HASH_BLOCK_BYTES;
        let hashes = ops
            .hash_reader(&mut ShortReads(&data), block, 2 * block, HASH_READ_BYTES)
            .unwrap();
        assert_eq!(hashes, [algorithm.hash(&data), algorithm.hash(&[])]);
        let scratch = ops.read_buffer.as_ref().unwrap();
        assert!(scratch.capacity() <= HASH_READ_BYTES);
        let address = scratch.as_ptr();
        for block in [HASH_READ_BYTES - 1, HASH_READ_BYTES, HASH_READ_BYTES + 1] {
            let mut reader = ShortReads(&data);
            let len = data.len() - 13;
            let hashes = ops
                .hash_reader(&mut reader, block as u64, len as u64, HASH_READ_BYTES)
                .unwrap();
            let expected: Vec<_> = data[..len]
                .chunks(block)
                .map(|p| algorithm.hash(p))
                .collect();
            assert_eq!(
                hashes, expected,
                "{algorithm:?} with {block} bytes per block"
            );
            assert_eq!(reader.0, &data[len..]);
            assert_eq!(ops.read_buffer.as_ref().unwrap().as_ptr(), address);
        }
    }
}

#[test]
fn block_comparisons_bound_reads_even_when_a_larger_range_buffer_is_available() {
    let mut ops = FsOps::new();
    let range = vec![37; 4 * HASH_READ_BYTES];
    let address = range.as_ptr();
    ops.reuse_read_buffer(range);

    let data = vec![91; 2 * HASH_READ_BYTES + 1];
    let block = data.len() as u64;
    let mut reader = &data[..];
    assert_eq!(
        ops.hash_reader(&mut reader, block, block, HASH_READ_BYTES)
            .unwrap(),
        [content_digest(&data)]
    );
    assert_eq!(ops.read_buffer.as_ref().unwrap().as_ptr(), address);
    assert!(ops.read_buffer.as_ref().unwrap()[HASH_READ_BYTES..]
        .iter()
        .all(|&b| b == 37));
    ops.release_read_buffer();
    assert!(ops.read_buffer.is_none());
}

#[test]
fn block_comparisons_start_at_the_requested_file_offset() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("source");
    let block = 2 * NETWORK_HASH_READ_BYTES;
    let data: Vec<_> = (0..2 * block + 123).map(|i| (i % 251) as u8).collect();
    fs::write(&path, &data).unwrap();
    let mut ops = FsOps::new();
    // A clone of the cached file shares its cursor with the comparison.
    let key = ops.cache_source_path(&path, 0).unwrap();
    let mut cached = ops.cached_clone(key.location, 0, false).unwrap().unwrap();
    cached.seek(SeekFrom::Start(17)).unwrap();
    let expected = [
        content_digest(&data[block..2 * block]),
        content_digest(&data[2 * block..]),
        content_digest(&[]),
    ];
    let hashes = ops
        .hash_blocks(
            HashTarget {
                path: path.as_os_str().as_bytes(),
                source: None,
            },
            HashOptions {
                off: block as u64,
                which: Which::Final,
                block: block as u64,
                len: 3 * block as u64,
                attempt: 0,
            },
            &[1; 16],
        )
        .unwrap();
    assert_eq!(hashes, expected);
    assert_eq!(cached.stream_position().unwrap(), 17);
    // Check the limit selected for the actual mount, then exercise both sizes.
    #[cfg(target_os = "linux")]
    let expected_limit = match opened_file_system(&cached) {
        Ok((_, fs)) if fs.network => NETWORK_HASH_READ_BYTES,
        _ => HASH_READ_BYTES,
    };
    #[cfg(not(target_os = "linux"))]
    let expected_limit = NETWORK_HASH_READ_BYTES;
    assert_eq!(ops.read_buffer.as_ref().unwrap().len(), expected_limit);
    for limit in [HASH_READ_BYTES, NETWORK_HASH_READ_BYTES] {
        let hashes = ops
            .hash_reader(&mut &data[block..], block as u64, 3 * block as u64, limit)
            .unwrap();
        assert_eq!(hashes, expected);
        assert!(ops.read_buffer.as_ref().unwrap().len() >= limit);
    }
}

#[test]
fn compression_can_borrow_a_range_buffer_after_comparison() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("source");
    let bytes = vec![7; 256 << 10];
    fs::write(&path, &bytes).unwrap();
    let mut ops = FsOps::new();
    ops.compress_ranges = true;
    let len = bytes.len() as u64;
    ops.hash_reader(&mut &bytes[..], len, len, HASH_READ_BYTES)
        .unwrap();

    let Response::Block { data, hash, .. } = ops
        .read_range(path.as_os_str().as_bytes(), None, 0, 0, len as u32)
        .unwrap()
    else {
        panic!("expected a dense read")
    };
    assert_eq!(&*data, &bytes[..]);
    let request = Request::WriteRange {
        path: b"file".to_vec(),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        hash,
        data,
    };
    let mut wire = Vec::new();
    let buffer = crate::proto::FrameWriter::with_preamble_written(&mut wire, true)
        .write_request(request)
        .unwrap()
        .unwrap();
    // The compressed payload, after the frame length and codec, must have
    // been written into the allocation returned to the next range read.
    assert_ne!(wire[4], 0);
    assert!(buffer.starts_with(&wire[5..]));
}

#[test]
fn content_digest_is_full_blake3() {
    assert_eq!(
        content_digest(b""),
        [
            0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
            0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
            0xe4, 0x1f, 0x32, 0x62,
        ]
    );
}

#[test]
fn source_workers_adopt_registered_descriptor_after_path_replacement() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("original"), b"original").unwrap();
    let identity = fs::metadata(&selected).unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&crate::test_support::register_source_roots(&[&selected], 0));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    let id = roots[0].selection.root();

    let moved = temporary.path().join("moved");
    let replacement = temporary.path().join("replacement");
    fs::rename(&selected, &moved).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::write(replacement.join("replacement"), b"replacement").unwrap();
    std::os::unix::fs::symlink(&replacement, &selected).unwrap();

    let mut shared = FsOps::with_descriptor_session(session);
    shared.initialize_sources(&roots).unwrap();
    let mut fresh = FsOps::new();
    fresh.initialize_sources(&roots).unwrap();
    for worker in [&mut shared, &mut fresh] {
        let adopted = worker.source_root_identity(id).unwrap();
        assert_eq!((adopted.dev, adopted.ino), (identity.dev(), identity.ino()));
        let original = roots[0].selection.join(b"original").unwrap();
        let response = worker.handle(&Request::StatMany {
            paths: vec![selected.join("original").as_os_str().as_bytes().to_vec()],
            sources: Some(vec![original]),
            follow: false,
        });
        assert!(matches!(response, Response::Stats(stats) if stats[0].is_some()));
        let replacement = roots[0].selection.join(b"replacement").unwrap();
        let response = worker.handle(&Request::StatMany {
            paths: vec![selected.join("replacement").as_os_str().as_bytes().to_vec()],
            sources: Some(vec![replacement]),
            follow: false,
        });
        assert!(matches!(response, Response::Stats(stats) if stats[0].is_none()));
    }
    assert_ne!(
        (
            fs::metadata(&replacement).unwrap().dev(),
            fs::metadata(&replacement).unwrap().ino()
        ),
        (identity.dev(), identity.ino())
    );
}

#[cfg(target_os = "linux")]
#[test]
fn destination_worker_claims_copy_sources_from_the_foreign_session() {
    let temporary = crate::test_support::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    fs::write(source.join("file"), b"source").unwrap();
    fs::write(destination.join("file"), b"destination").unwrap();

    let source_session = DescriptorSessionSlot::default();
    let mut source_control = FsOps::with_descriptor_session(source_session);
    let response =
        source_control.handle(&crate::test_support::register_source_roots(&[&source], 1));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };

    // Initialize an unrelated endpoint session so the copy worker cannot
    // accidentally clone the source root from its own registry.
    let destination_session = DescriptorSessionSlot::default();
    destination_session
        .register(File::open(&destination).unwrap())
        .unwrap();
    let mut worker = FsOps::with_descriptor_session(destination_session);
    worker.destination_root = Some(Arc::new(Root::open(&destination).unwrap()));
    worker.destination_prefix = Some(b".".to_vec());
    worker.initialize_copy_sources(&roots).unwrap();

    assert_eq!(worker.source_roots.len(), 1);
    assert_eq!(
        worker.source_root_identity(roots[0].selection.root()),
        source_control.source_root_identity(roots[0].selection.root())
    );
    let response = worker.handle(&Request::FileHash {
        path: b"file".to_vec(),
        source: None,
    });
    assert!(
        matches!(response, Response::FileHash { size: 11, hash } if hash == content_digest(b"destination"))
    );
}

/// What a receiver claimed for one copy worker serves the others, but no
/// connection that may only have sources of the receiver's own session, and
/// nobody once that session is closed.
#[cfg(target_os = "linux")]
#[test]
fn foreign_sources_are_shared_among_copy_workers_only() {
    let temporary = crate::test_support::tempdir().unwrap();
    let source_session = DescriptorSessionSlot::default();
    let mut source_control = FsOps::with_descriptor_session(source_session.clone());
    let request = crate::test_support::register_source_roots(&[temporary.path()], 1);
    let Response::SourceRootsRegistered(roots) = source_control.handle(&request) else {
        panic!("the source was not registered");
    };
    let session = DescriptorSessionSlot::default();
    let root = File::open(temporary.path()).unwrap();
    session.register(root).unwrap();
    let connect = || {
        let mut worker = FsOps::with_descriptor_session(session.clone());
        worker.destination_root = Some(Arc::new(Root::open(temporary.path()).unwrap()));
        worker.initialize_copy_sources(&roots).map(|()| worker)
    };
    let [first, second] = [(); 2].map(|()| connect().unwrap().source_roots);
    assert!(Arc::ptr_eq(&first, &second));
    let mut reader = FsOps::with_descriptor_session(session.clone());
    assert!(reader.initialize_sources(&roots).is_err());
    session.close();
    let kept = || session.sources.0.lock().unwrap().is_some();
    assert!(!kept());
    let late = connect().unwrap().source_roots;
    assert!(!Arc::ptr_eq(&first, &late) && !kept());
    source_session.close();
    assert!(connect().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn copy_worker_claims_every_named_source_over_one_broker_connection() {
    let temporary = crate::test_support::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    let files: Vec<_> = (0..20)
        .map(|index| {
            let file = source.join(format!("f{index}"));
            fs::write(&file, b"source").unwrap();
            file
        })
        .collect();
    let source_session = DescriptorSessionSlot::default();
    let mut source_control = FsOps::with_descriptor_session(source_session.clone());
    let response = source_control.handle(&crate::test_support::register_source_roots(&files, 1));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    assert!(roots.iter().all(|root| root.leaf_ticket.is_some()));

    let destination_session = DescriptorSessionSlot::default();
    destination_session
        .register(File::open(&destination).unwrap())
        .unwrap();
    let mut worker = FsOps::with_descriptor_session(destination_session);
    worker.destination_root = Some(Arc::new(Root::open(&destination).unwrap()));
    worker.destination_prefix = Some(b".".to_vec());
    // Each source's directory and exact file: 40 claims, one connection.
    let opened = source_session.broker_connections();
    worker.initialize_copy_sources(&roots).unwrap();
    assert_eq!(source_session.broker_connections() - opened, 1);
    assert_eq!(worker.source_roots.len(), files.len());
}

#[test]
fn source_initialization_rejects_mismatched_bad_and_excess_roots_atomically() {
    let temporary = crate::test_support::tempdir().unwrap();
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&crate::test_support::register_source_roots(
        &[&first, &second],
        0,
    ));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };

    let mut mismatched = roots[0].clone();
    mismatched.selection = roots[1].selection.clone();
    let mut worker = FsOps::with_descriptor_session(session.clone());
    assert!(worker.initialize_sources(&[mismatched]).is_err());
    assert!(worker.source_roots.is_empty());

    let mut malformed = roots[0].clone();
    malformed.expected_leaf = Some(SourceLeafIdentity {
        dev: 1,
        ino: 2,
        file_type: 0,
        symlink_target: None,
        symlink_atime: None,
    });
    assert!(worker.initialize_sources(&[malformed]).is_err());
    assert!(worker.source_roots.is_empty());

    session.close();
    assert!(worker.initialize_sources(&roots).is_err());
    assert!(worker.source_roots.is_empty());

    let excess = vec![roots[0].clone(); MAX_SOURCE_ROOTS + 1];
    let error = worker.initialize_sources(&excess).unwrap_err();
    assert!(
        error.to_string().contains("sources, more than"),
        "{error:#}"
    );
    assert!(worker.source_roots.is_empty());
}

#[test]
fn source_initialization_rejects_missing_mistyped_and_cross_session_leaf_tickets() {
    let temporary = crate::test_support::tempdir().unwrap();
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    fs::write(&first, b"first").unwrap();
    fs::write(&second, b"second").unwrap();
    let register = |control: &mut FsOps, path: &Path| {
        let response = control.handle(&crate::test_support::register_source_roots(&[&path], 0));
        let Response::SourceRootsRegistered(roots) = response else {
            panic!("unexpected source registration response: {response:?}")
        };
        roots.into_iter().next().unwrap()
    };

    let mut first_control = FsOps::new();
    let first_root = register(&mut first_control, &first);
    let mut second_control = FsOps::new();
    let second_root = register(&mut second_control, &second);
    assert_eq!(
        first_root.selection.root(),
        second_root.selection.root(),
        "independent registries should exercise coincident numeric IDs"
    );

    let mut worker = FsOps::new();
    let mut missing = first_root.clone();
    missing.leaf_ticket = None;
    assert!(worker.initialize_sources(&[missing]).is_err());
    assert!(worker.source_roots.is_empty());

    let mut mistyped = first_root.clone();
    mistyped.leaf_ticket = Some(mistyped.ticket.clone());
    assert!(worker.initialize_sources(&[mistyped]).is_err());
    assert!(worker.source_roots.is_empty());

    let mut nested = first_root.clone();
    nested.selection =
        RegisteredPath::new(nested.selection.root(), b"nested/leaf".to_vec()).unwrap();
    assert!(worker.initialize_sources(&[nested]).is_err());
    assert!(worker.source_roots.is_empty());

    let mut impossible_target = first_root.clone();
    impossible_target
        .expected_leaf
        .as_mut()
        .unwrap()
        .symlink_target = Some(b"not-a-regular-file-property".to_vec());
    assert!(worker.initialize_sources(&[impossible_target]).is_err());
    assert!(worker.source_roots.is_empty());

    let mut cross_session_pair = first_root.clone();
    cross_session_pair.leaf_ticket = second_root.leaf_ticket.clone();
    assert!(worker.initialize_sources(&[cross_session_pair]).is_err());
    assert!(worker.source_roots.is_empty());

    // All roots in one Hello must come from the same endpoint session,
    // even when each root/leaf pair is internally consistent.
    assert!(worker
        .initialize_sources(&[first_root, second_root])
        .is_err());
    assert!(worker.source_roots.is_empty());
}

#[test]
fn independent_source_worker_keeps_exact_object_after_control_and_broker_close() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    fs::write(&selected, b"original").unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&crate::test_support::register_source_roots(&[&selected], 1));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    let expected = roots[0].expected_leaf.clone().unwrap();

    // An empty slot exercises the independent-worker broker claim path.
    let mut worker = FsOps::new();
    worker.initialize_sources(&roots).unwrap();
    drop(control);
    session.close();

    let original = temporary.path().join("original-unlinked");
    fs::rename(&selected, &original).unwrap();
    fs::remove_file(&original).unwrap();
    fs::write(&selected, b"replacement").unwrap();
    let held = worker.source_roots[&roots[0].selection.root()]
        ._leaf_object
        .as_ref()
        .unwrap()
        .metadata()
        .unwrap();
    assert_eq!((held.dev(), held.ino()), (expected.dev, expected.ino));
    assert_eq!(held.nlink(), 0);

    let response = worker.handle(&Request::StatMany {
        paths: vec![selected.as_os_str().as_bytes().to_vec()],
        sources: Some(vec![roots[0].selection.clone()]),
        follow: false,
    });
    assert!(matches!(
        response,
        Response::EndpointError(error) if error.message.contains("registered source leaf changed identity")
    ));
}

#[test]
fn repeated_source_registration_keeps_the_original_root_and_leaf_pin() {
    let temporary = crate::test_support::tempdir().unwrap();
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    fs::write(&first, b"first").unwrap();
    fs::write(&second, b"second").unwrap();
    let mut control = FsOps::new();
    let register = |path: &Path| crate::test_support::register_source_roots(&[&path], 0);
    let response = control.handle(&register(&first));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    let original_id = roots[0].selection.root();
    let expected = roots[0].expected_leaf.clone().unwrap();
    assert_eq!(control.source_roots.len(), 1);
    assert!(control.source_roots[&original_id]._leaf_object.is_some());

    let response = control.handle(&register(&second));
    assert!(matches!(
        response,
        Response::EndpointError(error) if error.message.contains("already registered")
    ));
    assert_eq!(control.source_roots.len(), 1);
    let pin = control.source_roots[&original_id]
        ._leaf_object
        .as_ref()
        .unwrap();
    let metadata = pin.metadata().unwrap();
    assert_eq!(
        (metadata.dev(), metadata.ino()),
        (expected.dev, expected.ino)
    );

    let response = control.handle(&Request::StatMany {
        paths: vec![first.as_os_str().as_bytes().to_vec()],
        sources: Some(vec![roots[0].selection.clone()]),
        follow: false,
    });
    assert!(matches!(response, Response::Stats(stats) if stats[0].is_some()));
}

#[test]
fn source_stat_enforces_exact_leaf_authority_and_ignores_parallel_path() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    fs::write(&selected, b"selected").unwrap();
    fs::write(temporary.path().join("sibling"), b"sibling").unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&crate::test_support::register_source_roots(&[&selected], 0));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    assert_eq!(roots[0].selection.relative(), b"selected");
    assert!(roots[0].expected_leaf.is_some());
    assert!(control.source_roots[&roots[0].selection.root()]
        ._leaf_object
        .is_some());

    let mut worker = FsOps::with_descriptor_session(session);
    worker.initialize_sources(&roots).unwrap();
    let response = worker.handle(&Request::StatMany {
        // A contradictory display spelling cannot redirect the registered
        // selected leaf.
        paths: vec![temporary
            .path()
            .join("sibling")
            .as_os_str()
            .as_bytes()
            .to_vec()],
        sources: Some(vec![roots[0].selection.clone()]),
        follow: false,
    });
    assert!(matches!(response, Response::Stats(stats) if stats[0].is_some()));

    let sibling = RegisteredPath::new(roots[0].selection.root(), b"sibling".to_vec()).unwrap();
    let response = worker.handle(&Request::StatMany {
        paths: vec![temporary
            .path()
            .join("sibling")
            .as_os_str()
            .as_bytes()
            .to_vec()],
        sources: Some(vec![sibling]),
        follow: false,
    });
    assert!(
        matches!(response, Response::EndpointError(error) if error.message.contains("does not authorize"))
    );

    let response = worker.handle(&Request::StatMany {
        paths: vec![selected.as_os_str().as_bytes().to_vec()],
        sources: None,
        follow: false,
    });
    assert!(
        matches!(response, Response::EndpointError(error) if error.message.contains("omitted"))
    );

    fs::rename(&selected, temporary.path().join("selected-original")).unwrap();
    fs::write(&selected, b"replacement").unwrap();
    let response = worker.handle(&Request::StatMany {
        paths: vec![selected.as_os_str().as_bytes().to_vec()],
        sources: Some(vec![roots[0].selection.clone()]),
        follow: false,
    });
    assert!(matches!(
        response,
        Response::EndpointError(error) if error.message.contains("registered source leaf changed identity")
    ));
}

#[test]
fn source_scan_rejects_a_replaced_exact_symlink() {
    let temporary = crate::test_support::tempdir().unwrap();
    fs::write(temporary.path().join("target-a"), b"a").unwrap();
    fs::write(temporary.path().join("target-b"), b"b").unwrap();
    let selected = temporary.path().join("selected");
    std::os::unix::fs::symlink("target-a", &selected).unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session);
    let response = control.handle(&crate::test_support::register_source_roots(&[&selected], 0));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    assert!(control.source_roots[&roots[0].selection.root()]
        ._leaf_object
        .is_some());

    let mut worker = FsOps::new();
    worker.initialize_sources(&roots).unwrap();
    fs::rename(&selected, temporary.path().join("selected-original")).unwrap();
    std::os::unix::fs::symlink("target-b", &selected).unwrap();
    let source = worker
        .source_scan_root(Some(&roots[0].selection))
        .unwrap()
        .unwrap();
    let error = crate::scan::scan_descriptor(
        source.root,
        &source.relative,
        source.expected_leaf,
        false,
        false,
        &[],
        false,
        &mut |_| Ok(()),
        &mut |_| Ok(()),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("registered source leaf changed identity"),
        "{error:#}"
    );
}

#[test]
fn exact_symlink_scan_uses_the_descriptor_bound_raw_target_snapshot() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    let target = OsString::from_vec(b"raw-target-\xff".to_vec());
    symlink(Path::new(&target), &selected).unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session);
    let response = control.handle(&crate::test_support::register_source_roots(&[&selected], 1));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    assert_eq!(
        roots[0]
            .expected_leaf
            .as_ref()
            .unwrap()
            .symlink_target
            .as_deref(),
        Some(target.as_bytes())
    );

    let mut worker = FsOps::new();
    worker.initialize_sources(&roots).unwrap();
    // Temporarily replace the name, then restore the original symlink
    // object. The emitted target belongs to that pinned object; discovery
    // never obtains it with readlinkat(parent, name).
    let original = temporary.path().join("selected-original");
    fs::rename(&selected, &original).unwrap();
    symlink("different-target", &selected).unwrap();
    fs::remove_file(&selected).unwrap();
    fs::rename(&original, &selected).unwrap();

    let source = worker
        .source_scan_root(Some(&roots[0].selection))
        .unwrap()
        .unwrap();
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
            entries.extend(batch);
            Ok(())
        },
        &mut |_| Ok(()),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind, Kind::Symlink);
    assert_eq!(entries[0].link.as_deref(), Some(target.as_bytes()));
}

#[test]
fn metadata_parent_cache_distinguishes_opened_roots_with_same_inode() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    fs::create_dir(base.join("parent")).unwrap();
    fs::write(base.join("parent/file"), b"old").unwrap();
    let first = Arc::new(Root::open(base).unwrap());
    let second = Arc::new(Root::open(base).unwrap());
    assert_eq!(first.identity(), second.identity());
    let mut parent = None;
    assert_eq!(
        stat_with_parent(&first, &mut parent, b"parent/file")
            .unwrap()
            .size,
        3
    );
    // Force the held parent to differ from a fresh lookup without requiring
    // mount privileges. The second opened root must start a new lookup even
    // though its device/inode match: bind-mount views can differ this way too.
    fs::rename(base.join("parent"), base.join("old-parent")).unwrap();
    fs::create_dir(base.join("parent")).unwrap();
    fs::write(base.join("parent/file"), b"replacement").unwrap();
    assert_eq!(
        stat_with_parent(&second, &mut parent, b"parent/file")
            .unwrap()
            .size,
        11
    );
    // The second root keeps its own parent pinned across sibling lookups.
    fs::rename(base.join("parent"), base.join("second-parent")).unwrap();
    fs::create_dir(base.join("parent")).unwrap();
    fs::write(base.join("parent/file"), b"new").unwrap();
    assert_eq!(
        stat_with_parent(&second, &mut parent, b"parent/file")
            .unwrap()
            .size,
        11
    );
}

/// As the test above, for the inode metadata of files from several roots.
#[test]
fn inode_metadata_reads_distinguish_opened_roots_with_same_inode() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    let replace_parent = |to: &str, contents: &[u8]| {
        if base.join("parent").exists() {
            fs::rename(base.join("parent"), base.join(to)).unwrap();
        }
        fs::create_dir(base.join("parent")).unwrap();
        fs::write(base.join("parent/file"), contents).unwrap();
    };
    replace_parent("", b"old");
    let first = Root::open(base).unwrap();
    let second = Root::open(base).unwrap();
    assert_eq!(first.identity(), second.identity());
    let path = RelativePath::new(b"parent/file").unwrap();
    let mut held = None;
    let mut size = |root: &Root| {
        let file = root.open_metadata_held(&path, &mut held).unwrap();
        file.metadata().unwrap().len()
    };
    assert_eq!(size(&first), 3);
    // Without mount privileges, a replaced directory stands in for a bind
    // mount that shows another one there.
    replace_parent("old-parent", b"replacement");
    assert_eq!(size(&first), 3);
    assert_eq!(size(&second), 11);
}

#[test]
fn metadata_chunk_pins_parent_and_new_request_resolves_replacement() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    fs::create_dir(base.join("parent")).unwrap();
    fs::write(base.join("parent/file"), b"original").unwrap();
    symlink("original-target", base.join("parent/link")).unwrap();
    let root = Arc::new(Root::open(base).unwrap());
    let mut parent = None;
    let original = stat_with_parent(&root, &mut parent, b"parent/file").unwrap();
    fs::rename(base.join("parent"), base.join("moved")).unwrap();
    fs::create_dir(base.join("parent")).unwrap();
    fs::write(base.join("parent/file"), b"replacement").unwrap();
    symlink("replacement-target", base.join("parent/link")).unwrap();
    assert_eq!(
        stat_with_parent(&root, &mut parent, b"parent/file")
            .unwrap()
            .ino,
        original.ino
    );
    assert_eq!(
        stat_with_parent(&root, &mut parent, b"parent/link")
            .unwrap()
            .link
            .as_deref(),
        Some(b"original-target".as_slice())
    );
    let mut ops = FsOps::new();
    ops.destination_root = Some(root);
    let paths = vec![b"parent/file".to_vec(), b"parent/link".to_vec()];
    let entries = ops.stat_many(&paths, false);
    assert_ne!(entries[0].as_ref().unwrap().ino, original.ino);
    assert_eq!(
        entries[1].as_ref().unwrap().link.as_deref(),
        Some(b"replacement-target".as_slice())
    );
    fs::remove_dir_all(base.join("parent")).unwrap();
    symlink("moved", base.join("parent")).unwrap();
    assert!(ops.stat_many(&paths, false).iter().all(Option::is_none));
}

#[test]
fn metadata_chunks_keep_input_order_and_do_not_reuse_a_different_parent() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    for directory in ["a", "b"] {
        fs::create_dir(base.join(directory)).unwrap();
        fs::write(base.join(directory).join("file"), directory.as_bytes()).unwrap();
    }
    let root = Arc::new(Root::open(base).unwrap());
    let mut ops = FsOps::new();
    ops.destination_root = Some(root.clone());
    // Exercise raw filename bytes only where the filesystem accepts them.
    let raw_path = if crate::test_support::filesystem_accepts_non_utf8_names() {
        b"a/raw-\xff".as_slice()
    } else {
        b"a/raw-plain".as_slice()
    };
    fs::write(base.join(OsStr::from_bytes(raw_path)), b"raw").unwrap();
    let names = [
        b"a/file".as_slice(),
        b"a/missing",
        b"b/file",
        b"absent/file",
        b"a",
        b"",
        b"../a/file",
        b"a//file",
        b"/a",
        b"/a/file",
        b"/",
        b"a/.",
        b"a/..",
        b"a/file/",
        b"a\0/file",
        b"a/f\0",
        raw_path,
    ];
    let paths: Vec<_> = names
        .iter()
        .cycle()
        .take(1024)
        .map(|p| p.to_vec())
        .collect();
    let expected: Vec<_> = paths
        .iter()
        .map(|path| {
            let relative = RelativePath::new(path).ok()?;
            let metadata = root.metadata(&relative).ok()?;
            rooted_entry(&root, &relative, Vec::new(), metadata).ok()
        })
        .collect();
    let actual = ops.stat_many(&paths, false);
    assert_eq!(
        serde_json::to_value(actual).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

fn checked_metadata_batch_threads(items: &[usize]) -> Vec<std::thread::ThreadId> {
    let observations = parallel_map(items, |&index| {
        let thread = std::thread::current();
        (
            index,
            thread.id(),
            thread.name().map(str::to_owned),
            rayon::current_num_threads(),
        )
    });
    // Assert on the calling test thread so diagnostics reach this test's
    // capture buffer, regardless of which test initialized the static pool.
    assert_eq!(observations.len(), items.len());
    // Catch accidentally selecting a single-thread or host-sized pool.
    // Its size is static within the batch, so inspect it only once.
    assert_eq!(
        observations[0].3, PAR_THREADS,
        "metadata pool must retain its configured parallelism"
    );
    observations
        .into_iter()
        .zip(items)
        .map(|((index, thread, name, _), expected)| {
            assert_eq!(index, *expected);
            // Catch bypassing the dedicated metadata pool.
            assert!(
                name.as_deref()
                    .is_some_and(|name| name.starts_with("syq-metadata-")),
                "unexpected metadata thread name: {name:?}"
            );
            thread
        })
        .collect()
}

#[test]
fn small_metadata_batches_run_inline() {
    let caller = std::thread::current().id();
    assert_eq!(
        parallel_map(&[(); PAR_MIN - 1], |_| std::thread::current().id()),
        vec![caller; PAR_MIN - 1]
    );
}

#[test]
fn short_batches_run_in_parallel_on_a_network_filesystem() {
    // Each operation waits until all of them have started, so the batch can
    // only finish if they run at once.
    let started = (Mutex::new(0), std::sync::Condvar::new());
    let together = |count: usize| {
        let (mutex, changed) = &started;
        let mut arrived = mutex.lock().unwrap();
        *arrived += 1;
        changed.notify_all();
        let (_arrived, waited) = changed
            .wait_timeout_while(arrived, std::time::Duration::from_secs(30), |arrived| {
                *arrived < count
            })
            .unwrap();
        !waited.timed_out()
    };
    let network = parallel_minimum(true);
    assert!(parallel_map_from(network, &[(); 3], |_| together(3))
        .into_iter()
        .all(|met| met));
    // Directories in different parents are created at once as well.
    let ops: Vec<Op> = ["a", "b", "c", "d"]
        .iter()
        .map(|parent| Op::Mkdir {
            path: format!("{parent}/new").into_bytes(),
            mode: 0o755,
            condition: TargetCondition::Any,
        })
        .collect();
    let selected: Vec<usize> = (0..ops.len()).collect();
    *started.0.lock().unwrap() = 0;
    assert!(
        parallel_by_directory(network, &ops, &selected, |_| together(4))
            .into_iter()
            .all(|met| met)
    );
    // A local filesystem keeps a short batch on the calling thread.
    let caller = std::thread::current().id();
    assert_eq!(
        parallel_map_from(parallel_minimum(false), &[(); 3], |_| std::thread::current(
        )
        .id()),
        vec![caller; 3]
    );
}

#[test]
fn short_destination_batches_run_in_parallel_only_on_a_network_filesystem() {
    let dir = test_dir();
    fs::create_dir_all(dir.join("a")).unwrap();
    let paths: Vec<PathBytes> = (0..40).map(|i| format!("a/f{i}").into_bytes()).collect();
    let mut ops = FsOps::test_destination(&dir);
    let minimum = |ops: &mut FsOps, count: usize| {
        ops.destination_parallel_minimum(count, paths[..count].iter().map(Vec::as_slice))
    };
    // A local destination keeps short lookups and changes on one thread.
    assert_eq!(minimum(&mut ops, 3), PAR_MIN);
    let mut network = FsOps::test_destination(&dir);
    network
        .destination_root
        .as_ref()
        .unwrap()
        .assume_network_file_system_for_test();
    assert_eq!(minimum(&mut network, 3), 2);
    // A long batch runs in parallel anyway, but only there from the start.
    assert_eq!(minimum(&mut ops, 40), PAR_MIN);
    assert_eq!(minimum(&mut network, 40), 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_metadata_pool_starts_only_for_what_takes_a_while() {
    let start = POOL_START;
    let starts = |spent, done, left| starts_pool(Duration::ZERO, spent, done, left);
    // The first ones show that the rest take as long as starting it.
    assert!(starts(start / 100, 10, 1000));
    assert!(!starts(start / 100, 10, 999));
    assert!(!starts(start / 100, 7, 4096));
    // One that takes a while is enough, but not a wait before it.
    assert!(starts(start / 4, 1, 4));
    assert!(!starts(start / 4, 1, 3));
    assert!(!starts(start, 1, 1));
    assert!(!starts(start, 0, 4096));
    // Many short batches come to as much as a long one, but the pool does not
    // help with one that takes no time.
    assert!(starts_pool(start / 2, start / 100, 10, 500));
    assert!(!starts_pool(start / 2, start / 100, 10, 499));
    assert!(starts_pool(start, start / 100, 10, 250));
    assert!(!starts_pool(start, start / 100, 10, 249));
    // Where the first ones took no time and the rest do, it starts after as
    // long as starting it takes.
    for (cached, slow, each) in [(800, 200, 100), (160, 32, 500), (28, 4, 6000)] {
        let each = Duration::from_micros(each);
        let spent = |done: u32| {
            Duration::from_micros(done.min(cached).into()) + each * done.saturating_sub(cached)
        };
        let all = cached + slow;
        let alone =
            (0..all).find(|&done| starts(spent(done), done as usize, (all - done) as usize));
        let alone = alone.expect("the pool starts");
        assert!(alone > cached && spent(alone) < start + each, "{alone}");
    }
    // The calling thread does the first ones, each once and in order, and
    // leaves the rest.
    let items: Vec<usize> = (0..100).collect();
    for most in [0, 1, 40, 99, 100, 101] {
        let mut calls = 0;
        let count = |&item: &usize| {
            calls += 1;
            (item, calls)
        };
        let (done, rest) = map_until(|done, left| done == most && left > 0, &items, count);
        let here = most.min(items.len());
        assert!(done.into_iter().eq((0..here).map(|item| (item, item + 1))));
        assert_eq!(rest, &items[here..]);
    }
}

/// The calling thread and then the pool look a slow batch up, each item once
/// and in order.
#[test]
fn a_slow_batch_goes_from_the_calling_thread_to_the_pool() {
    const CHILD_ENV: &str = "SYQ_TEST_COLD_METADATA_POOL_CHILD";
    const TEST_NAME: &str = "fsops::tests::a_slow_batch_goes_from_the_calling_thread_to_the_pool";
    // Other tests of this process may start the pool.
    if std::env::var_os(CHILD_ENV).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ENV, "1")
            .status_guarded()
            .unwrap();
        assert!(status.success(), "cold metadata pool subprocess failed");
        return;
    }
    let items: Vec<usize> = (0..100).collect();
    let caller = std::thread::current().id();
    // Without the pool, threads of its own take over from the caller.
    let found = look_up_scoped(&items, |&item| {
        std::thread::sleep(POOL_START / 6);
        (item, std::thread::current().id())
    });
    assert!(found.iter().map(|(item, _)| item).eq(&items));
    assert!((1..=2).contains(&found.iter().filter(|(_, thread)| *thread == caller).count()));
    assert!(METADATA_POOL.get().is_none());
    let found = look_up_from(PAR_MIN, &items, |&item| {
        std::thread::sleep(POOL_START / 6);
        (item, std::thread::current().id())
    });
    assert!(found.iter().map(|(item, _)| item).eq(&items));
    let alone = found.iter().take_while(|(_, thread)| *thread == caller);
    let alone = alone.count();
    assert!((1..=2).contains(&alone), "{alone}");
    assert!(found[alone..].iter().all(|(_, thread)| *thread != caller));
    // Once it runs, even lookups that take no time go there.
    let found = look_up_from(PAR_MIN, &items, |_| std::thread::current().id());
    assert!(!found.contains(&caller));
}

#[test]
fn threads_share_lookups_by_how_long_they_took() {
    for (micros, done, left, share) in [
        (24, 8, 992, 66),
        (800, 8, 992, 2),
        (4_000, 8, 992, 1),
        // Slow only after many fast ones.
        (2_100, 901, 99, 12),
        (2_100, 95, 5, 1),
        (0, 1, 1, 1),
    ] {
        let spent = Duration::from_micros(micros);
        assert_eq!(lookup_share(spent, done, left), share, "{micros} {done}");
    }
}

#[test]
fn lookups_keep_their_order_and_go_to_the_pool_once_they_take_a_while() {
    let caller = std::thread::current().id();
    for slow in [false, true] {
        let found = look_up_each(0..100, |item: usize| {
            if slow {
                std::thread::sleep(POOL_START / 4);
            }
            (item, std::thread::current().id())
        });
        assert!(found.iter().map(|(item, _)| *item).eq(0..100));
        let alone = found.iter().filter(|(_, thread)| *thread == caller).count();
        if slow {
            assert!(alone < 4, "{alone}");
        }
    }
    // What is kept for the next item stays on its thread, and is never from
    // one that comes later.
    for slow in [false, true] {
        let found = look_up_each_with(
            0..100,
            || (std::thread::current().id(), Vec::new()),
            |(thread, before), item: usize| {
                if slow {
                    std::thread::sleep(POOL_START / 4);
                }
                assert_eq!(*thread, std::thread::current().id());
                assert!(before.last().is_none_or(|last| last + 1 == item));
                before.push(item);
                (item, before.len())
            },
        );
        assert!(found.iter().map(|(item, _)| *item).eq(0..100));
        let starts = found.iter().filter(|(_, count)| *count == 1).count();
        assert!(starts >= if slow { 2 } else { 1 }, "{starts}");
    }
    // One, or none, stays here.
    assert_eq!(look_up_each([7], |item| item), [7]);
    assert!(look_up_each([0; 0], |item| item).is_empty());
}

#[test]
fn parallel_metadata_batches_share_a_bounded_pool() {
    let mut threads = std::collections::HashSet::new();
    let items: Vec<_> = (0..PAR_MIN).collect();
    // Rust ThreadIds are never reused, even after threads exit. Each nonempty
    // call contributes at least one ID, so PAR_THREADS + 1 calls must exceed
    // this bound with per-call pools. Passing proves reuse across calls
    // without assumptions about scheduling or native thread-ID recycling.
    for _ in 0..=PAR_THREADS {
        threads.extend(checked_metadata_batch_threads(&items));
    }
    assert!(
        threads.len() <= PAR_THREADS,
        "metadata batches must reuse a bounded shared pool"
    );
}

#[test]
fn parallel_metadata_batches_propagate_panics_and_remain_usable() {
    let items: Vec<_> = (0..128).collect();
    let panic = std::panic::catch_unwind(|| {
        parallel_map(&items, |&index| {
            if index == 64 {
                std::panic::panic_any("metadata test panic");
            }
            index
        })
    })
    .expect_err("worker panics must reach the caller");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"metadata test panic"));
    checked_metadata_batch_threads(&items);
}

#[test]
fn source_stat_batches_preserve_order_across_sizes() {
    let temporary = crate::test_support::tempdir().unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[temporary.path()]);
    for parent in 0..4 {
        fs::create_dir(temporary.path().join(format!("p{parent}"))).unwrap();
    }
    for idx in 0..129 {
        fs::write(
            temporary.path().join(format!("p{}/f{idx}", idx % 4)),
            vec![0; idx],
        )
        .unwrap();
    }
    for count in [31, 32, 65, 128, 7, 129] {
        let sources: Vec<_> = (0..count)
            .map(|idx| {
                selections[0]
                    .join(format!("p{}/f{idx}", idx % 4).as_bytes())
                    .unwrap()
            })
            .collect();
        let response = worker.handle(&Request::StatMany {
            paths: vec![b"/display/path/is/not/authority".to_vec(); count],
            sources: Some(sources),
            follow: true,
        });
        let Response::Stats(entries) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(entries.len(), count);
        for (idx, entry) in entries.into_iter().enumerate() {
            assert_eq!(entry.map(|e| e.size), Some(idx as u64));
        }
    }
}

/// Reading ACLs and extended attributes takes several calls for each file, so
/// a large batch of them shares the metadata pool wherever a copy asks for it:
/// while it scans the source, looks up the destination or plans a batch.
#[cfg(target_os = "linux")]
#[test]
fn inode_metadata_reads_share_the_pool_in_request_order() {
    let dir = crate::test_support::tempdir().unwrap();
    let names: Vec<_> = (0..300)
        .map(|index| format!("d{}/f{index:03}", index / 100).into_bytes())
        .collect();
    let path = |name: &[u8]| dir.path().join(OsStr::from_bytes(name));
    for parent in ["d0", "d1", "d2"] {
        fs::create_dir(dir.path().join(parent)).unwrap();
    }
    for (index, name) in names.iter().enumerate() {
        fs::write(path(name), b"data").unwrap();
        if index % 3 == 0 {
            let file = CString::new(path(name).as_os_str().as_bytes()).unwrap();
            let set = unsafe {
                libc::setxattr(
                    file.as_ptr(),
                    c"user.syq".as_ptr(),
                    name.as_ptr().cast(),
                    name.len(),
                    0,
                )
            };
            if set != 0 {
                let error = io::Error::last_os_error();
                assert_eq!(error.raw_os_error(), Some(libc::EOPNOTSUPP), "{error}");
                eprintln!("skipping: no extended attributes here ({error})");
                return;
            }
        }
    }
    let selection = crate::inode_metadata::Selection {
        acls: true,
        xattrs: true,
        ..Default::default()
    };
    let check = |entries: &[Entry]| {
        assert_eq!(entries.len(), names.len());
        for (index, (name, entry)) in names.iter().zip(entries).enumerate() {
            let metadata = entry.inode_metadata.as_ref().unwrap();
            let attributes = &metadata.xattrs.as_ref().unwrap().values;
            let held = attributes.iter().find(|(name, _)| name == b"user.syq");
            assert_eq!(
                held.map(|(_, value)| value),
                (index % 3 == 0).then_some(name)
            );
        }
    };
    // The batches the calling thread hands to the pool while `work` runs.
    let pooled = |work: &mut dyn FnMut()| {
        let before = POOLED_BATCHES.get();
        work();
        POOLED_BATCHES.get() - before
    };

    let (mut source, selections, _control) = registered_source_worker(&[dir.path()]);
    source.inode_preservation = selection;
    let scanned = || -> Vec<_> {
        names
            .iter()
            .map(|name| lstat_entry(name.clone(), &path(name)).unwrap())
            .collect()
    };
    let scan = |entries: &mut [Entry]| {
        source.capture_scan_metadata(b"", Some(&selections[0]), false, entries)
    };
    let mut entries = scanned();
    assert_eq!(pooled(&mut || scan(&mut entries).unwrap()), 1);
    check(&entries);
    // A small batch takes less time than waking the pool.
    let mut few = scanned();
    few.truncate(100);
    assert_eq!(pooled(&mut || scan(&mut few).unwrap()), 0);
    assert!(few
        .iter()
        .zip(&entries)
        .all(|(few, all)| few.inode_metadata == all.inode_metadata));

    // One batch for the stats, and one for the attributes.
    let mut destination = FsOps::test_destination(dir.path());
    destination.inode_preservation = selection;
    let mut found = Vec::new();
    let mut look_up = || found = destination.stat_many_request(&names, None, false).unwrap();
    assert_eq!(pooled(&mut look_up), 2);
    check(&found.into_iter().flatten().collect::<Vec<_>>());
    let mut found = destination.stat_many(&names, false);
    let mut bytes = 0;
    let mut plan = || assert!(destination.capture_plan_entries(&names, &mut found, &mut bytes));
    assert_eq!(pooled(&mut plan), 1);
    let found: Vec<_> = found.into_iter().flatten().collect();
    check(&found);
    assert_eq!(bytes, found.iter().map(Entry::size_hint).sum::<usize>());

    // A reply without room for the entries alone reads nothing for them, and
    // one that the attributes overfill is refused.
    let room = destination
        .stat_many(&names, false)
        .iter()
        .flatten()
        .map(Entry::size_hint)
        .sum::<usize>();
    let limit = crate::proto::METADATA_BATCH_BYTES;
    for (mut bytes, batches) in [(limit - 1, 0), (limit - room - 1000, 1)] {
        let mut found = destination.stat_many(&names, false);
        let mut full =
            || assert!(!destination.capture_plan_entries(&names, &mut found, &mut bytes));
        assert_eq!(pooled(&mut full), batches);
    }
    // A batch of new files has nothing to read.
    let absent: Vec<_> = names
        .iter()
        .map(|name| [name, b"-new".as_slice()].concat())
        .collect();
    let mut found = vec![None; absent.len()];
    let mut new = || assert!(destination.capture_plan_entries(&absent, &mut found, &mut 0));
    assert_eq!(pooled(&mut new), 0);

    // Whichever thread fails first, the error names the first file.
    let mut entries = scanned();
    let mut found = destination.stat_many(&names, false);
    for index in [250, 110] {
        fs::remove_file(path(&names[index])).unwrap();
    }
    let error = format!("{:#}", scan(&mut entries).unwrap_err());
    assert!(error.contains("f110"), "{error}");
    let readers = Readers::Local;
    let error = destination
        .capture_found(&names, None, false, readers, &mut found)
        .unwrap_err();
    assert!(format!("{error:#}").contains("f110"), "{error:#}");
    assert!(!destination.capture_plan_entries(&names, &mut found, &mut 0));
}

#[test]
fn read_sources_are_rechecked_on_the_reading_thread() {
    metadata_pool().expect("the metadata pool starts");
    let temporary = crate::test_support::tempdir().unwrap();
    let count = 2 * PAR_MIN;
    for index in 0..count {
        fs::write(temporary.path().join(format!("f{index}")), b"data").unwrap();
    }
    // The batches the calling thread hands to the pool while `request` runs,
    // for a worker or for the planner's connection.
    let pooled = |by_worker: bool, request: &dyn Fn(Vec<RegisteredPath>) -> Request| {
        let (worker, selections, control) = registered_source_worker(&[temporary.path()]);
        let (mut worker, _other) = if by_worker {
            (worker, control)
        } else {
            (control, worker)
        };
        let sources = (0..count)
            .map(|index| selections[0].join(format!("f{index}").as_bytes()).unwrap())
            .collect();
        let before = POOLED_BATCHES.get();
        let entries: Vec<_> = match worker.handle(&request(sources)) {
            Response::SmallBlocks(blocks) => blocks
                .into_iter()
                .map(|block| {
                    let block = block.unwrap();
                    assert_eq!(block.data, b"data");
                    block.source
                })
                .collect(),
            Response::Stats(entries) => entries,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(entries.len(), count);
        assert!(entries
            .iter()
            .all(|entry| entry.as_ref().is_some_and(|entry| entry.size == 4)));
        POOLED_BATCHES.get() - before
    };
    // The worker read every file itself before statting it again, which
    // costs less than waking the pool.
    assert_eq!(
        pooled(true, &|sources| {
            Request::ReadSmallBatch(
                sources
                    .into_iter()
                    .map(|source| SmallRead {
                        path: b"/display/path/is/not/authority".to_vec(),
                        source: Some(source),
                        attempt: 0,
                        len: 4,
                    })
                    .collect(),
            )
        }),
        0
    );
    // So does statting others on a local filesystem, which the scan has read,
    // while other workers do the same. The planner has the pool to itself.
    for (by_worker, batches) in [(true, 0), (false, 1)] {
        let stats = |sources: Vec<_>| Request::StatMany {
            paths: vec![b"/display/path/is/not/authority".to_vec(); sources.len()],
            sources: Some(sources),
            follow: false,
        };
        assert_eq!(pooled(by_worker, &stats), batches);
    }
}

#[test]
fn source_stat_batches_isolate_roots_and_refresh_parents_between_requests() {
    let temporary = crate::test_support::tempdir().unwrap();
    let roots: Vec<_> = ["first", "second"]
        .iter()
        .map(|name| temporary.path().join(name))
        .collect();
    for (index, root) in roots.iter().enumerate() {
        fs::create_dir_all(root.join("parent")).unwrap();
        fs::write(root.join("parent/file"), vec![0; index + 1]).unwrap();
        symlink(format!("target-{index}"), root.join("parent/link")).unwrap();
    }
    let (mut worker, selections, _control) = registered_source_worker(&[&roots[0], &roots[1]]);
    // Adjacent siblings exercise reuse; identical relative parents under
    // distinct source roots must never share the held directory. Cover
    // both paths with misleading labels.
    let parallel_count = 386;
    assert!(parallel_count >= PAR_MIN);
    for count in [parallel_count, 12] {
        let sources: Vec<_> = (0..count)
            .map(|index| {
                selections[(index / 3) % 2]
                    .join(if count >= PAR_MIN {
                        // Every boundary lookup must find a file, so a
                        // cached wrong root cannot hide as None == None.
                        b"parent/file".as_slice()
                    } else {
                        [b"parent/file".as_slice(), b"parent/link", b"parent/missing"][index % 3]
                    })
                    .unwrap()
            })
            .collect();
        if count == parallel_count {
            let chunk = sources.len().div_ceil(PAR_THREADS).max(1);
            let first_root_count = sources
                .iter()
                .filter(|source| source.root() == selections[0].root())
                .count();
            assert_ne!(
                first_root_count % chunk,
                0,
                "the root boundary must fall inside a parallel chunk"
            );
        }
        let paths = vec![b"/ignored/display/path".to_vec(); count];
        let expected: Vec<_> = sources
            .iter()
            .map(|source| {
                let target = worker.registered_source_target(source).unwrap();
                let metadata = target.root.metadata(&target.relative).ok()?;
                rooted_entry(&target.root, &target.relative, Vec::new(), metadata).ok()
            })
            .collect();
        let actual = worker
            .stat_many_request(&paths, Some(&sources), true)
            .unwrap();
        assert_eq!(actual.len(), expected.len());
        for (index, (actual, expected)) in actual.into_iter().zip(expected).enumerate() {
            assert_eq!(
                serde_json::to_value(actual).unwrap(),
                serde_json::to_value(expected).unwrap(),
                "batch of {count}, item {index}"
            );
        }
    }
    let sources = vec![selections[0].join(b"parent/file").unwrap(); 64];
    let paths = vec![b"ignored".to_vec(); sources.len()];
    fs::rename(roots[0].join("parent"), roots[0].join("moved")).unwrap();
    fs::create_dir(roots[0].join("parent")).unwrap();
    fs::write(roots[0].join("parent/file"), b"replacement").unwrap();
    let actual = worker
        .stat_many_request(&paths, Some(&sources), false)
        .unwrap();
    assert!(actual
        .iter()
        .all(|entry| entry.as_ref().is_some_and(|entry| entry.size == 11)));
    fs::remove_dir_all(roots[0].join("parent")).unwrap();
    symlink("moved", roots[0].join("parent")).unwrap();
    let actual = worker
        .stat_many_request(&paths, Some(&sources), true)
        .unwrap();
    assert!(actual.iter().all(Option::is_none));
}

#[test]
fn source_stat_grouping_reports_the_first_error_in_request_order() {
    let temporary = crate::test_support::tempdir().unwrap();
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    fs::write(&first, b"first").unwrap();
    fs::write(&second, b"second").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&first, &second]);
    fs::rename(&first, temporary.path().join("held-first")).unwrap();
    fs::write(&first, b"replacement").unwrap();
    fs::remove_file(&second).unwrap();
    // Sorting processes the lower registered root first, but its identity
    // failure must not mask the missing-file error requested first.
    let sources = vec![selections[1].clone(), selections[0].clone()];
    let error = worker
        .stat_many_request(&vec![b"ignored".to_vec(); 2], Some(&sources), false)
        .unwrap_err();
    assert_eq!(error.to_string(), "inspect registered source leaf");
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn source_stat_batches_report_missing_sources_and_accept_restored_files() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("selected");
    fs::write(&path, b"original").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&path]);
    let request = Request::StatMany {
        paths: vec![b"ignored".to_vec(); 64],
        sources: Some(vec![selections[0].clone(); 64]),
        follow: false,
    };
    let response = worker.handle(&request);
    assert!(
        matches!(&response, Response::Stats(entries) if entries.len() == 64),
        "unexpected initial response: {response:?}"
    );

    fs::rename(&path, temporary.path().join("original")).unwrap();
    let response = worker.handle(&request);
    let Response::EndpointError(error) = response else {
        panic!("expected missing-source error: {response:?}");
    };
    assert!(
        error.message.contains("inspect registered source leaf"),
        "{error:?}"
    );
    assert_eq!(error.io_kind, Some(WireIoKind::NotFound), "{error:?}");

    fs::rename(temporary.path().join("original"), &path).unwrap();
    let response = worker.handle(&request);
    let Response::Stats(entries) = response else {
        panic!("expected restored-file metadata: {response:?}");
    };
    assert_eq!(entries.len(), 64);
    assert!(
        entries
            .iter()
            .all(|entry| entry.as_ref().is_some_and(|e| e.size == 8)),
        "{entries:?}"
    );
}

#[test]
fn source_stat_does_not_follow_intermediate_symlinks() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    let outside = temporary.path().join("outside");
    fs::create_dir(&selected).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), b"secret").unwrap();
    std::os::unix::fs::symlink("../outside", selected.join("link")).unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&crate::test_support::register_source_roots(&[&selected], 0));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}")
    };
    let secret = roots[0].selection.join(b"link/secret").unwrap();
    let mut worker = FsOps::with_descriptor_session(session);
    worker.initialize_sources(&roots).unwrap();
    let response = worker.handle(&Request::StatMany {
        paths: vec![selected.join("link/secret").as_os_str().as_bytes().to_vec()],
        sources: Some(vec![secret]),
        follow: true,
    });
    assert!(matches!(response, Response::Stats(stats) if stats.len() == 1 && stats[0].is_none()));
}

#[test]
fn source_content_uses_registered_directory_after_name_replacement() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    let replacement = temporary.path().join("replacement");
    fs::create_dir(&selected).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::write(selected.join("marker"), b"original").unwrap();
    fs::write(replacement.join("marker"), b"replacement").unwrap();
    // Exercise a raw byte name where the filesystem allows one.
    let raw_name = OsString::from_vec(
        if crate::test_support::filesystem_accepts_non_utf8_names() {
            b"raw-\xff".to_vec()
        } else {
            b"raw-plain".to_vec()
        },
    );
    fs::write(selected.join(&raw_name), b"raw-original").unwrap();

    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let marker = selections[0].join(b"marker").unwrap();
    let raw = selections[0].join(raw_name.as_bytes()).unwrap();
    fs::rename(&selected, temporary.path().join("moved")).unwrap();
    symlink(&replacement, &selected).unwrap();
    let parallel_marker = selected.join("marker").as_os_str().as_bytes().to_vec();
    assert_eq!(fs::read(selected.join("marker")).unwrap(), b"replacement");

    let response = worker.handle(&Request::ReadRange {
        path: parallel_marker.clone(),
        source: Some(marker.clone()),
        attempt: 0,
        off: 0,
        len: 8,
    });
    assert!(matches!(response, Response::Block { data, .. } if data == b"original"));

    let response = worker.handle(&Request::ReadSmallBatch(vec![SmallRead {
        path: parallel_marker.clone(),
        source: Some(marker.clone()),
        attempt: 0,
        len: 8,
    }]));
    assert!(matches!(
        response,
        Response::SmallBlocks(blocks)
            if matches!(&blocks[..], [Ok(SmallBlock { data, .. })] if data == b"original")
    ));

    let response = worker.handle(&Request::HashBlocks {
        off: 0,
        path: parallel_marker.clone(),
        source: Some(marker.clone()),
        which: Which::Final,
        copy_id: [0; 16],
        block: MIN_HASH_BLOCK_BYTES,
        len: 8,
        attempt: 0,
    });
    assert!(
        matches!(response, Response::Hashes(hashes) if hashes == vec![content_digest(b"original")])
    );

    let response = worker.handle(&Request::FileHash {
        path: parallel_marker,
        source: Some(marker),
    });
    assert!(
        matches!(response, Response::FileHash { size: 8, hash } if hash == content_digest(b"original"))
    );

    let response = worker.handle(&Request::ReadRange {
        path: b"/parallel/path/is/not/authority".to_vec(),
        source: Some(raw),
        attempt: 0,
        off: 0,
        len: 12,
    });
    assert!(matches!(response, Response::Block { data, .. } if data == b"raw-original"));
}

#[test]
fn registered_source_hash_rejects_short_prefixes_but_accepts_eof_tails() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    let block = MIN_HASH_BLOCK_BYTES;
    let original = vec![b'x'; block as usize + 7];
    fs::write(&selected, &original).unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let request = |off, len| Request::HashBlocks {
        off,
        path: selected.as_os_str().as_bytes().to_vec(),
        source: Some(selections[0].clone()),
        which: Which::Final,
        copy_id: [0; 16],
        block,
        len,
        attempt: 0,
    };
    for (off, len) in [(0, 1), (0, block + 1), (block, 1)] {
        let response = worker.handle(&request(off, len));
        assert!(matches!(response, Response::EndpointError(error)
            if error.message.contains("current EOF")));
    }
    for (off, len, expected) in [
        (0, block, vec![content_digest(&original[..block as usize])]),
        (block, 7, vec![content_digest(&original[block as usize..])]),
        (
            0,
            block + 7,
            vec![
                content_digest(&original[..block as usize]),
                content_digest(&original[block as usize..]),
            ],
        ),
    ] {
        assert!(
            matches!(worker.handle(&request(off, len)), Response::Hashes(hashes) if hashes == expected)
        );
    }
    // Re-evaluate the opened file: a former tail cannot remain a short-prefix
    // oracle after this same inode grows between scanning and hashing.
    let mut grown = original;
    grown.push(b'y');
    fs::write(&selected, &grown).unwrap();
    assert!(
        matches!(worker.handle(&request(0, block + 7)), Response::EndpointError(error)
        if error.message.contains("current EOF"))
    );
    assert!(
        matches!(worker.handle(&request(block, 8)), Response::Hashes(hashes)
        if hashes == vec![content_digest(&grown[block as usize..])])
    );
}

#[test]
fn source_content_rejects_a_replaced_exact_leaf() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    fs::write(&selected, b"original").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    fs::rename(&selected, temporary.path().join("selected-original")).unwrap();
    fs::write(&selected, b"replaced").unwrap();

    for response in [
        worker.handle(&Request::ReadRange {
            path: selected.as_os_str().as_bytes().to_vec(),
            source: Some(selections[0].clone()),
            attempt: 0,
            off: 0,
            len: 8,
        }),
        worker.handle(&Request::HashBlocks {
            off: 0,
            path: selected.as_os_str().as_bytes().to_vec(),
            source: Some(selections[0].clone()),
            which: Which::Final,
            copy_id: [0; 16],
            block: MIN_HASH_BLOCK_BYTES,
            len: 8,
            attempt: 0,
        }),
        worker.handle(&Request::FileHash {
            path: selected.as_os_str().as_bytes().to_vec(),
            source: Some(selections[0].clone()),
        }),
    ] {
        assert!(
            matches!(response, Response::EndpointError(error) if error.message.contains("registered source leaf changed identity"))
        );
    }
    let response = worker.handle(&Request::ReadSmallBatch(vec![SmallRead {
        path: selected.as_os_str().as_bytes().to_vec(),
        source: Some(selections[0].clone()),
        attempt: 0,
        len: 8,
    }]));
    assert!(
        matches!(response, Response::SmallBlocks(blocks) if matches!(&blocks[..], [Err(error)] if error.message.contains("registered source leaf changed identity")))
    );
}

#[test]
fn source_content_refuses_symlink_intermediates() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    let outside = temporary.path().join("outside");
    fs::create_dir(&selected).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), b"secret").unwrap();
    symlink("../outside", selected.join("link")).unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let secret = selections[0].join(b"link/secret").unwrap();
    let label = selected.join("link/secret").as_os_str().as_bytes().to_vec();

    for response in [
        worker.handle(&Request::ReadRange {
            path: label.clone(),
            source: Some(secret.clone()),
            attempt: 0,
            off: 0,
            len: 6,
        }),
        worker.handle(&Request::HashBlocks {
            off: 0,
            path: label.clone(),
            source: Some(secret.clone()),
            which: Which::Final,
            copy_id: [0; 16],
            block: MIN_HASH_BLOCK_BYTES,
            len: 6,
            attempt: 0,
        }),
        worker.handle(&Request::FileHash {
            path: label.clone(),
            source: Some(secret.clone()),
        }),
    ] {
        assert!(matches!(response, Response::EndpointError(_)));
    }
    let response = worker.handle(&Request::ReadSmallBatch(vec![SmallRead {
        path: label,
        source: Some(secret),
        attempt: 0,
        len: 6,
    }]));
    assert!(matches!(response, Response::SmallBlocks(blocks) if matches!(&blocks[..], [Err(_)])));
    assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret");
}

#[test]
fn source_read_cache_keys_root_and_attempt() {
    let temporary = crate::test_support::tempdir().unwrap();
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    fs::write(first.join("same"), b"first").unwrap();
    fs::write(second.join("same"), b"other").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&first, &second]);
    let first_source = selections[0].join(b"same").unwrap();
    let second_source = selections[1].join(b"same").unwrap();

    for (source, expected) in [
        (&first_source, &b"first"[..]),
        (&second_source, &b"other"[..]),
    ] {
        let response = worker.handle(&Request::ReadRange {
            path: b"same-parallel-label".to_vec(),
            source: Some(source.clone()),
            attempt: 0,
            off: 0,
            len: 5,
        });
        assert!(matches!(response, Response::Block { data, .. } if data == expected));
    }

    fs::rename(first.join("same"), first.join("old")).unwrap();
    fs::write(first.join("same"), b"newer").unwrap();
    let same_attempt = worker.handle(&Request::ReadRange {
        path: Vec::new(),
        source: Some(first_source.clone()),
        attempt: 0,
        off: 0,
        len: 5,
    });
    assert!(matches!(same_attempt, Response::Block { data, .. } if data == b"first"));
    let retry = worker.handle(&Request::ReadRange {
        path: Vec::new(),
        source: Some(first_source),
        attempt: 1,
        off: 0,
        len: 5,
    });
    assert!(matches!(retry, Response::Block { data, .. } if data == b"newer"));
}

#[test]
fn confined_source_content_requires_exact_registered_references() {
    let temporary = crate::test_support::tempdir().unwrap();
    let selected = temporary.path().join("selected");
    fs::write(&selected, b"selected").unwrap();
    fs::write(temporary.path().join("sibling"), b"sibling!").unwrap();
    let (mut worker, selections, _control) = registered_source_worker(&[&selected]);
    let forged = RegisteredPath::new(selections[0].root(), b"sibling".to_vec()).unwrap();

    for source in [None, Some(forged)] {
        let response = worker.handle(&Request::ReadRange {
            path: selected.as_os_str().as_bytes().to_vec(),
            source,
            attempt: 0,
            off: 0,
            len: 8,
        });
        assert!(matches!(response, Response::EndpointError(_)));
    }

    for response in [
        worker.handle(&Request::HashBlocks {
            off: 0,
            path: selected.as_os_str().as_bytes().to_vec(),
            source: None,
            which: Which::Final,
            copy_id: [0; 16],
            block: MIN_HASH_BLOCK_BYTES,
            len: 8,
            attempt: 0,
        }),
        worker.handle(&Request::FileHash {
            path: selected.as_os_str().as_bytes().to_vec(),
            source: None,
        }),
    ] {
        assert!(
            matches!(response, Response::EndpointError(error) if error.message.contains("omitted"))
        );
    }
    let response = worker.handle(&Request::ReadSmallBatch(vec![SmallRead {
        path: selected.as_os_str().as_bytes().to_vec(),
        source: None,
        attempt: 0,
        len: 8,
    }]));
    assert!(
        matches!(response, Response::SmallBlocks(blocks) if matches!(&blocks[..], [Err(error)] if error.message.contains("omitted")))
    );

    let response = worker.handle(&Request::HashBlocks {
        off: 0,
        path: selected.as_os_str().as_bytes().to_vec(),
        source: Some(selections[0].clone()),
        which: Which::Partial,
        copy_id: [0; 16],
        block: MIN_HASH_BLOCK_BYTES,
        len: 8,
        attempt: 0,
    });
    assert!(
        matches!(response, Response::EndpointError(error) if error.message.contains("only valid for the final source"))
    );
}

#[test]
fn destination_worker_rejects_source_only_content_requests() {
    let temporary = crate::test_support::tempdir().unwrap();
    fs::write(temporary.path().join("marker"), b"marker").unwrap();
    let mut worker = FsOps::new();
    worker.destination_root = Some(Arc::new(Root::open(temporary.path()).unwrap()));
    worker.destination_prefix = Some(b".".to_vec());

    let response = worker.handle(&Request::ReadRange {
        path: b"marker".to_vec(),
        source: None,
        attempt: 0,
        off: 0,
        len: 6,
    });
    assert!(
        matches!(response, Response::EndpointError(error) if error.message.contains("destination worker"))
    );
    for len in [0, 6] {
        let response = worker.handle(&Request::ReadSmallBatch(vec![SmallRead {
            path: b"marker".to_vec(),
            source: None,
            attempt: 0,
            len,
        }]));
        assert!(
            matches!(response, Response::SmallBlocks(blocks) if matches!(&blocks[..], [Err(error)] if error.message.contains("destination worker")))
        );
    }
}

/// A session no destination root was installed on, such as a control
/// connection before it anchored a destination, refuses the requests that
/// read a destination's sidecars and bases instead of following pathnames.
#[test]
fn unrooted_session_refuses_destination_basis_and_sidecar_requests() {
    let temporary = crate::test_support::tempdir().unwrap();
    let path = temporary.path().join("file");
    fs::write(&path, b"contents").unwrap();
    let id = [57; 16];
    // A sidecar a pathname lookup would have found and reported.
    fs::write(partial_path(&path, &id).unwrap(), b"partial").unwrap();
    let mut ops = FsOps::new();
    let path = path_bytes(&path);
    let digest = crate::hashing::Digest::hash_bytes(ops.hash_policy.algorithm, b"contents").into();
    let hash = |off, which| Request::HashBlocks {
        off,
        path: path.clone(),
        source: None,
        which,
        copy_id: id,
        block: MIN_HASH_BLOCK_BYTES,
        len: 8,
        attempt: 0,
    };
    for request in [
        Request::HashAndHold {
            off: 0,
            path: path.clone(),
            copy_id: id,
            block: MIN_HASH_BLOCK_BYTES,
            len: 8,
            condition: TargetCondition::Any,
            update: None,
        },
        hash(0, Which::Partial),
        Request::ValidateDigest {
            path: path.clone(),
            expected: digest,
        },
    ] {
        let message = match ops.handle(&request) {
            Response::Err(message) => message,
            Response::EndpointError(error) => error.message,
            response => panic!("{request:?} was served without a root: {response:?}"),
        };
        assert!(message.contains(UNROOTED_MUTATION), "{message}");
    }
    assert!(ops.held_basis.is_none());
    // The final file's own bytes are still read by pathname where no root
    // confines them (`--insecure-links` and pre-anchor lookups).
    assert!(matches!(
        ops.handle(&hash(0, Which::Final)),
        Response::Hashes(_)
    ));
}

#[test]
fn source_descriptor_budget_accounts_for_registry_control_and_workers() {
    assert_eq!(SOURCE_SHARED_WORKER_FD_RESERVE, 16 + 5 + 1);
    assert_eq!(
        source_descriptor_requirement(7, 4, 3, 2).unwrap(),
        7 + SOURCE_FD_RESERVE + 2 * 4 * 2 + SOURCE_SHARED_WORKER_FD_RESERVE * 3 + 3 * 2
    );
    assert!(source_descriptor_requirement(0, usize::MAX, usize::MAX, usize::MAX).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn descriptor_capacity_reservation_preserves_descriptors_and_limits() {
    use std::os::fd::{FromRawFd, OwnedFd};

    const CHILD: &str = "SYQ_TEST_DESCRIPTOR_CAPACITY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for mode in ["ordinary", "low-hard-limit"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "fsops::tests::descriptor_capacity_reservation_preserves_descriptors_and_limits",
                    "--exact",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{mode}: {output:?}");
        }
        return;
    }

    fn capacity() -> usize {
        fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("FDSize:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }
    fn descriptors() -> Vec<i32> {
        let mut fds: Vec<_> = fs::read_dir("/proc/self/fd")
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap()
            })
            .collect();
        fds.sort_unstable();
        fds
    }

    // Only the isolated children change limits; other tests are unaffected.
    if std::env::var(CHILD).unwrap() == "low-hard-limit" {
        let low = nofile_limits().unwrap().rlim_max.min(128);
        set_nofile_limits(&libc::rlimit {
            rlim_cur: low,
            rlim_max: low,
        })
        .unwrap();
    }
    let original = nofile_limits().unwrap();
    let low = original.rlim_max.min(128);
    let limits = libc::rlimit {
        rlim_cur: low,
        rlim_max: original.rlim_max,
    };
    set_nofile_limits(&limits).unwrap();
    let before = descriptors();
    let initial = capacity();
    reserve_descriptor_capacity(16 * 1024);
    assert!(capacity() >= low as usize);
    assert_eq!(capacity(), initial.max((low as usize).next_power_of_two()));
    assert_eq!(descriptors(), before, "reservation leaked a descriptor");
    let after = nofile_limits().unwrap();
    assert_eq!((after.rlim_cur, after.rlim_max), (low, original.rlim_max));

    // An inherited descriptor at the target must not be overwritten, even
    // when it is the last slot permitted by the soft limit.
    let zero = File::open("/dev/zero").unwrap();
    let fd = unsafe { libc::fcntl(zero.as_raw_fd(), libc::F_DUPFD_CLOEXEC, low as i32 - 1) };
    assert!(fd >= 0, "{}", io::Error::last_os_error());
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let occupied = descriptors();
    reserve_descriptor_capacity(low as usize);
    assert_eq!(descriptors(), occupied);
    let mut byte = 1u8;
    assert_eq!(
        unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) },
        1
    );
    assert_eq!(byte, 0, "reservation replaced /dev/zero");
    drop(owned);
    drop(zero);

    // The existing source budget can request more than the initial 16K.
    let larger = original.rlim_max.min(32 * 1024);
    set_nofile_limits(&libc::rlimit {
        rlim_cur: larger,
        rlim_max: original.rlim_max,
    })
    .unwrap();
    if larger >= 32 * 1024 {
        require_source_descriptor_capacity(1, 800, 0, 0).unwrap();
        assert!(capacity() >= 32 * 1024);
    } else {
        reserve_descriptor_capacity(larger as usize);
        assert!(capacity() >= larger as usize);
    }
    assert_eq!(descriptors(), before);
    let reserved = capacity();
    reserve_descriptor_capacity(0);
    reserve_descriptor_capacity(64);
    assert_eq!(capacity(), reserved, "reuse shrank the table");
    assert_eq!(descriptors(), before);
}

/// A descriptor at or above the limit, as a parent can leave one at a high
/// number before lowering the limit, takes none of the slots below it, so
/// the snapshot does not count it.
#[test]
fn live_descriptor_snapshot_leaves_out_descriptors_above_the_limit() {
    let limits = nofile_limits().unwrap();
    let threshold = limits.rlim_cur.min(4096);
    let file = std::fs::File::open("/dev/null").unwrap();
    let high = unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&file),
            libc::F_DUPFD_CLOEXEC,
            (threshold - 1) as libc::c_int,
        )
    };
    assert_eq!(
        high,
        (threshold - 1) as libc::c_int,
        "{}",
        std::io::Error::last_os_error()
    );
    let below = current_open_descriptor_count(threshold - 1).unwrap();
    let including = current_open_descriptor_count(threshold).unwrap();
    unsafe { libc::close(high) };
    assert_eq!(including, below + 1);
}

#[test]
fn live_descriptor_snapshot_includes_this_process() {
    let limits = nofile_limits().unwrap();
    if limits.rlim_cur != libc::RLIM_INFINITY {
        assert!(current_open_descriptor_count(limits.rlim_cur).unwrap() >= 3);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn proc_status_umask_parses_only_the_kernel_line() {
    assert_eq!(
        parse_proc_status_umask("Name:\tsyq\nUmask:\t0022\nState:\tR (running)\n"),
        Some(0o022)
    );
    assert_eq!(parse_proc_status_umask("Umask:\t0077\n"), Some(0o077));
    assert_eq!(parse_proc_status_umask("Name:\tsyq\n"), None);
    assert_eq!(parse_proc_status_umask("Umask:\t8\n"), None);
    assert_eq!(parse_proc_status_umask("Umask:\t01777\n"), None);
}

#[test]
fn process_umask_matches_file_creation() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o777)
        .open(temp.path().join("probe"))
        .unwrap();
    let created = file.metadata().unwrap().mode() & 0o777;
    assert_eq!(created, 0o777 & !process_umask());
}

#[test]
fn registered_fifo_keeps_identity_checks_without_connecting_a_writer() {
    let temporary = crate::test_support::tempdir().unwrap();
    let fifo = temporary.path().join("pipe");
    let regular = temporary.path().join("file");
    make_fifo(&fifo, 0o600);
    fs::write(&regular, b"data").unwrap();
    let session = DescriptorSessionSlot::default();
    let mut control = FsOps::with_descriptor_session(session.clone());
    let response = control.handle(&crate::test_support::register_source_roots(
        &[&fifo, &regular],
        0,
    ));
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("unexpected source registration response: {response:?}");
    };
    // Existing pinned records and the FIFO-only exception use the same wire
    // representation; all peers must match build identities before decoding.
    let encoded = postcard::to_stdvec(&roots).unwrap();
    let roots: Vec<RegisteredSourceRoot> = postcard::from_bytes(&encoded).unwrap();
    let mut worker = FsOps::with_descriptor_session(session.clone());
    worker.initialize_sources(&roots).unwrap();
    let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let writer = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    let error = io::Error::last_os_error();
    if writer >= 0 {
        unsafe {
            libc::close(writer);
        }
    }
    assert_eq!(writer, -1, "source registration connected a FIFO reader");
    assert_eq!(error.raw_os_error(), Some(libc::ENXIO));

    // Only FIFOs may omit an exact-object ticket; regular files still need one.
    let mut unpinned = roots[0].clone();
    unpinned.leaf_ticket = None;
    unpinned.validate().unwrap();
    let mut unpinned_regular = roots[1].clone();
    unpinned_regular.leaf_ticket = None;
    assert!(unpinned_regular.validate().is_err());

    fs::rename(&fifo, temporary.path().join("original")).unwrap();
    make_fifo(&fifo, 0o600);
    let mut fresh = FsOps::with_descriptor_session(session);
    assert!(
        fresh.initialize_sources(&[unpinned]).is_err(),
        "worker accepted a replaced FIFO"
    );
    let response = worker.handle(&Request::StatMany {
        paths: vec![b"ignored".to_vec()],
        sources: Some(vec![roots[0].selection.clone()]),
        follow: false,
    });
    assert!(
        matches!(response, Response::EndpointError(_)),
        "worker accepted a replaced FIFO: {response:?}"
    );
}

#[test]
fn metadata_parent_reuse_keeps_final_ancestor_replacement_check() {
    let tree = crate::test_support::tempdir().unwrap();
    let outside = crate::test_support::tempdir().unwrap();
    fs::create_dir(tree.path().join("parent")).unwrap();
    fs::write(tree.path().join("parent/leaf"), b"selected").unwrap();
    fs::write(outside.path().join("leaf"), b"outside").unwrap();
    let sentinel = fs::metadata(outside.path().join("leaf")).unwrap();
    let root = Root::open(tree.path()).unwrap();
    let path = RelativePath::new(b"parent/leaf").unwrap();
    let parent = root.resolve_parent(&path).unwrap();
    let handle = parent.open_metadata().unwrap();
    let opened = handle.metadata().unwrap();
    fs::rename(tree.path().join("parent"), tree.path().join("held")).unwrap();
    std::os::unix::fs::symlink(outside.path(), tree.path().join("parent")).unwrap();
    // Times are set through the handle, never by a name.
    set_handle_times(
        &handle,
        &[
            timespec(0, libc::UTIME_OMIT as u32),
            timespec(1_600_000_000, 0),
        ],
    )
    .unwrap();
    drop(parent);
    assert_eq!(
        fs::metadata(tree.path().join("held/leaf")).unwrap().mtime(),
        1_600_000_000
    );
    assert!(require_rooted_named_identity_known(
        &root,
        &path,
        &tree.path().join("parent/leaf"),
        &opened,
        TargetCondition::Any
    )
    .is_err());
    let after = fs::metadata(outside.path().join("leaf")).unwrap();
    assert_eq!(
        (after.ino(), after.mtime(), after.mtime_nsec()),
        (sentinel.ino(), sentinel.mtime(), sentinel.mtime_nsec())
    );
    assert_eq!(fs::read(outside.path().join("leaf")).unwrap(), b"outside");
}

#[test]
fn reused_parent_errors_keep_paths_and_os_error_codes() {
    let tree = crate::test_support::tempdir().unwrap();
    let mut ops = destination_ops(tree.path());
    let long_name = vec![b'd'; 256];
    let errors = ops.apply(&[
        Op::Mkdir {
            path: long_name.clone(),
            mode: 0o755,
            condition: TargetCondition::Any,
        },
        Op::SetMeta {
            path: b"missing-metadata-target".to_vec(),
            meta: Meta {
                inode_metadata: None,
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags: flags::TIMES,
            condition: TargetCondition::Any,
            directory: false,
        },
    ]);
    for (error, (path, code)) in errors.iter().zip([
        (&long_name[..], libc::ENAMETOOLONG),
        (&b"missing-metadata-target"[..], libc::ENOENT),
    ]) {
        let error = error.as_ref().expect_err("operation should fail");
        assert!(error.as_str().contains(&*String::from_utf8_lossy(path)));
        assert_eq!(error.raw_os_error, Some(code));
    }
    let error = Root::open(tree.path())
        .unwrap()
        .create_directory(&RelativePath::new(&long_name).unwrap(), 0o755)
        .unwrap_err();
    assert_eq!(
        format!("{error:#}")
            .matches("create confined directory")
            .count(),
        1
    );
}

#[test]
fn a_reused_sparse_stage_can_grow_by_a_trailing_hole_without_seeding() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut ops = destination_ops(dir.path());
    ops.sparse = true;
    let id = [48; 16];
    let target = || PartialTarget {
        path: b"file",
        id: &id,
    };
    let mut data = vec![1; 64 << 10];
    for attempt in 0..=1 {
        if attempt == 1 {
            data.resize(128 << 10, 0);
        }
        let prepared = ops
            .prepare(
                target(),
                PrepareOptions {
                    size: data.len() as u64,
                    inplace: false,
                    mode: 0o600,
                    attempt,
                    create_if_missing: true,
                    group: None,
                    update: None,
                },
            )
            .unwrap();
        if attempt == 1 {
            assert_eq!(prepared.partial_size, Some(64 << 10));
        }
        ops.write_range(target(), false, attempt, 0, content_digest(&data), &data)
            .unwrap();
    }
    let meta = Meta {
        mode: 0o600,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
        inode_metadata: None,
    };
    ops.finalize(b"file", false, &id, &meta, 0, TargetCondition::Any)
        .unwrap();
    let copied = fs::read(dir.path().join("file")).unwrap();
    assert_eq!(copied.len(), data.len());
    assert_eq!(copied, data);
}

#[test]
fn sparse_identity_conditioned_publication_keeps_holes_and_replaces_inode() {
    let directory = crate::test_support::tempdir().unwrap();
    let target = directory.path().join("target");
    fs::write(&target, b"old destination").unwrap();
    fs::hard_link(&target, directory.path().join("alias")).unwrap();
    let before = fs::metadata(&target).unwrap();
    let mut operations = destination_ops(directory.path());
    operations.sparse = true;
    operations.set_hash_policy(crate::hashing::HashPolicy::default());
    let copy_id = [47; 16];
    let mut data = vec![0; 8 * 1024 * 1024 + 79];
    data[4096..8192].fill(37);
    operations
        .prepare(
            PartialTarget {
                path: b"target",
                id: &copy_id,
            },
            PrepareOptions {
                size: data.len() as u64,
                inplace: false,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: b"target",
                id: &copy_id,
            },
            false,
            0,
            0,
            [0; 32],
            &data,
        )
        .unwrap();
    operations
        .finalize(
            b"target",
            false,
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            0,
            TargetCondition::Matches {
                dev: before.dev(),
                ino: before.ino(),
            },
        )
        .unwrap();
    File::open(&target).unwrap().sync_all().unwrap();
    let after = fs::metadata(&target).unwrap();
    assert_ne!(after.ino(), before.ino());
    assert_eq!(after.len(), data.len() as u64);
    assert!(after.blocks() * 512 < after.len() / 4);
    assert_eq!(fs::read(&target).unwrap(), data);
    assert_eq!(
        fs::read(directory.path().join("alias")).unwrap(),
        b"old destination"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn acl_resume_replaces_previously_readable_staging_inodes() {
    use std::io::{Read, Write};
    for (mode, access_acl) in [(0o644, false), (0o600, true), (0o000, true)] {
        let temporary = crate::test_support::tempdir().unwrap();
        let path = temporary.path().join("partial");
        fs::write(&path, b"").unwrap();
        let mut old_reader = File::open(&path).unwrap();
        let old_inode = old_reader.metadata().unwrap().ino();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        if access_acl {
            assert!(std::process::Command::new("chmod")
                .args(["+a", "everyone allow read"])
                .arg(&path)
                .status_guarded()
                .unwrap()
                .success());
        }
        let root = Root::open(temporary.path()).unwrap();
        let relative = RelativePath::new(b"partial").unwrap();
        let mut ops = FsOps::new();
        ops.inode_preservation.acls = true;
        let held = stages::For {
            scope: 0,
            root: &root,
            target: &relative,
            copy_id: &[0; 16],
            inplace: false,
        };
        let (mut file, basis) =
            open_held_or_new(&mut ops, held, &relative, &path, 0o644, None).unwrap();
        assert!(basis.basis_size().is_none());
        assert_ne!(file.metadata().unwrap().ino(), old_inode);
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(crate::inode_metadata::staging_acl_is_empty(&file).unwrap());
        file.write_all(b"protected payload").unwrap();
        let mut exposed = Vec::new();
        old_reader.read_to_end(&mut exposed).unwrap();
        assert!(exposed.is_empty(), "old reader saw protected copy contents");
        assert_eq!(fs::read(&path).unwrap(), b"protected payload");
    }
}

#[test]
fn inplace_prepare_rejects_replaced_hashed_basis_before_mutation() {
    for replacement in ["file", "symlink", "missing"] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        fs::write(root.join("file"), b"hashed contents").unwrap();
        fs::write(root.join("outside"), b"untouched").unwrap();
        let mut ops = FsOps::new();
        ops.destination_root = Some(Arc::new(Root::open(root).unwrap()));
        ops.destination_prefix = Some(path_bytes(root));
        let copy_id = [91; 16];
        ops.hash_and_hold(
            b"file",
            &copy_id,
            MIN_HASH_BLOCK_BYTES,
            14,
            TargetCondition::Any,
        )
        .unwrap();
        fs::rename(root.join("file"), root.join("original")).unwrap();
        match replacement {
            "file" => fs::write(root.join("file"), b"replacement contents").unwrap(),
            "symlink" => symlink("outside", root.join("file")).unwrap(),
            _ => {}
        }
        let result = ops.prepare(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            PrepareOptions {
                size: 0,
                inplace: true,
                mode: 0o600,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            },
        );
        assert!(result.is_err(), "accepted {replacement} replacement");
        assert_eq!(fs::read(root.join("original")).unwrap(), b"hashed contents");
        assert_eq!(fs::read(root.join("outside")).unwrap(), b"untouched");
        match replacement {
            "file" => assert_eq!(
                fs::read(root.join("file")).unwrap(),
                b"replacement contents"
            ),
            "symlink" => assert_eq!(
                fs::read_link(root.join("file")).unwrap(),
                Path::new("outside")
            ),
            _ => assert!(!root.join("file").exists()),
        }
    }
}

#[test]
fn strict_plan_batch_distinguishes_missing_entries_from_read_errors() {
    let tree = crate::test_support::tempdir().unwrap();
    let root = tree.path();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub/file"), b"contents").unwrap();
    let mut ops = FsOps::new();
    ops.destination_root = Some(Arc::new(Root::open(root).unwrap()));
    let request = Request::PlanBatch {
        directories: Vec::new(),
        others: vec![b"missing/child".to_vec(), b"sub/file".to_vec()],
        strict_metadata: true,
    };
    let Response::BatchPlan {
        others: Some(entries),
        ..
    } = ops.handle(&request)
    else {
        panic!("expected checked metadata");
    };
    assert!(entries[0].is_none());
    assert_eq!(entries[1].as_ref().unwrap().size, 8);
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping permission denial: running as root");
        return;
    }
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
    let denied = ops.handle(&request);
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(denied, Response::EndpointError(_)), "{denied:?}");
}

#[test]
fn partial_seeding_does_not_fall_back_to_final_when_disallowed() {
    let directory = crate::test_support::tempdir().unwrap();
    fs::write(directory.path().join("file"), b"final bytes").unwrap();
    let mut operations = destination_ops(directory.path());
    let copy_id = [25; 16];
    let seeded = operations
        .seed_basis(
            PartialTarget {
                path: b"file",
                id: &copy_id,
            },
            11,
            64 << 10,
            Some(&[]),
            0,
        )
        .unwrap();
    assert!(seeded.hashes.is_empty());
    assert!(!seeded.selected_final);
    assert_eq!(
        fs::read(directory.path().join("file")).unwrap(),
        b"final bytes"
    );
}

#[test]
fn comparison_window_reads_staged_bytes_after_donor_changes() {
    let tree = crate::test_support::tempdir().unwrap();
    let original = vec![17; 2 * MIN_HASH_BLOCK_BYTES as usize + 7];
    let path = tree.path().join("file");
    fs::write(&path, &original).unwrap();
    fs::write(
        tree.path().join(".file.syq-tmp.abcdefghijklmnop"),
        &original,
    )
    .unwrap();
    let mut ops = destination_ops(tree.path());
    let id = [97; 16];
    assert!(matches!(
        ops.handle(&Request::StageBasis {
            path: path_bytes(&path),
            copy_id: id,
            len: original.len() as u64,
            block: MIN_HASH_BLOCK_BYTES,
            allow_final: false,
            attempt: 0,
        }),
        Response::BasisStaged { .. }
    ));
    fs::write(&path, vec![91; original.len()]).unwrap();
    let reply = ops.handle(&Request::HashWindow {
        final_basis: false,
        path: path_bytes(&path),
        copy_id: id,
        off: MIN_HASH_BLOCK_BYTES,
        len: MIN_HASH_BLOCK_BYTES as u32 + 7,
        block: MIN_HASH_BLOCK_BYTES,
        attempt: 0,
    });
    let Response::Hashes(hashes) = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(
        hashes,
        [
            ops.hash_policy
                .algorithm
                .hash(&original[..MIN_HASH_BLOCK_BYTES as usize]),
            ops.hash_policy.algorithm.hash(&[17; 7])
        ]
    );
    // Bounded sub-block hashes support the receiver's pacing request ceiling.
    let reply = ops.handle(&Request::HashWindow {
        final_basis: false,
        path: path_bytes(&path),
        copy_id: id,
        off: 3,
        len: 13,
        block: 8,
        attempt: 0,
    });
    assert!(
        matches!(reply, Response::Hashes(h) if h == vec![ops.hash_policy.algorithm.hash(&[17; 8]), ops.hash_policy.algorithm.hash(&[17; 5])])
    );
    for (off, len, block) in [
        (0, 1, 0),
        (0, 1025, 1),
        (u64::MAX, 2, 1),
        (0, 0, 1),
        (0, MAX_READ_BYTES as u32 + 1, MAX_READ_BYTES),
    ] {
        assert!(matches!(
            ops.handle(&Request::HashWindow {
                final_basis: false,
                path: path_bytes(&path),
                copy_id: id,
                off,
                len,
                block,
                attempt: 0,
            }),
            Response::EndpointError(_)
        ));
    }
}

#[test]
fn compared_reads_preserve_independent_payload_integrity() {
    use crate::hashing::{HashAlgorithm, HashPolicy};
    let tree = crate::test_support::tempdir().unwrap();
    let path = tree.path().join("source");
    fs::write(&path, b"file contents").unwrap();
    for algorithm in [
        HashAlgorithm::Blake3,
        HashAlgorithm::Sha256,
        HashAlgorithm::Md5,
        HashAlgorithm::Xxh3,
    ] {
        for integrity in [false, true] {
            let mut ops = FsOps::new();
            ops.set_hash_policy(HashPolicy {
                algorithm,
                transfer_integrity: integrity,
                transfer_hash_type: Some(HashAlgorithm::Sha256),
            });
            for matches in [false, true] {
                let reply = ops.handle(&Request::ReadComparedRange {
                    path: path.as_os_str().as_bytes().to_vec(),
                    source: None,
                    attempt: 0,
                    off: 5,
                    len: 8,
                    expected: algorithm.hash(if matches { b"contents" } else { b"changed!" }),
                });
                if matches {
                    assert!(matches!(reply, Response::RangeMatched { off: 5, len: 8 }));
                } else {
                    let Response::Block { off, hash, data } = reply else {
                        panic!("{reply:?}");
                    };
                    assert_eq!(off, 5);
                    assert_eq!(data, b"contents");
                    assert_eq!(
                        hash,
                        if integrity {
                            HashAlgorithm::Sha256.hash(&data)
                        } else {
                            [0; 32]
                        }
                    );
                }
            }
        }
    }
}

#[test]
fn pipeline_requests_keep_endpoint_authority() {
    let tree = crate::test_support::tempdir().unwrap();
    let input = tree.path().join("source");
    fs::write(&input, b"inside").unwrap();
    let (mut source, paths, _control) = registered_source_worker(&[&input]);
    let compared = |reference| Request::ReadComparedRange {
        path: b"/untrusted/spelling".to_vec(),
        source: reference,
        attempt: 0,
        off: 0,
        len: 6,
        expected: crate::hashing::HashAlgorithm::Blake3.hash(b"inside"),
    };
    assert!(matches!(
        source.handle(&compared(Some(paths[0].clone()))),
        Response::RangeMatched { .. }
    ));
    assert!(matches!(
        source.handle(&compared(None)),
        Response::EndpointError(_)
    ));
    let mut destination = destination_ops(tree.path());
    assert!(matches!(
        destination.handle(&compared(Some(paths[0].clone()))),
        Response::EndpointError(_)
    ));
    let stage = Request::StageBasis {
        path: path_bytes(&tree.path().join("new")),
        copy_id: [98; 16],
        len: 100,
        block: MIN_HASH_BLOCK_BYTES,
        allow_final: true,
        attempt: 0,
    };
    assert!(!stage.allowed_on_source_worker());
    assert!(matches!(FsOps::new().handle(&stage), Response::Err(_)));
    assert!(!tree.path().join("new").exists());
}

#[test]
fn retained_comparison_bytes_survive_donor_mutation_and_reject_replay() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = tree.path().join("file");
    fs::write(&path, b"old bytes").unwrap();
    let mut ops = destination_ops(tree.path());
    let id = [99; 16];
    let stage = ops.handle(&Request::StageBasis {
        path: path_bytes(&path),
        copy_id: id,
        len: 9,
        block: MIN_HASH_BLOCK_BYTES,
        allow_final: false,
        attempt: 2,
    });
    assert!(matches!(
        stage,
        Response::BasisStaged {
            compare_final: false
        }
    ));
    let hash = ops.handle(&Request::HashWindow {
        final_basis: true,
        path: path_bytes(&path),
        copy_id: id,
        off: 0,
        len: 9,
        block: 9,
        attempt: 2,
    });
    assert!(
        matches!(hash, Response::Hashes(h) if h == vec![ops.hash_policy.algorithm.hash(b"old bytes")])
    );
    fs::write(&path, b"new bytes").unwrap();
    let reuse = |copy_id, attempt, off, len| Request::ReuseComparedRange {
        path: path_bytes(&path),
        copy_id,
        attempt,
        off,
        len,
    };
    for request in [
        reuse([98; 16], 2, 0, 9),
        reuse(id, 1, 0, 9),
        reuse(id, 2, 1, 9),
        reuse(id, 2, 0, 8),
    ] {
        assert!(matches!(ops.handle(&request), Response::EndpointError(_)));
    }
    assert!(matches!(ops.handle(&reuse(id, 2, 0, 9)), Response::Ok));
    assert!(matches!(
        ops.handle(&reuse(id, 2, 0, 9)),
        Response::EndpointError(_)
    ));
    let staged = partial_path(&path, &id).unwrap();
    assert_eq!(fs::read(staged).unwrap(), b"old bytes");
    assert_eq!(fs::read(&path).unwrap(), b"new bytes");
}

#[test]
fn prefetched_comparison_window_keeps_current_bytes() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = tree.path().join("file");
    fs::write(&path, b"firstsecond").unwrap();
    let mut ops = destination_ops(tree.path());
    let id = [100; 16];
    assert!(matches!(
        ops.handle(&Request::StageBasis {
            path: path_bytes(&path),
            copy_id: id,
            len: 11,
            block: MIN_HASH_BLOCK_BYTES,
            allow_final: false,
            attempt: 2,
        }),
        Response::BasisStaged {
            compare_final: false
        }
    ));
    for (off, bytes) in [(0, b"first".as_slice()), (5, b"second".as_slice())] {
        let response = ops.handle(&Request::HashWindow {
            final_basis: true,
            path: path_bytes(&path),
            copy_id: id,
            off,
            len: bytes.len() as u32,
            block: bytes.len() as u64,
            attempt: 2,
        });
        assert!(
            matches!(response, Response::Hashes(h) if h == vec![ops.hash_policy.algorithm.hash(bytes)])
        );
    }
    fs::write(&path, b"replacement").unwrap();
    for (off, len) in [(0, 5), (5, 6)] {
        assert!(matches!(
            ops.handle(&Request::ReuseComparedRange {
                path: path_bytes(&path),
                copy_id: id,
                attempt: 2,
                off,
                len,
            }),
            Response::Ok
        ));
    }
    let staged = partial_path(&path, &id).unwrap();
    assert_eq!(fs::read(staged).unwrap(), b"firstsecond");
}

#[test]
fn equality_windows_keep_the_same_destination_inode() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let block = MIN_HASH_BLOCK_BYTES;
    fs::write(root.join("file"), vec![b'a'; (block * 2) as usize]).unwrap();
    let mut ops = FsOps::new();
    ops.destination_root = Some(Arc::new(Root::open(root).unwrap()));
    ops.destination_prefix = Some(path_bytes(root));
    let id = [94; 16];
    let request = |off| Request::HashAndHold {
        off,
        path: path_bytes(&root.join("file")),
        copy_id: id,
        block,
        len: block,
        condition: TargetCondition::Any,
        update: None,
    };
    let first = ops.handle(&request(0));
    fs::rename(root.join("file"), root.join("original")).unwrap();
    fs::write(root.join("file"), vec![b'b'; (block * 2) as usize]).unwrap();
    let second = ops.handle(&request(block));
    match (first, second) {
        (
            Response::HeldHashes {
                hashes: a, len: al, ..
            },
            Response::HeldHashes {
                hashes: b, len: bl, ..
            },
        ) => {
            assert_eq!(a, b);
            assert_eq!(al, block * 2);
            assert_eq!(al, bl);
        }
        other => panic!("unexpected responses {other:?}"),
    }
    for off in [1, u64::MAX - block + 1] {
        let response = ops.handle(&request(off));
        assert!(
            matches!(response, Response::Err(_) | Response::EndpointError(_)),
            "{response:?}"
        );
        assert!(format!("{response:?}").contains("invalid hash interval"));
    }
}

#[test]
fn directory_changes_share_each_directory_between_two_threads() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mkdir = |path: String| Op::Mkdir {
        path: path.into_bytes(),
        mode: 0o755,
        condition: TargetCondition::Any,
    };
    // Two busy directories, many directories of one entry each, and
    // operations that the selection leaves out.
    let mut ops = Vec::new();
    for index in 0..300 {
        ops.push(mkdir(format!("busy/a{index}")));
        ops.push(mkdir(format!("skipped/{index}")));
        ops.push(mkdir(format!("other/b{index}")));
        ops.push(mkdir(format!("single{index}/leaf")));
        // Removals are not bounded per directory; they only need their
        // results back in order.
        ops.push(Op::Unlink {
            path: format!("busy/old{index}").into_bytes(),
        });
    }
    let selected: Vec<usize> = (0..ops.len()).filter(|index| index % 5 != 1).collect();
    let active = [AtomicUsize::new(0), AtomicUsize::new(0)];
    let peak = [AtomicUsize::new(0), AtomicUsize::new(0)];
    let results = parallel_by_directory(PAR_MIN, &ops, &selected, |op| {
        let path = op_path(op);
        let busy = [&b"busy/a"[..], b"other/"]
            .iter()
            .position(|directory| path.starts_with(directory));
        if let Some(directory) = busy {
            let now = active[directory].fetch_add(1, Ordering::SeqCst) + 1;
            peak[directory].fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_micros(200));
            active[directory].fetch_sub(1, Ordering::SeqCst);
        }
        path.to_vec()
    });
    let expected: Vec<_> = selected
        .iter()
        .map(|&index| op_path(&ops[index]).to_vec())
        .collect();
    assert_eq!(results, expected);
    // The pool is shared, so a busy one may give a directory one thread.
    for directory in &peak {
        assert!((1..=2).contains(&directory.load(Ordering::SeqCst)));
    }
}

#[cfg(target_os = "linux")]
fn deleted_file_is_open(path: &Path) -> bool {
    // Inodes can be reused by parallel tests after the donor is closed. The
    // unique fixture path still identifies it after unlink or replacement.
    let mut deleted = path.as_os_str().to_os_string();
    deleted.push(" (deleted)");
    fs::read_dir("/proc/self/fd").unwrap().any(|entry| {
        let fd = entry.unwrap().path();
        match fs::read_link(&fd) {
            Ok(target) => target.as_os_str() == deleted,
            // Other tests can close descriptors while we enumerate them.
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => panic!("read descriptor {}: {error}", fd.display()),
        }
    })
}

#[cfg(target_os = "linux")]
#[test]
fn deleted_file_descriptor_check_distinguishes_replacement_and_other_files() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = tree.path().join("file");
    fs::write(&path, b"donor").unwrap();
    let donor = File::open(&path).unwrap();
    assert!(!deleted_file_is_open(&path));
    fs::remove_file(&path).unwrap();
    assert!(deleted_file_is_open(&path));

    fs::write(&path, b"replacement").unwrap();
    let replacement = File::open(&path).unwrap();
    let other_path = tree.path().join("other");
    fs::write(&other_path, b"other").unwrap();
    let other = File::open(&other_path).unwrap();
    fs::remove_file(&other_path).unwrap();
    assert!(deleted_file_is_open(&path));

    drop(donor);
    assert!(!deleted_file_is_open(&path));
    assert!(deleted_file_is_open(&other_path));
    drop((replacement, other));
}

#[cfg(target_os = "linux")]
#[test]
fn comparison_workers_release_donor_descriptors_before_publication() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = tree.path().join("file");
    fs::write(&path, b"abcdefgh").unwrap();
    let id = [103; 16];
    let mut creator = destination_ops(tree.path());
    assert!(matches!(
        creator.handle(&Request::StageBasis {
            path: path_bytes(&path),
            copy_id: id,
            len: 8,
            block: MIN_HASH_BLOCK_BYTES,
            allow_final: false,
            attempt: 0,
        }),
        Response::BasisStaged { .. }
    ));
    let mut workers = [destination_ops(tree.path()), destination_ops(tree.path())];
    for (index, ops) in workers.iter_mut().enumerate() {
        let off = index as u64 * 4;
        assert!(matches!(
            ops.handle(&Request::HashWindow {
                final_basis: true,
                path: path_bytes(&path),
                copy_id: id,
                off,
                len: 4,
                block: 4,
                attempt: 0,
            }),
            Response::Hashes(_)
        ));
        let request = if index == 0 {
            Request::ReuseComparedRange {
                path: path_bytes(&path),
                copy_id: id,
                attempt: 0,
                off,
                len: 4,
            }
        } else {
            Request::WriteRange {
                path: path_bytes(&path),
                inplace: false,
                copy_id: id,
                attempt: 0,
                off,
                hash: ops.hash_policy.payload_algorithm().hash(b"WXYZ"),
                data: b"WXYZ".to_vec().into(),
            }
        };
        assert!(matches!(ops.handle(&request), Response::Ok));
        assert!(ops.comparison_window.is_none());
    }
    let partial = partial_path(&path, &id).unwrap();
    fs::rename(partial, &path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"abcdWXYZ");
    // Keep all sessions alive while checking every descriptor, including those
    // owned by workers which never execute Finalize.
    assert!(!deleted_file_is_open(&path), "donor still open: {path:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn unconsumed_comparison_windows_do_not_pin_deleted_donors_after_failure() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = tree.path().join("file");
    fs::write(&path, b"abcdefgh").unwrap();
    let mut ops = destination_ops(tree.path());
    let id = [104; 16];
    for off in [0, 4] {
        assert!(matches!(
            ops.handle(&Request::HashWindow {
                path: path_bytes(&path),
                copy_id: id,
                off,
                len: 4,
                block: 4,
                attempt: 0,
                final_basis: true,
            }),
            Response::Hashes(_)
        ));
    }
    // A failed request leaves both the active and prefetched bytes unconsumed.
    assert!(!matches!(
        ops.handle(&Request::ReuseComparedRange {
            path: path_bytes(&path),
            copy_id: id,
            attempt: 0,
            off: 999,
            len: 4,
        }),
        Response::Ok
    ));
    fs::remove_file(&path).unwrap();
    assert_eq!(ops.comparison_window.as_ref().unwrap().blocks.len(), 2);
    assert!(
        !deleted_file_is_open(&path),
        "unconsumed comparison pinned deleted donor: {path:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn staged_basis_uses_apfs_clone_and_keeps_an_independent_snapshot() {
    let unit = MIN_HASH_BLOCK_BYTES;
    let old = 3 * unit;
    // A shorter file takes over whole units only.
    for (len, kept) in [(old - 1, old - unit), (old, old), (old * 2, old)] {
        let tree = crate::test_support::tempdir().unwrap();
        let path = tree.path().join("file");
        fs::write(&path, vec![7; old as usize]).unwrap();
        let id = [105; 16];
        let mut ops = destination_ops(tree.path());
        let response = ops.handle(&Request::StageBasis {
            path: path_bytes(&path),
            copy_id: id,
            len,
            block: unit,
            allow_final: true,
            attempt: 0,
        });
        // With a final donor, false proves that cloning created the sidecar;
        // falling back to buffered comparison returns compare_final=true.
        assert!(
            matches!(
                response,
                Response::BasisStaged {
                    compare_final: false
                }
            ),
            "APFS clone was not used: {response:?}"
        );
        let partial = partial_path(&path, &id).unwrap();
        fs::write(&path, vec![9; old as usize]).unwrap();
        let mut expected = vec![7; kept as usize];
        expected.resize(len as usize, 0);
        assert!(fs::read(partial).unwrap() == expected, "{len}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn late_close_is_reported_before_identity_conditioned_publication() {
    const CHILD: &str = "SYQ_TEST_CONDITIONAL_CLOSE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fsops::tests::late_close_is_reported_before_identity_conditioned_publication",
                "--nocapture",
            ])
            .env(CHILD, "1")
            // Fail the sidecar check before it can replace the destination.
            .env("SYQ_TEST_FAIL_WRITER_CLOSE", ".syq-tmp.")
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    for small in [true, false] {
        let directory = crate::test_support::tempdir().unwrap();
        let target = directory.path().join("target");
        fs::write(&target, b"previous good copy").unwrap();
        let before = fs::metadata(&target).unwrap();
        let mut ops = destination_ops(directory.path());
        ops.set_hash_policy(crate::hashing::HashPolicy::default());
        let copy_id = [83; 16];
        let data = b"updated contents";
        let meta = Meta {
            mode: 0o600,
            uid: 0,
            gid: 0,
            mtime: 1_500_000_000,
            mtime_nsec: 0,
            inode_metadata: None,
        };
        let condition = TargetCondition::Matches {
            dev: before.dev(),
            ino: before.ino(),
        };
        let error = if small {
            ops.put_small(&SmallPut {
                path: b"target".to_vec(),
                copy_id,
                data: data.to_vec(),
                hash: content_digest(data),
                meta,
                flags: flags::TIMES,
                inplace: false,
                condition,
                replaces: true,
                scanned: crate::proto::ScannedDestination::Unknown,
                clone_of: None,
                expected_hash: None,
            })
            .unwrap_err()
        } else {
            let partial = PartialTarget {
                path: b"target",
                id: &copy_id,
            };
            ops.prepare(
                partial,
                PrepareOptions {
                    size: data.len() as u64,
                    inplace: false,
                    mode: 0o600,
                    attempt: 0,
                    create_if_missing: true,
                    group: None,
                    update: None,
                },
            )
            .unwrap();
            ops.write_range(
                PartialTarget {
                    path: b"target",
                    id: &copy_id,
                },
                false,
                0,
                0,
                content_digest(data),
                data,
            )
            .unwrap();
            // Exercise publication through a reopened writer, as happens after
            // cache eviction or when another worker finishes the file.
            ops.fds.clear();
            ops.fd_order.clear();
            ops.finalize(b"target", false, &copy_id, &meta, flags::TIMES, condition)
                .unwrap_err()
        };
        assert!(
            error.to_string().contains("check destination writes"),
            "{error:#}"
        );
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::ENOSPC)
        );
        assert_eq!(fs::metadata(&target).unwrap().ino(), before.ino());
        assert_eq!(fs::metadata(&target).unwrap().mtime(), before.mtime());
        assert_eq!(fs::read(&target).unwrap(), b"previous good copy");
    }
}

/// A filesystem can say only once that a write failed, to whatever closes a
/// descriptor of the file next. A connection that ends, or makes room for other
/// files, is told instead of Finalize, which must fail all the same, also when
/// it is sent again. What was written is not resumed.
#[cfg(debug_assertions)]
#[test]
fn a_write_error_that_another_close_was_told_fails_the_file() {
    use crate::write_gate::FAIL_CLOSES;
    let meta = Meta {
        mode: 0o600,
        uid: 0,
        gid: 0,
        mtime: 1_500_000_000,
        mtime_nsec: 0,
        inode_metadata: None,
    };
    let data = b"new contents";
    for (inplace, told) in [
        (false, "a connection"),
        (false, "the cache"),
        (true, "a connection"),
    ] {
        let context = format!("inplace={inplace}, told {told}");
        let directory = crate::test_support::tempdir().unwrap();
        let connect = || {
            let mut ops = destination_ops(directory.path());
            ops.set_hash_policy(crate::hashing::HashPolicy::default());
            #[cfg(target_os = "linux")]
            ops.destination_root
                .as_ref()
                .unwrap()
                .assume_quiet_close_for_test(false);
            ops
        };
        let copy_id = [85; 16];
        let target = || PartialTarget {
            path: b"target",
            id: &copy_id,
        };
        let write = |ops: &mut FsOps, attempt| {
            let prepared = ops
                .prepare(
                    target(),
                    PrepareOptions {
                        size: data.len() as u64,
                        inplace,
                        mode: 0o600,
                        attempt,
                        create_if_missing: true,
                        group: None,
                        update: None,
                    },
                )
                .unwrap();
            let old = prepared.has_candidates.then(|| {
                let seeded = ops.seed_basis(target(), data.len() as u64, 1 << 16, None, attempt);
                seeded.unwrap().hashes
            });
            assert_eq!(prepared.partial_size, None, "{context}: resumed");
            assert!(old.is_none_or(|old| old.is_empty()), "{context}: resumed");
            ops.write_range(target(), inplace, attempt, 0, content_digest(data), data)
                .unwrap();
        };
        let finalize = |ops: &mut FsOps| {
            ops.finalize(
                b"target",
                inplace,
                &copy_id,
                &meta,
                flags::TIMES,
                TargetCondition::Absent,
            )
        };
        let mut writer = connect();
        let mut other = connect();
        write(&mut writer, 0);
        FAIL_CLOSES.set(1);
        if told == "the cache" {
            while !writer.fds.is_empty() {
                let oldest = writer.fd_order.remove(0);
                writer.fds.remove(&oldest);
            }
        }
        drop(writer);
        assert_eq!(FAIL_CLOSES.get(), 0, "{context}");
        for _ in 0..2 {
            let error = finalize(&mut other).unwrap_err();
            assert!(
                format!("{error:#}").contains("check destination writes"),
                "{context}: {error:#}"
            );
        }
        if inplace {
            continue;
        }
        assert!(!directory.path().join("target").exists(), "{context}");
        write(&mut other, 1);
        finalize(&mut other).unwrap();
        assert_eq!(
            fs::read(directory.path().join("target")).unwrap(),
            data,
            "{context}"
        );
    }
}

/// A written file is checked by closing a duplicate of its descriptor
/// wherever a close can report a write error, and not on a root's own
/// filesystem when its close reports none. A file on another device, or one
/// whose device the caller does not know, is checked whatever it is on.
#[cfg(target_os = "linux")]
#[test]
fn written_files_are_checked_at_close_only_where_a_close_reports() {
    let closes = || super::partial::WRITER_CLOSES.replace(0);
    let meta = Meta {
        mode: 0o600,
        uid: 0,
        gid: 0,
        mtime: 1_500_000_000,
        mtime_nsec: 0,
        inode_metadata: None,
    };
    let data = b"updated contents";
    for (quiet, expected) in [(true, 0), (false, 1)] {
        for (small, inplace) in [(true, false), (true, true), (false, false), (false, true)] {
            let context = format!("quiet={quiet}, small={small}, inplace={inplace}");
            let directory = crate::test_support::tempdir().unwrap();
            let mut ops = destination_ops(directory.path());
            ops.set_hash_policy(crate::hashing::HashPolicy::default());
            ops.destination_root
                .as_ref()
                .unwrap()
                .assume_quiet_close_for_test(quiet);
            let copy_id = [84; 16];
            closes();
            if small {
                ops.put_small(&SmallPut {
                    path: b"target".to_vec(),
                    copy_id,
                    data: data.to_vec(),
                    hash: content_digest(data),
                    meta: meta.clone(),
                    flags: flags::TIMES,
                    inplace,
                    condition: TargetCondition::Absent,
                    replaces: false,
                    scanned: crate::proto::ScannedDestination::Unknown,
                    clone_of: None,
                    expected_hash: None,
                })
                .unwrap();
            } else {
                let partial = || PartialTarget {
                    path: b"target",
                    id: &copy_id,
                };
                ops.prepare(
                    partial(),
                    PrepareOptions {
                        size: data.len() as u64,
                        inplace,
                        mode: 0o600,
                        attempt: 0,
                        create_if_missing: true,
                        group: None,
                        update: None,
                    },
                )
                .unwrap();
                ops.write_range(partial(), inplace, 0, 0, content_digest(data), data)
                    .unwrap();
                ops.finalize(
                    b"target",
                    inplace,
                    &copy_id,
                    &meta,
                    flags::TIMES,
                    TargetCondition::Absent,
                )
                .unwrap();
            }
            assert_eq!(closes(), expected, "{context}");
            assert_eq!(
                fs::read(directory.path().join("target")).unwrap(),
                data,
                "{context}"
            );
        }
    }
    let directory = crate::test_support::tempdir().unwrap();
    let root = Root::open(directory.path()).unwrap();
    root.assume_quiet_close_for_test(true);
    let file: crate::write_gate::HeldFile =
        File::create(directory.path().join("file")).unwrap().into();
    let dev = file.metadata().unwrap().dev();
    let label = Path::new("file");
    super::partial::check_written_file(&root, Some(dev), &file, label).unwrap();
    assert_eq!(closes(), 0);
    // Another filesystem beneath the root is not known to be the one read.
    super::partial::check_written_file(&root, Some(dev + 1), &file, label).unwrap();
    assert_eq!(closes(), 1);
    super::partial::check_written_file(&root, None, &file, label).unwrap();
    assert_eq!(closes(), 1);
}

/// The check can be the only one that is told of a lost write. If its answer is lost with
/// a connection, the file is finished again.
#[cfg(debug_assertions)]
#[test]
fn what_the_check_of_a_files_writes_is_told_stays_with_the_file() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = Root::open(directory.path()).unwrap();
    let file: crate::write_gate::HeldFile =
        File::create(directory.path().join("file")).unwrap().into();
    let check = || super::partial::check_written_file(&root, None, &file, Path::new("file"));
    check().unwrap();
    // macOS asks with `fsync`, and others by closing a duplicate.
    if cfg!(target_os = "macos") {
        std::env::set_var("SYQ_TEST_FAIL_WRITER_CLOSE", "file");
    } else {
        crate::write_gate::FAIL_CLOSES.set(1);
    }
    for _ in 0..2 {
        let error = check().unwrap_err();
        let told = error.downcast_ref::<io::Error>().unwrap();
        assert_eq!(told.raw_os_error(), Some(libc::ENOSPC));
        std::env::remove_var("SYQ_TEST_FAIL_WRITER_CLOSE");
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn native_copy_reports_original_writer_close_error() {
    const CHILD: &str = "SYQ_TEST_NATIVE_CLOSE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fsops::tests::native_copy_reports_original_writer_close_error",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("SYQ_TEST_FAIL_WRITER_CLOSE", ".syq-tmp.")
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let directory = crate::test_support::tempdir().unwrap();
    let source = directory.path().join("source");
    let destination = directory.path().join("destination");
    fs::write(&source, vec![b'x'; 1 << 20]).unwrap();
    fs::create_dir(&destination).unwrap();
    let target = destination.join("target");
    fs::write(&target, b"previous good copy").unwrap();
    let before = fs::metadata(&target).unwrap();
    let (mut worker, sources, _control) = registered_source_worker(&[&source]);
    worker.destination_root = Some(Arc::new(Root::open(&destination).unwrap()));
    // CopyLocal must collect this error itself. Checking only in Finalize
    // misses an error discarded when the original writer is dropped.
    let error = worker
        .copy_local(
            &sources[0],
            b"target",
            CopyLocalPolicy {
                replace_partial: false,
                inplace: false,
                allow_sequential_nfs_fallback: false,
                allow_sequential_local_fallback: true,
                progress: &mut |_| Ok(()),
                group: None,
                update: None,
            },
            &[84; 16],
            1 << 20,
            0o600,
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("check destination writes"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::ENOSPC)
    );
    assert_eq!(fs::read(&target).unwrap(), b"previous good copy");
    assert_eq!(fs::metadata(&target).unwrap().ino(), before.ino());
}

#[cfg(target_os = "linux")]
#[test]
fn only_network_filesystem_types_count_as_network_destinations() {
    for local in [
        libc::EXT4_SUPER_MAGIC as u32,
        libc::XFS_SUPER_MAGIC as u32,
        libc::BTRFS_SUPER_MAGIC as u32,
        libc::TMPFS_MAGIC as u32,
        libc::OVERLAYFS_SUPER_MAGIC as u32,
        0x2fc1_2fc1, // ZFS
    ] {
        assert!(!fs_caps::type_facts(local).network, "{local:#x}");
    }
    for network in [
        libc::NFS_SUPER_MAGIC as u32,
        libc::FUSE_SUPER_MAGIC as u32,
        libc::SMB_SUPER_MAGIC as u32,
        0xfe53_4d42,
        0xff53_4d42,
        0x00c3_6400,
    ] {
        assert!(fs_caps::type_facts(network).network, "{network:#x}");
    }
}

#[test]
fn destination_filesystem_info_reports_whether_the_destination_is_networked() {
    let tree = crate::test_support::tempdir().unwrap();
    let mut ops = FsOps::new();
    ops.destination_root = Some(Arc::new(Root::open(tree.path()).unwrap()));
    let info = ops.destination_filesystem_info(false, None).unwrap();
    let directory = File::open(tree.path()).unwrap();
    let dev = directory.metadata().unwrap().dev();
    assert_eq!(info.network, on_network_file_system(&directory, dev));
}

#[test]
fn temporary_directory_access_is_explicit_and_reports_only_changes() {
    let temporary = crate::test_support::tempdir().unwrap();
    let dir = temporary.path().join("owned");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let mut operations = destination_ops(temporary.path());
    assert!(operations
        .apply(&[Op::Mkdir {
            path: b"owned".to_vec(),
            mode: 0o777,
            condition: TargetCondition::Any
        }])
        .iter()
        .all(Result::is_ok));
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o500);
    let metadata = fs::metadata(&dir).unwrap();
    let request = Request::WidenDirectories {
        access: 0o700,
        remember: true,
        directories: vec![(
            path_bytes(&dir),
            TargetCondition::Matches {
                dev: metadata.dev(),
                ino: metadata.ino(),
            },
        )],
    };
    let Response::WidenedDirectories(results) = operations.handle(&request) else {
        panic!("unexpected response")
    };
    let saved = results[0].as_ref().unwrap();
    if is_superuser() {
        assert!(saved.is_none());
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o500);
    } else {
        let saved = saved.unwrap();
        assert_eq!(saved.mode, 0o500);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let Response::WidenedDirectories(again) = operations.handle(&request) else {
            panic!("unexpected response")
        };
        assert!(matches!(again.as_slice(), [Ok(None)]));
        restore_directory_mode(
            &Root::open(temporary.path()).unwrap(),
            &RelativePath::new(b"owned").unwrap(),
            saved,
            &dir,
        )
        .unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o500);
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn temporary_directory_access_rejects_unrooted_and_stale_requests() {
    let temporary = crate::test_support::tempdir().unwrap();
    let dir = temporary.path().join("owned");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let metadata = fs::metadata(&dir).unwrap();
    let request = Request::WidenDirectories {
        access: 0o700,
        remember: true,
        directories: vec![(
            path_bytes(&dir),
            TargetCondition::Matches {
                dev: metadata.dev(),
                ino: metadata.ino() + 1,
            },
        )],
    };
    assert!(matches!(FsOps::new().handle(&request), Response::Err(_)));
    let Response::WidenedDirectories(results) = destination_ops(temporary.path()).handle(&request)
    else {
        panic!("unexpected response")
    };
    assert!(results[0].is_err());
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o500);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn permission_hint_requires_an_owned_directory_missing_needed_bits() {
    if is_superuser() {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let dir = temporary.path().join("owned");
    fs::create_dir(&dir).unwrap();
    let root = Root::open(temporary.path()).unwrap();
    let path = RelativePath::new(b"owned/new").unwrap();
    assert!(directory_permission_hint(&root, &path, 0o300).is_none());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(directory_permission_hint(&root, &path, 0o300).is_some());
    assert!(directory_permission_hint(&root, &path, 0o100).is_none());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn creations_wait_for_their_parents_created_in_the_same_request() {
    let mkdir = |path: &[u8]| Op::Mkdir {
        path: path.to_vec(),
        mode: 0o700,
        condition: TargetCondition::Any,
    };
    let ops = [
        mkdir(b"a/b/c"),
        mkdir(b"a"),
        Op::Symlink {
            path: b"a/b/link".to_vec(),
            target: b"target".to_vec(),
            condition: TargetCondition::Any,
            meta: Default::default(),
            flags: 0,
        },
        mkdir(b"x/y"),
        mkdir(b"a/b"),
    ];
    let all: Vec<usize> = (0..ops.len()).collect();
    assert_eq!(
        creation_waves(&ops, &all),
        vec![vec![1, 3], vec![4], vec![0, 2]]
    );
    // Without a parent in the request, everything stays in one wave.
    assert_eq!(creation_waves(&ops, &[0, 2, 3]), vec![vec![0, 2, 3]]);
}

/// A retry in another receiver process finds the file an interrupted
/// attempt created. The sender's scan found nothing there before the copy,
/// so the file still gets a new file's mode, not the owner write it was
/// created with to be filled.
#[test]
fn an_in_place_retry_gives_a_file_the_scan_found_absent_a_new_files_mode() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("file");
    fs::write(&target, b"par").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let target_bytes = b"file".as_slice();
    let copy_id = [9; 16];
    let mut operations = FsOps::test_restricted(dir.path());
    let source_mode = 0o100444;
    operations
        .prepare(
            PartialTarget {
                path: target_bytes,
                id: &copy_id,
            },
            PrepareOptions {
                size: 3,
                inplace: true,
                mode: source_mode & 0o777,
                attempt: 1,
                create_if_missing: true,
                group: None,
                update: None,
            },
        )
        .unwrap();
    operations
        .write_range(
            PartialTarget {
                path: target_bytes,
                id: &copy_id,
            },
            true,
            1,
            0,
            content_digest(b"new"),
            b"new",
        )
        .unwrap();
    operations
        .finalize_expected(
            None,
            target_bytes,
            true,
            &copy_id,
            &Meta {
                inode_metadata: None,
                mode: source_mode,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags::RECEIVER_MODE,
            ScannedDestination::Absent,
            TargetCondition::Any,
        )
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert_eq!(
        fs::metadata(&target).unwrap().mode() & 0o7777,
        0o444 & !crate::fsops::limits::process_umask()
    );
}

#[test]
fn temporary_search_access_restores_retained_inode_after_rename() {
    if is_superuser() {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let selected = temp.path().join("selected");
    let moved = temp.path().join("moved");
    fs::create_dir(&selected).unwrap();
    let file = File::open(&selected).unwrap();
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o600)).unwrap();
    {
        let mut access = TemporaryDirectorySearchAccess::new(true, None);
        access.prepare(&file).unwrap();
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o700);
        fs::rename(&selected, &moved).unwrap();
        fs::create_dir(&selected).unwrap();
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o711)).unwrap();
    }
    assert_eq!(fs::metadata(&moved).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&selected).unwrap().mode() & 0o777, 0o711);
    fs::set_permissions(&moved, fs::Permissions::from_mode(0o700)).unwrap();
}

/// `--widen-dirs=all` gives each owned ancestor the search permission the
/// lookup needs, the nearest existing one write permission when part of the
/// destination is missing, and nothing else; restoring puts every exact mode
/// back, last change first.
#[test]
fn destination_path_access_widens_only_what_reaching_the_destination_needs() {
    if is_superuser() {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let modes = [("a", 0o600), ("a/b", 0o500), ("a/b/c", 0o500)];
    fs::create_dir_all(temp.path().join("a/b/c")).unwrap();
    // Open the tree from the top, then narrow it from the bottom.
    let set = |modes: &[(&str, u32)]| {
        for (path, _) in modes {
            fs::set_permissions(temp.path().join(path), fs::Permissions::from_mode(0o700)).unwrap();
        }
        for (path, mode) in modes.iter().rev() {
            fs::set_permissions(temp.path().join(path), fs::Permissions::from_mode(*mode)).unwrap();
        }
    };
    let mode = |path: &str| fs::metadata(temp.path().join(path)).unwrap().mode() & 0o7777;
    for (create_missing, target) in [
        (true, "a/b/c/new/leaf"),
        (false, "a/b/c/new/leaf"),
        (true, "a/b/c"),
    ] {
        set(&modes);
        let mut access = TemporaryDirectorySearchAccess::default();
        prepare_destination_path(
            temp.path().join(target).as_os_str().as_bytes(),
            OperatorSymlinkPolicy::Refuse,
            create_missing,
            &mut access,
        )
        .unwrap();
        let case = format!("{target}, create={create_missing}");
        // `a` needed search to reach `b`; `b` already had it.
        assert_eq!(mode("a"), 0o700, "{case}");
        assert_eq!(mode("a/b"), 0o500, "{case}");
        // `c` is the nearest existing directory of a missing destination,
        // or the destination itself, which this never changes.
        let creates = create_missing && target != "a/b/c";
        assert_eq!(mode("a/b/c"), if creates { 0o700 } else { 0o500 }, "{case}");
        access.restore().unwrap();
        assert_eq!(mode("a"), 0o600, "{case}");
        // Reopen `a` to read what lies beneath it.
        set(&[("a", 0o700)]);
        assert_eq!(mode("a/b"), 0o500, "{case}");
        assert_eq!(mode("a/b/c"), 0o500, "{case}");
    }
    // Leave the tree removable.
    set(&[("a", 0o700), ("a/b", 0o700), ("a/b/c", 0o700)]);
}

#[test]
fn ancestry_access_restores_after_request_error() {
    if is_superuser() {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("source");
    let destination = temp.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    let session = DescriptorSessionSlot::default();
    let ticket = session.register(File::open(&source).unwrap()).unwrap();
    let mut ops = FsOps::new();
    ops.check_operator_directory(
        destination.as_os_str().as_bytes(),
        false,
        OperatorSymlinkPolicy::Refuse,
        false,
    )
    .unwrap();
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o600)).unwrap();
    let result = ops.check_operator_directory_ancestry(
        &[DirectoryAncestryCheck {
            source_root: ticket,
            source_is_directory: true,
            suffixes: vec![Vec::new(), b"invalid\0suffix".to_vec()],
        }],
        &[],
        Some(true),
    );
    assert!(result.unwrap_err().to_string().contains("NUL"));
    assert_eq!(fs::metadata(&destination).unwrap().mode() & 0o777, 0o600);
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o700)).unwrap();
}

/// The parent of an exact placement, or the nearest existing ancestor of a
/// missing destination, lies outside the copy: ancestry access never widens
/// it, while a directory inside the copy gains search only until the reply.
#[test]
fn ancestry_access_widens_only_directories_inside_the_copy() {
    if is_superuser() {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("source");
    let parent = temp.path().join("parent");
    let copied = parent.join("copied");
    fs::create_dir(&source).unwrap();
    fs::create_dir_all(&copied).unwrap();
    let session = DescriptorSessionSlot::default();
    let ticket = session.register(File::open(&source).unwrap()).unwrap();
    let check = |selected: &Path, suffix: &[u8], selection_in_copy: bool| {
        let mut ops = FsOps::new();
        ops.check_operator_directory(
            selected.as_os_str().as_bytes(),
            true,
            OperatorSymlinkPolicy::Refuse,
            false,
        )?;
        ops.check_operator_directory_ancestry(
            &[DirectoryAncestryCheck {
                source_root: ticket.clone(),
                source_is_directory: true,
                suffixes: vec![suffix.to_vec()],
            }],
            &[],
            Some(selection_in_copy),
        )
    };
    for (selected, suffix, selection_in_copy, succeeds) in [
        // Exact placement of parent/copied: the parent is not widened.
        (parent.clone(), b"copied".as_slice(), false, false),
        // A missing destination beneath parent: its parent is not widened,
        // whether selection or the ancestry walk meets it first.
        (parent.join("missing"), b"".as_slice(), true, false),
        (parent.clone(), b"missing".as_slice(), false, false),
        // The container itself is in the copy.
        (parent.clone(), b"".as_slice(), true, true),
    ] {
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::metadata(&parent).unwrap();
        let result = check(&selected, suffix, selection_in_copy);
        let after = fs::metadata(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result.is_ok(), succeeds, "{selected:?} {result:?}");
        assert_eq!(after.mode() & 0o777, 0o600);
        if !succeeds {
            assert!(error_is_kind(
                &result.unwrap_err(),
                io::ErrorKind::PermissionDenied
            ));
            assert_eq!(
                (after.ctime(), after.ctime_nsec()),
                (before.ctime(), before.ctime_nsec())
            );
        }
    }
    // Inside the copy, an unsearchable destination directory is widened
    // only while its ancestry is checked.
    fs::set_permissions(&copied, fs::Permissions::from_mode(0o600)).unwrap();
    let result = check(&parent, b"copied", false);
    let after = fs::metadata(&copied).unwrap();
    fs::set_permissions(&copied, fs::Permissions::from_mode(0o700)).unwrap();
    let source = fs::metadata(&source).unwrap();
    assert_eq!(
        result.unwrap(),
        vec![SourceDirectoryRelations {
            relations: vec![DirectoryRelation::Separate],
            shared: DirectoryRelation::Separate,
            directory: (source.dev(), source.ino()),
        }]
    );
    assert_eq!(after.mode() & 0o777, 0o600);
}

#[test]
fn searchable_destination_selection_checks_kernel_access_without_chmod() {
    if is_superuser() {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let destination = temporary.path().join("selected");
    fs::create_dir(&destination).unwrap();
    for mode in [0o100, 0o300, 0o500, 0o600, 0o400] {
        fs::set_permissions(&destination, fs::Permissions::from_mode(mode)).unwrap();
        let before = fs::metadata(&destination).unwrap();
        let mut ops = FsOps::new();
        let response = ops.handle(&Request::CheckOperatorDirectory {
            path: path_bytes(&destination),
            allow_missing: false,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
        });
        assert_eq!(
            matches!(response, Response::DirectorySelection(Some(_))),
            mode & 0o100 != 0,
            "mode {mode:o}: {response:?}"
        );
        assert_eq!(ops.operator_selection.is_some(), mode & 0o100 != 0);
        let after = fs::metadata(&destination).unwrap();
        assert_eq!(after.mode(), before.mode());
        assert_eq!(
            (after.ctime(), after.ctime_nsec()),
            (before.ctime(), before.ctime_nsec())
        );
    }
    // Native copies can still select a readable unsearchable root.
    assert!(matches!(
        FsOps::new().handle(&Request::CheckOperatorDirectory {
            path: path_bytes(&destination),
            allow_missing: false,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: false,
        }),
        Response::DirectorySelection(Some(_))
    ));
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o700)).unwrap();
    let link = temporary.path().join("link");
    std::os::unix::fs::symlink(&destination, &link).unwrap();
    assert!(!matches!(
        FsOps::new().handle(&Request::CheckOperatorDirectory {
            path: path_bytes(&link),
            allow_missing: false,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
        }),
        Response::DirectorySelection(_)
    ));
}

/// Pruning may remove a directory it widened. Its identity can come back
/// for a new directory, which must not take the mode saved for the old one.
#[test]
fn removed_widened_directories_are_forgotten() {
    if is_superuser() {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let dir = temporary.path().join("extra");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    let metadata = fs::metadata(&dir).unwrap();
    let mut operations = destination_ops(temporary.path());
    let Response::WidenedDirectories(results) = operations.handle(&Request::WidenDirectories {
        access: 0o700,
        remember: true,
        directories: vec![(
            path_bytes(&dir),
            TargetCondition::Matches {
                dev: metadata.dev(),
                ino: metadata.ino(),
            },
        )],
    }) else {
        panic!("unexpected response")
    };
    assert_eq!(results[0].as_ref().unwrap().unwrap().mode, 0o555);
    assert!(operations.receiver_directories.has_widened());
    let removed = operations.handle(&Request::Apply {
        ops: vec![Op::Rmdir {
            path: path_bytes(&dir),
        }],
    });
    assert!(
        matches!(&removed, Response::Applied(errors) if errors.iter().all(Result::is_ok)),
        "{removed:?}"
    );
    assert!(!dir.exists());
    assert!(!operations.receiver_directories.has_widened());
}

#[test]
fn a_retry_reads_a_held_stage_whose_finalize_removed_read_permission() {
    // A publication that fails after Finalize gave the stage its final mode,
    // here write-only, leaves a partial worth resuming. The retry reads it
    // through the descriptor the receiver holds, which still reads it.
    let temporary = crate::test_support::tempdir().unwrap();
    let id = [219; 16];
    let data: Vec<u8> = (0..2 << 20).map(|i: u32| (i % 251) as u8).collect();
    let mut ops = destination_ops(temporary.path());
    let target = || PartialTarget {
        path: b"file",
        id: &id,
    };
    ops.prepare(
        target(),
        PrepareOptions {
            size: data.len() as u64,
            inplace: false,
            mode: 0o200,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        },
    )
    .unwrap();
    ops.write_range(target(), false, 0, 0, content_digest(&data), &data)
        .unwrap();
    // A directory at the target makes publication fail after the metadata
    // step.
    fs::create_dir(temporary.path().join("file")).unwrap();
    let meta = Meta {
        inode_metadata: None,
        mode: 0o200,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    assert!(ops
        .finalize(
            b"file",
            false,
            &id,
            &meta,
            flags::MODE,
            TargetCondition::Any
        )
        .is_err());
    fs::remove_dir(temporary.path().join("file")).unwrap();
    let seeded = ops.seed_basis(target(), data.len() as u64, MIN_HASH_BLOCK_BYTES, None, 1);
    // Restore the fixture's permissions even if resuming failed.
    let partial = partial_path(&temporary.path().join("file"), &id).unwrap();
    fs::set_permissions(partial, fs::Permissions::from_mode(0o600)).unwrap();
    let expected: Vec<_> = data
        .chunks(MIN_HASH_BLOCK_BYTES as usize)
        .map(content_digest)
        .collect();
    assert!(seeded.unwrap().hashes == expected);
}

#[test]
fn finalizing_again_after_a_failed_finalize_publishes_the_held_stage() {
    // A Finalize that fails keeps the stage held, so the next one, once
    // what stood in the way is gone, publishes it.
    let temporary = crate::test_support::tempdir().unwrap();
    let id = [221; 16];
    let data: Vec<u8> = (0..2 << 20).map(|i: u32| (i % 241) as u8).collect();
    let mut ops = destination_ops(temporary.path());
    let target = || PartialTarget {
        path: b"file",
        id: &id,
    };
    ops.prepare(
        target(),
        PrepareOptions {
            size: data.len() as u64,
            inplace: false,
            mode: 0o644,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        },
    )
    .unwrap();
    ops.write_range(target(), false, 0, 0, content_digest(&data), &data)
        .unwrap();
    let meta = Meta {
        inode_metadata: None,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    let finalize = |ops: &mut FsOps| {
        ops.finalize(
            b"file",
            false,
            &id,
            &meta,
            flags::MODE,
            TargetCondition::Any,
        )
    };
    fs::create_dir(temporary.path().join("file")).unwrap();
    assert!(finalize(&mut ops).is_err());
    fs::remove_dir(temporary.path().join("file")).unwrap();
    // Another connection of the copy finalizes it.
    let mut other = destination_ops(temporary.path());
    finalize(&mut other).unwrap();
    assert!(fs::read(temporary.path().join("file")).unwrap() == data);
    assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 1);
}

/// Prepare `file` in place in `ops` for attempt `attempt`, `size` bytes.
fn prepare_inplace(ops: &mut FsOps, id: &CopyId, attempt: u32, size: u64) -> Result<Preparation> {
    ops.prepare(
        PartialTarget { path: b"file", id },
        PrepareOptions {
            size,
            inplace: true,
            mode: 0o644,
            attempt,
            create_if_missing: true,
            group: None,
            update: None,
        },
    )
}

#[test]
fn an_inplace_retry_writes_the_file_it_holds_without_opening_the_name() {
    // Root may open any file for writing, so the case proves nothing there.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let id = [222; 16];
    let path = temporary.path().join("file");
    let mut ops = destination_ops(temporary.path());
    prepare_inplace(&mut ops, &id, 0, 3).unwrap();
    // Opening the name for writing now fails, so the retry can write only
    // through the descriptor it holds.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
    let mut other = destination_ops(temporary.path());
    prepare_inplace(&mut other, &id, 1, 3).unwrap();
    let target = PartialTarget {
        path: b"file",
        id: &id,
    };
    other
        .write_range(target, true, 1, 0, content_digest(b"new"), b"new")
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
}

#[test]
fn a_new_inplace_file_swapped_out_between_attempts_fails_the_file() {
    // The retry finds another file at the name of the one the copy created:
    // it writes nothing there, however often it is tried.
    let temporary = crate::test_support::tempdir().unwrap();
    let id = [223; 16];
    let path = temporary.path().join("file");
    let mut ops = destination_ops(temporary.path());
    prepare_inplace(&mut ops, &id, 0, 3).unwrap();
    fs::rename(&path, temporary.path().join("aside")).unwrap();
    fs::write(&path, b"planted").unwrap();
    // A Finalize that fails keeps the moved file held.
    let meta = Meta {
        inode_metadata: None,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    assert!(ops
        .finalize(
            b"file",
            true,
            &id,
            &meta,
            flags::MODE,
            TargetCondition::Absent,
        )
        .is_err());
    for attempt in [1, 2] {
        let error = prepare_inplace(&mut ops, &id, attempt, 3).unwrap_err();
        assert!(
            format!("{error:#}").contains("was replaced while this copy wrote it in place"),
            "{error:#}"
        );
    }
    assert_eq!(fs::read(&path).unwrap(), b"planted");
}

#[test]
fn an_existing_file_under_an_inplace_request_is_never_written() {
    // syq writes only into files it created: an in-place request for a
    // name that holds a file writes a stage, which a retry keeps writing
    // whatever is put at the name meanwhile, and Finalize publishes it over
    // whatever the name then holds, as any changed file is replaced.
    let temporary = crate::test_support::tempdir().unwrap();
    let id = [224; 16];
    let path = temporary.path().join("file");
    fs::write(&path, b"old").unwrap();
    fs::hard_link(&path, temporary.path().join("outside")).unwrap();
    let mut ops = destination_ops(temporary.path());
    prepare_inplace(&mut ops, &id, 0, 3).unwrap();
    fs::rename(&path, temporary.path().join("aside")).unwrap();
    fs::write(&path, b"another").unwrap();
    let mut other = destination_ops(temporary.path());
    prepare_inplace(&mut other, &id, 1, 3).unwrap();
    other
        .write_range(
            PartialTarget {
                path: b"file",
                id: &id,
            },
            true,
            1,
            0,
            content_digest(b"new"),
            b"new",
        )
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"another");
    other
        .finalize(
            b"file",
            true,
            &id,
            &Meta {
                inode_metadata: None,
                mode: 0o640,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags::MODE,
            TargetCondition::Any,
        )
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o640);
    for name in ["aside", "outside"] {
        assert_eq!(fs::read(temporary.path().join(name)).unwrap(), b"old");
        assert_ne!(
            fs::metadata(temporary.path().join(name)).unwrap().mode() & 0o7777,
            0o640
        );
    }
}

#[test]
fn finalizing_a_new_inplace_file_checks_that_its_name_still_leads_to_it() {
    // A file renamed into the place of a new in-place file after its data
    // was written gets none of the copy's metadata, and the copy fails the
    // file rather than report it finished.
    let temporary = crate::test_support::tempdir().unwrap();
    let id = [225; 16];
    let path = temporary.path().join("file");
    let mut ops = destination_ops(temporary.path());
    prepare_inplace(&mut ops, &id, 0, 3).unwrap();
    ops.write_range(
        PartialTarget {
            path: b"file",
            id: &id,
        },
        true,
        0,
        0,
        content_digest(b"new"),
        b"new",
    )
    .unwrap();
    fs::rename(&path, temporary.path().join("aside")).unwrap();
    fs::write(&path, b"planted").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let error = ops
        .finalize(
            b"file",
            true,
            &id,
            &Meta {
                inode_metadata: None,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags::MODE | flags::TIMES,
            TargetCondition::Any,
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("changed during update"),
        "{error:#}"
    );
    let planted = fs::metadata(&path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"planted");
    assert_eq!(planted.mode() & 0o7777, 0o600);
    assert_ne!(planted.mtime(), 0);
}

/// Two directories on different filesystems below one root: `/`, and a
/// new one in `/dev/shm`, with its path from the root and the devices of
/// the root and of the directory.
#[cfg(target_os = "linux")]
fn below_the_root_on_another_filesystem() -> (tempfile::TempDir, Vec<u8>, u64, u64) {
    let directory = tempfile::tempdir_in("/dev/shm").unwrap();
    let below = directory.path().strip_prefix("/").unwrap();
    let (root_dev, directory_dev) = (
        fs::metadata("/").unwrap().dev(),
        fs::metadata(directory.path()).unwrap().dev(),
    );
    assert_ne!(root_dev, directory_dev, "the test needs two filesystems");
    let relative = below.as_os_str().as_bytes().to_vec();
    (directory, relative, root_dev, directory_dev)
}

#[cfg(target_os = "linux")]
#[test]
fn a_directorys_identity_is_judged_by_its_own_filesystem() {
    // A directory below the root can be another filesystem's mount point:
    // whether its scanned identity binds its metadata is that filesystem's
    // profile's to say, not the root's.
    let (shm, below, root_dev, directory_dev) = below_the_root_on_another_filesystem();
    let path = shm.path().join("directory");
    for (root_trusted, directory_trusted) in [(false, true), (true, false)] {
        let _ = fs::remove_dir(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let found = fs::metadata(&path).unwrap();
        let _profiles = crate::fsops::override_profiles_for_test(move |dev, _| {
            let trusted = if dev == root_dev {
                root_trusted
            } else {
                assert_eq!(dev, directory_dev);
                directory_trusted
            };
            Profile {
                link_counts_trusted: trusted,
                ..Profile::LOCAL
            }
        });
        let target = RootedTarget {
            root: Arc::new(Root::open(Path::new("/")).unwrap()),
            relative: RelativePath::new(&[&below[..], b"/directory"].concat()).unwrap(),
            label: path.clone(),
            create_missing_parents: false,
        };
        let meta = Meta {
            inode_metadata: None,
            mode: 0o750,
            uid: found.uid(),
            gid: found.gid(),
            mtime: 0,
            mtime_nsec: 0,
        };
        // An identity other than the directory's.
        let renumbered = TargetCondition::Matches {
            dev: found.dev(),
            ino: found.ino() + 1,
        };
        let applied = set_meta_rooted(&target, &meta, flags::MODE, renumbered, true);
        let mode = fs::metadata(&path).unwrap().mode() & 0o7777;
        if directory_trusted {
            assert!(applied.is_err(), "root trusted {root_trusted}");
            assert_eq!(mode, 0o700);
        } else {
            applied.unwrap();
            assert_eq!(mode, 0o750);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_stage_is_opened_without_exclusive_creation_only_on_a_trusted_filesystem() {
    // An empty stage of ours at the name is used as created only where the
    // stage's own filesystem's link counts show that no other name leads
    // to it; on another one mounted below a trusted root it is replaced.
    let (shm, below, root_dev, directory_dev) = below_the_root_on_another_filesystem();
    let id = [225; 16];
    for directory_trusted in [true, false] {
        let _profiles = crate::fsops::override_profiles_for_test(move |dev, _| {
            let trusted = dev == root_dev || (dev == directory_dev && directory_trusted);
            Profile {
                link_counts_trusted: trusted,
                ..Profile::LOCAL
            }
        });
        let mut ops = destination_ops(Path::new("/"));
        let name = format!("file-{directory_trusted}");
        let path = |name: &str| [&below[..], b"/", name.as_bytes()].concat();
        let prepare = |ops: &mut FsOps, name: &str| {
            ops.prepare(
                PartialTarget {
                    path: &path(name),
                    id: &id,
                },
                PrepareOptions {
                    size: 8,
                    inplace: false,
                    mode: 0o644,
                    attempt: 0,
                    create_if_missing: true,
                    group: None,
                    update: None,
                },
            )
            .unwrap()
        };
        // Another file's Prepare lists the directory's leftover stages
        // first, as one in the same directory would; then an empty file
        // appears at this file's stage name.
        prepare(&mut ops, &format!("other-{directory_trusted}"));
        let stage = partial_path(&shm.path().join(&name), &id).unwrap();
        fs::write(&stage, b"").unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
        let planted = fs::metadata(&stage).unwrap().ino();
        prepare(&mut ops, &name);
        let used = fs::metadata(&stage).unwrap().ino() == planted;
        assert_eq!(used, directory_trusted);
    }
}

/// What a copy writes is bounded by the size it declared for the file, on
/// every receiver: a write that would go past it fails and writes nothing,
/// staged or in place, and a write within it lands.
#[test]
fn writes_past_the_size_declared_for_a_file_are_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut ops = FsOps::test_destination(dir.path());
    for (name, inplace) in [("staged", false), ("in-place", true)] {
        let path = dir.path().join(name).as_os_str().as_bytes().to_vec();
        let prepared = ops.handle(&Request::Prepare {
            path: path.clone(),
            size: 4,
            inplace,
            copy_id: [5; 16],
            mode: 0o644,
            flags: 0,
            acl: false,
            scanned: ScannedDestination::Absent,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        });
        assert!(matches!(prepared, Response::Prepared(_)), "{prepared:?}");
        let write = |off: u64, data: &[u8]| Request::WriteRange {
            path: path.clone(),
            inplace,
            copy_id: [5; 16],
            attempt: 0,
            off,
            hash: content_digest(data),
            data: data.to_vec().into(),
        };
        let past = ops.handle(&write(2, b"long"));
        assert!(
            matches!(&past, Response::EndpointError(error)
                if error.as_str().contains("extends past the size declared")),
            "{name}: {past:?}"
        );
        assert!(matches!(ops.handle(&write(0, b"four")), Response::Ok));
        let finalized = ops.handle(&Request::Finalize {
            earlier_partials: false,
            expected_hash: None,
            path: path.clone(),
            inplace,
            copy_id: [5; 16],
            meta: Meta {
                inode_metadata: None,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags: 0,
            scanned: ScannedDestination::Absent,
            condition: TargetCondition::Any,
        });
        assert!(
            !matches!(finalized, Response::Err(_) | Response::EndpointError(_)),
            "{name}: {finalized:?}"
        );
        assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"four", "{name}");
    }
}

/// A copy that keeps existing files and copies hard links gives a new name
/// only to a file it created, on an ordinary receiver as on a restricted
/// one: every connection of the copy shares what it created.
#[cfg(target_os = "linux")]
#[test]
fn a_keeping_copy_links_new_names_only_to_files_it_created() {
    let dir = crate::test_support::tempdir().unwrap();
    fs::write(dir.path().join("existing"), b"not ours").unwrap();
    let path = |name: &str| dir.path().join(name).as_os_str().as_bytes().to_vec();
    let configure = Request::ConfigurePreservation {
        selection: Default::default(),
        sparse: false,
        destination: true,
        follows_rsync: false,
        own_links: true,
        skips_unmet_conditions: false,
        unchecked_keep: false,
    };
    let mut publisher = FsOps::test_destination(dir.path());
    publisher.set_stage_scope(crate::fsops::new_stage_scope());
    let mut linker = FsOps::test_destination(dir.path());
    linker.set_stage_scope(publisher.stage_scope());
    for ops in [&mut publisher, &mut linker] {
        assert!(matches!(ops.handle(&configure), Response::Ok));
    }
    let published = publisher.handle(&Request::PutSmallBatch(vec![SmallPut {
        path: path("ours"),
        copy_id: [6; 16],
        data: b"ours".to_vec(),
        hash: content_digest(b"ours"),
        meta: Meta {
            inode_metadata: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
        },
        flags: 0,
        inplace: false,
        condition: TargetCondition::Absent,
        replaces: false,
        scanned: ScannedDestination::Absent,
        clone_of: None,
        expected_hash: None,
    }]));
    assert!(
        matches!(&published, Response::Applied(errors) if errors.iter().all(Result::is_ok))
            || matches!(&published, Response::PublishedBatch(results) if results.iter().all(Result::is_ok)),
        "{published:?}"
    );
    let link = |source: &str, name: &str| {
        let metadata = fs::metadata(dir.path().join(source)).unwrap();
        Request::Apply {
            ops: vec![Op::Hardlink {
                path: path(name),
                source: path(source),
                dev: metadata.dev(),
                ino: metadata.ino(),
                condition: TargetCondition::Absent,
            }],
        }
    };
    let Response::Applied(errors) = linker.handle(&link("existing", "existing-link")) else {
        panic!("expected an Apply response")
    };
    assert!(errors[0].is_err());
    assert!(!dir.path().join("existing-link").exists());
    let Response::Applied(errors) = linker.handle(&link("ours", "ours-link")) else {
        panic!("expected an Apply response")
    };
    assert!(errors[0].is_ok(), "{errors:?}");
    crate::fsops::release_stages(publisher.stage_scope());
}

/// Where inode numbers cannot show which file a link names, an ordinary
/// receiver links new names as a copy without the check does, and a
/// restricted receiver, held to its grant, refuses them.
#[cfg(target_os = "linux")]
#[test]
fn own_file_links_on_filesystems_without_trusted_numbers() {
    let dir = crate::test_support::tempdir().unwrap();
    fs::write(dir.path().join("existing"), b"not ours").unwrap();
    let path = |name: &str| dir.path().join(name).as_os_str().as_bytes().to_vec();
    let metadata = fs::metadata(dir.path().join("existing")).unwrap();
    let link = |name: &str| Request::Apply {
        ops: vec![Op::Hardlink {
            path: path(name),
            source: path("existing"),
            dev: metadata.dev(),
            ino: metadata.ino(),
            condition: TargetCondition::Absent,
        }],
    };
    let untrusted = |ops: &FsOps| {
        let root = ops.destination_root.as_ref().unwrap();
        let mut profile = root.profile();
        profile.link_counts_trusted = false;
        root.assume_profile_for_test(profile);
    };
    // Ordinary: the copy keeps existing files and copies hard links.
    let mut ordinary = FsOps::test_destination(dir.path());
    ordinary.set_stage_scope(crate::fsops::new_stage_scope());
    assert!(matches!(
        ordinary.handle(&Request::ConfigurePreservation {
            selection: Default::default(),
            sparse: false,
            destination: true,
            follows_rsync: false,
            own_links: true,
            skips_unmet_conditions: false,
            unchecked_keep: false,
        }),
        Response::Ok
    ));
    untrusted(&ordinary);
    let Response::Applied(errors) = ordinary.handle(&link("ordinary-link")) else {
        panic!("expected an Apply response")
    };
    assert!(errors[0].is_ok(), "{errors:?}");
    assert!(dir.path().join("ordinary-link").exists());
    crate::fsops::release_stages(ordinary.stage_scope());
    // Restricted: its authority's record of the files it created.
    let mut restricted = FsOps::test_destination(dir.path());
    restricted.set_owned_objects(Some(Default::default()));
    untrusted(&restricted);
    let Response::Applied(errors) = restricted.handle(&link("restricted-link")) else {
        panic!("expected an Apply response")
    };
    assert!(errors[0].is_err());
    assert!(!dir.path().join("restricted-link").exists());
}

/// Every receiver publishes the same way where the filesystem has hard
/// links but neither a no-replace rename nor exchange, as NFS: a new name
/// by a link from the stage, kept if something holds it, and a file
/// replaced as found by a rename over whatever the name holds, with no
/// look first. Nothing is checked by name, and no staged name is left.
#[cfg(target_os = "linux")]
#[test]
fn every_receiver_links_new_names_and_renames_over_replaced_ones() {
    for restricted in [false, true] {
        let dir = crate::test_support::tempdir().unwrap();
        fs::write(dir.path().join("there"), b"old").unwrap();
        fs::write(dir.path().join("taken"), b"theirs").unwrap();
        let path = |name: &str| dir.path().join(name).as_os_str().as_bytes().to_vec();
        let mut ops = if restricted {
            FsOps::test_restricted(dir.path())
        } else {
            FsOps::test_destination(dir.path())
        };
        // Each is another copy, even if both directories have one inode number.
        let scope = StageScope::new();
        ops.set_stage_scope(scope.get());
        let root = ops.destination_root.as_ref().unwrap();
        let mut profile = root.profile();
        profile.exchange = false;
        profile.atomic_no_replace_rename = false;
        root.assume_profile_for_test(profile);
        let put = |name: &str, condition| SmallPut {
            path: path(name),
            copy_id: [7; 16],
            data: b"new".to_vec(),
            hash: content_digest(b"new"),
            meta: Meta {
                inode_metadata: None,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags: 0,
            inplace: false,
            condition,
            replaces: matches!(condition, TargetCondition::Matches { .. }),
            scanned: ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        };
        crate::rooted::Root::take_checked_renames_for_test();
        let response = ops.handle(&Request::PutSmallBatch(vec![
            put("new", TargetCondition::Absent),
            put("taken", TargetCondition::Absent),
            // Numbers the file there does not have: not looked at.
            put("there", TargetCondition::Matches { dev: 1, ino: 1 }),
        ]));
        let Response::Applied(errors) = response else {
            panic!("unexpected response {response:?}")
        };
        assert!(errors[0].is_ok(), "{errors:?}");
        assert!(
            errors[1]
                .as_ref()
                .is_err_and(|error| error.condition_not_met),
            "{errors:?}"
        );
        assert!(errors[2].is_ok(), "{errors:?}");
        assert_eq!(crate::rooted::Root::take_checked_renames_for_test(), 0);
        let mut names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["new", "taken", "there"], "restricted {restricted}");
        assert_eq!(fs::read(dir.path().join("taken")).unwrap(), b"theirs");
        for name in ["new", "there"] {
            assert_eq!(fs::metadata(dir.path().join(name)).unwrap().nlink(), 1);
            assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"new");
        }
    }
}

/// A restricted receiver's destination scan reads inode metadata beneath
/// the root it holds, by the name the root gives each entry, as an
/// ordinary receiver's does: the scan of a copy with `-X` or ACLs succeeds.
#[test]
fn a_restricted_scan_reads_inode_metadata_beneath_its_root() {
    let dir = crate::test_support::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("target")).unwrap();
    fs::write(dir.path().join("target/file"), b"there").unwrap();
    let mut ops = FsOps::test_restricted(dir.path());
    assert!(matches!(
        ops.handle(&Request::ConfigurePreservation {
            selection: crate::inode_metadata::Selection {
                xattrs: true,
                ..Default::default()
            },
            sparse: false,
            destination: true,
            follows_rsync: false,
            own_links: false,
            skips_unmet_conditions: false,
            unchecked_keep: false,
        }),
        Response::Ok
    ));
    let requested = dir.path().join("target").as_os_str().as_bytes().to_vec();
    let root = ops.scan_metadata_root(&requested, None).unwrap();
    let metadata = fs::symlink_metadata(dir.path().join("target/file")).unwrap();
    let mut entries = vec![Entry {
        path: b"file".to_vec(),
        kind: Kind::File,
        size: metadata.len(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec() as u32,
        mode: metadata.mode(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        rdev: 0,
        dev: metadata.dev(),
        ino: metadata.ino(),
        nlink: metadata.nlink(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec() as u32,
        link: None,
        atime: Default::default(),
        inode_metadata: None,
    }];
    ops.capture_scan_metadata(&root, None, false, &mut entries)
        .unwrap();
    // The request names the root by its full path; the read does not.
    assert!(ops
        .capture_scan_metadata(&requested, None, false, &mut entries)
        .is_err());
}

/// An ordinary copy that keeps existing files, told it may, renames its
/// new files into place unchecked where the filesystem has no no-replace
/// rename, as NFS: a name another program took in the moment before is
/// replaced, as an ordinary copy did before. Where a no-replace rename
/// costs nothing more, the name is still kept.
#[cfg(target_os = "linux")]
#[test]
fn an_unchecked_keep_renames_where_no_replace_would_cost_a_link() {
    for no_replace_rename in [false, true] {
        let dir = crate::test_support::tempdir().unwrap();
        fs::write(dir.path().join("taken"), b"theirs").unwrap();
        let mut ops = FsOps::test_destination(dir.path());
        // Each is another copy, even if both directories have one inode number.
        let scope = StageScope::new();
        ops.set_stage_scope(scope.get());
        assert!(matches!(
            ops.handle(&Request::ConfigurePreservation {
                selection: Default::default(),
                sparse: false,
                destination: true,
                follows_rsync: false,
                own_links: false,
                skips_unmet_conditions: true,
                unchecked_keep: true,
            }),
            Response::Ok
        ));
        let root = ops.destination_root.as_ref().unwrap();
        let mut profile = root.profile();
        profile.exchange = false;
        profile.atomic_no_replace_rename &= no_replace_rename;
        let had_no_replace = profile.atomic_no_replace_rename;
        root.assume_profile_for_test(profile);
        let response = ops.handle(&Request::PutSmallBatch(vec![SmallPut {
            path: dir.path().join("taken").as_os_str().as_bytes().to_vec(),
            copy_id: [8; 16],
            data: b"ours".to_vec(),
            hash: content_digest(b"ours"),
            meta: Meta {
                inode_metadata: None,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
            },
            flags: 0,
            inplace: false,
            condition: TargetCondition::Absent,
            replaces: false,
            scanned: ScannedDestination::Absent,
            clone_of: None,
            expected_hash: None,
        }]));
        let Response::Applied(errors) = response else {
            panic!("unexpected response {response:?}")
        };
        let contents = fs::read(dir.path().join("taken")).unwrap();
        if had_no_replace {
            assert!(errors[0]
                .as_ref()
                .is_err_and(|error| error.condition_not_met));
            assert_eq!(contents, b"theirs");
        } else {
            assert!(errors[0].is_ok(), "{errors:?}");
            assert_eq!(contents, b"ours");
        }
    }
}

/// Small files at paths near the longest a system call takes, none of them
/// UTF-8, fail to be published for want of their directory. Each result is
/// within what its batch's reply allows for (attribute errors aside, which
/// `failed_small_file_hint` leaves to the frame's other half).
#[cfg(target_os = "linux")]
#[test]
fn a_failed_small_file_says_no_more_than_its_batch_allowed_for() {
    use crate::proto::{failed_small_file_hint, SmallPatch};
    let dir = crate::test_support::tempdir().unwrap();
    let mut rooted = FsOps::rooted_for_test(dir.path());
    let root = path_bytes(dir.path());
    let parent = [root, vec![vec![0xff; 255]; 13].join(&b'/')].join(&b'/');
    let meta = Meta {
        inode_metadata: None,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
    };
    let path = |name: &str| [parent.clone(), name.as_bytes().to_vec()].join(&b'/');
    let put = |name: &str| SmallPut {
        path: path(name),
        copy_id: [7; 16],
        data: b"new".to_vec(),
        hash: content_digest(b"new"),
        meta: meta.clone(),
        flags: 0,
        inplace: false,
        condition: TargetCondition::Any,
        replaces: false,
        scanned: crate::proto::ScannedDestination::Unknown,
        clone_of: None,
        expected_hash: None,
    };
    let patch = |name: &str, update_in_place| SmallPatch {
        path: path(name),
        copy_id: [7; 16],
        len: 3,
        block: 65536,
        reuse: vec![None],
        data: b"new".to_vec(),
        hash: content_digest(b"new"),
        basis: None,
        meta: meta.clone(),
        flags: 0,
        unchanged_flags: 0,
        condition: TargetCondition::Any,
        update_in_place,
        keep_only: false,
        expected_hash: None,
        replace: false,
    };
    // Each result as its reply carries it.
    let check = |path: &[u8], encoded: usize, error: &WireError, copies: usize| {
        assert!(encoded <= failed_small_file_hint(path), "{error:?}");
        assert!(error.message.len() > copies * 3 * 3300, "{error:?}");
    };
    // The directory is missing.
    let Response::Applied(errors) = rooted.handle(&Request::PutSmallBatch(vec![put("missing")]))
    else {
        panic!("unexpected response");
    };
    let encoded = postcard::to_extend(&errors[0], Vec::new()).unwrap().len();
    check(
        &path("missing"),
        encoded,
        errors[0].as_ref().unwrap_err(),
        1,
    );
    // A file has taken the directory's place: errors name the path twice.
    let parent_path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&parent));
    fs::create_dir_all(parent_path.parent().unwrap()).unwrap();
    fs::write(&parent_path, b"").unwrap();
    let Response::Applied(errors) = rooted.handle(&Request::PutSmallBatch(vec![put("blocked")]))
    else {
        panic!("unexpected response");
    };
    let encoded = postcard::to_extend(&errors[0], Vec::new()).unwrap().len();
    check(
        &path("blocked"),
        encoded,
        errors[0].as_ref().unwrap_err(),
        2,
    );
    for update in [false, true] {
        let Response::PatchedBatch(results) =
            rooted.handle(&Request::PatchSmallBatch(vec![patch("blocked", update)]))
        else {
            panic!("unexpected response");
        };
        let encoded = postcard::to_extend(&results[0], Vec::new()).unwrap().len();
        check(
            &path("blocked"),
            encoded,
            &results[0].as_ref().unwrap_err().error,
            2,
        );
    }
}

/// Work on scoped threads, as a restricted receiver's admission does before
/// it confines itself, starts at most `PAR_THREADS` threads however many
/// items there are (an NFS listing has one per directory), and returns the
/// results in order.
#[test]
fn scoped_chunks_start_at_most_par_threads_threads() {
    let items: Vec<usize> = (0..1000).collect();
    let threads = std::sync::Mutex::new(std::collections::HashSet::new());
    let doubled = scoped_chunks(&items, |chunk| {
        threads.lock().unwrap().insert(std::thread::current().id());
        chunk.iter().map(|item| item * 2).collect()
    });
    assert_eq!(
        doubled,
        items.iter().map(|item| item * 2).collect::<Vec<_>>()
    );
    let threads = threads.into_inner().unwrap().len();
    assert!(
        (2..=PAR_THREADS).contains(&threads),
        "{threads} threads for {} items",
        items.len()
    );
}

/// A restricted source's selections are open before it registers them, and
/// the registry takes those descriptors over, so the capacity check counts
/// them once: here, registration fits a limit that counting them twice
/// would exceed.
#[cfg(target_os = "linux")]
#[test]
fn pinned_source_descriptors_count_once_in_the_capacity_check() {
    const CHILD: &str = "SYQ_TEST_PINNED_SOURCE_CAPACITY_CHILD";
    const FILES: usize = 64;
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "fsops::tests::pinned_source_descriptors_count_once_in_the_capacity_check",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }
    // Only this isolated child changes its limit.
    let temporary = crate::test_support::tempdir().unwrap();
    let selections: Vec<_> = (0..FILES)
        .map(|index| {
            let path = temporary.path().join(format!("file-{index}"));
            fs::write(&path, b"payload").unwrap();
            SourceRootSelection {
                path: path.as_os_str().as_bytes().to_vec(),
                follow_root: false,
            }
        })
        .collect();
    let original = nofile_limits().unwrap();
    let before = current_open_descriptor_count(original.rlim_cur).unwrap();
    let pinned = resolve_source_selections(
        &SourceRootBase::default(),
        None,
        OperatorSymlinkPolicy::Refuse,
        &selections,
    )
    .unwrap();
    let held: usize = pinned
        .iter()
        .map(|pinned| pinned.as_ref().unwrap().open_descriptors())
        .sum();
    assert_eq!(
        held,
        2 * FILES,
        "each exact leaf keeps its parent and object"
    );
    // The registry and the control connection each keep both descriptors of
    // every root; no shared workers.
    let fits = source_descriptor_requirement(before, FILES, 0, 0).unwrap() + 4;
    assert!(fits < before + held + source_descriptor_requirement(0, FILES, 0, 0).unwrap());
    set_nofile_limits(&libc::rlimit {
        rlim_cur: fits as libc::rlim_t,
        rlim_max: original.rlim_max,
    })
    .unwrap();
    let mut control = FsOps::new();
    control.use_pinned_sources(pinned);
    let response = control.handle(&Request::RegisterSourceRoots {
        base: SourceRootBase::default(),
        selections,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        shared_workers: 0,
        independent_handoff_workers: 0,
    });
    let Response::SourceRootsRegistered(roots) = response else {
        panic!("registration within the limit failed: {response:?}")
    };
    assert_eq!(roots.len(), FILES);
}

#[cfg(target_os = "linux")]
#[test]
fn tight_tmpfs_destinations_apply_and_stat_without_starting_a_pool() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut ops = FsOps::rooted_for_test(dir.path());
    ops.tight_tmpfs_destination = true;
    let minimum = 2 * crate::scan::SMALL_BATCH;
    let paths: Vec<PathBytes> = (0..minimum - 1)
        .map(|i| format!("dir{i}").into_bytes())
        .collect();
    let changes: Vec<_> = paths
        .iter()
        .map(|path| Op::Mkdir {
            path: path.clone(),
            mode: 0o755,
            condition: TargetCondition::Any,
        })
        .collect();
    assert_eq!(
        ops.destination_parallel_minimum(paths.len(), paths.iter().map(Vec::as_slice)),
        minimum
    );
    let pooled = POOLED_BATCHES.get();
    let started = metadata_pool_started_for_test();
    assert!(ops.apply(&changes).iter().all(Result::is_ok));
    let observed = ops.stat_many(&paths, false);
    assert_eq!(observed.len(), paths.len());
    assert!(observed.iter().all(Option::is_some));
    assert_eq!(pooled, POOLED_BATCHES.get());
    assert_eq!(started, metadata_pool_started_for_test());
    for count in [minimum - 1, minimum, minimum + 1] {
        assert_eq!(
            ops.destination_parallel_minimum(count, std::iter::repeat_n(b"file".as_slice(), count)),
            minimum
        );
    }
    let mut network = FsOps::rooted_for_test(dir.path());
    network.tight_tmpfs_destination = true;
    network
        .destination_root
        .as_ref()
        .unwrap()
        .assume_network_file_system_for_test();
    assert_eq!(
        network.destination_parallel_minimum(paths.len(), paths.iter().map(Vec::as_slice)),
        parallel_minimum(true)
    );
}

#[test]
fn owner_and_group_results_distinguish_success_denial_and_required_fields() {
    use super::partial::apply_owner_if_changed;
    let meta = Meta {
        uid: 7,
        gid: 11,
        ..Default::default()
    };
    let both = flags::OWNER | flags::GROUP;
    let change = |requested, uid, gid, allowed| {
        apply_owner_if_changed(requested, &meta, uid, gid, |owner, group| {
            assert_eq!(
                owner,
                (uid != meta.uid && (is_superuser() || requested & flags::REQUIRE_OWNER != 0))
                    .then_some(meta.uid)
            );
            assert_eq!(group, (gid != meta.gid).then_some(meta.gid));
            if allowed {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        })
    };
    assert_eq!(
        change(both, 7, 11, false).unwrap(),
        MetadataOutcome::default()
    );
    assert_eq!(
        change(both, 7, 10, true).unwrap(),
        MetadataOutcome {
            changed: flags::GROUP,
            kept: 0
        }
    );
    assert_eq!(
        change(both, 7, 10, false).unwrap(),
        MetadataOutcome {
            changed: 0,
            kept: flags::GROUP
        }
    );
    if !is_superuser() {
        assert_eq!(
            change(both, 6, 10, true).unwrap(),
            MetadataOutcome {
                changed: flags::GROUP,
                kept: flags::OWNER
            }
        );
        assert_eq!(
            change(both, 6, 10, false).unwrap(),
            MetadataOutcome {
                changed: 0,
                kept: both
            }
        );
    }
    assert!(change(both | flags::REQUIRE_GROUP, 7, 10, false).is_err());
    assert!(change(both | flags::REQUIRE_OWNER, 6, 10, false).is_err());
    assert_eq!(
        change(both | flags::REQUIRE_OWNER, 6, 10, true).unwrap(),
        MetadataOutcome {
            changed: both,
            kept: 0
        }
    );
}

#[test]
fn no_destination_is_anchored_after_its_directory_could_not_be_created() {
    let tree = crate::test_support::tempdir().unwrap();
    let destination = tree.path().join("destination");
    let path = destination.as_os_str().as_bytes().to_vec();
    let mut ops = FsOps::new();
    let checked = ops.handle(&Request::CheckOperatorDirectory {
        path: path.clone(),
        allow_missing: true,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        require_search: false,
    });
    assert!(
        matches!(checked, Response::DirectorySelection(None)),
        "{checked:?}"
    );
    // Another process takes the name before the directory is created.
    fs::write(&destination, b"file").unwrap();
    let created = ops.handle(&Request::CreateOperatorDirectory {
        mode: 0o777,
        require_absent: false,
    });
    assert!(matches!(created, Response::EndpointError(_)), "{created:?}");
    let anchored = ops.handle(&Request::AnchorDestination {
        expected: None,
        request_prefix: path,
    });
    assert!(
        matches!(anchored, Response::EndpointError(_) | Response::Err(_)),
        "{anchored:?}"
    );
    assert!(ops.destination_root.is_none());
}

/// What most copies replace.
const BY_TIME: ReplaceRule = ReplaceRule {
    trusts_time: true,
    precise_mtime: true,
    keeps_newer: false,
    keeps_all: false,
    in_place: false,
    new_in_place: false,
};

fn file_source(size: u64, mtime: i64, nsec: u32) -> LeafSource {
    LeafSource::File { size, mtime, nsec }
}

/// Contents that come along are written only where a sender that knows what is
/// there would replace the file, and directories get their final time only if
/// there is nothing else to do.
#[test]
fn contents_sent_ahead_only_replace_files_that_differ() {
    const OLD: i64 = 1_600_000_000;
    const NEW: i64 = 1_700_000_000;
    let hashing = HashingAhead {
        block: MIN_HASH_BLOCK_BYTES,
        most: std::time::Duration::from_secs(60),
    };
    // What is there, what comes, and what that writes: by name, contents and time.
    type Files<'a> = &'a [(&'a str, &'a str, i64)];
    let run = |there: Files, all: Files, sent: &[usize], change: &dyn Fn(&Path)| {
        let tree = crate::test_support::tempdir().unwrap();
        let root = tree.path().join("root");
        let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
        fs::create_dir_all(root.join("sub")).unwrap();
        for (name, contents, time) in there {
            fs::write(root.join(name), contents).unwrap();
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(*time as u64);
            File::options()
                .write(true)
                .open(root.join(name))
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        change(&root);
        let mut ops = FsOps::new();
        let meta = |time| Meta {
            mode: 0o600,
            mtime: time,
            ..Default::default()
        };
        let response = ops.handle(&Request::PrepareDestination {
            root: bytes(&root),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: None,
            names: Some(PlannedNames {
                directories: vec![bytes(&root), bytes(&root.join("sub"))],
                others: all
                    .iter()
                    .map(|(name, ..)| bytes(&root.join(name)))
                    .collect(),
                sources: all
                    .iter()
                    .map(|(_, contents, time)| file_source(contents.len() as u64, *time, 0))
                    .collect(),
                rule: BY_TIME,
                hashing: Some(hashing),
                ..Default::default()
            }),
            ahead: Some(SentAhead {
                copy_id: another_copy(),
                flags: flags::TIMES | flags::MODE,
                files: sent
                    .iter()
                    .map(|&index| FileAhead {
                        index: index as u32,
                        data: all[index].1.as_bytes().to_vec(),
                        hash: content_digest(all[index].1.as_bytes()),
                        meta: meta(all[index].2),
                    })
                    .collect(),
                directories: vec![DirectoryAhead {
                    index: 1,
                    meta: meta(OLD),
                    there: Some(flags::TIMES),
                    new: None,
                }],
                finish: true,
                several: false,
                prunes: None,
                new_target: false,
                removes_sources: false,
                goes_on: GoesOn {
                    missing: true,
                    directory: true,
                    other: true,
                },
            }),
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        let selected = prepared.selected.unwrap();
        // The sender plans with what was there before.
        let done = selected.ahead.unwrap_or_default();
        let found = selected.found.and_then(|found| found.others);
        for (index, _) in &done.files {
            let there = there.iter().find(|it| it.0 == all[*index as usize].0);
            let found = found.as_ref().unwrap()[*index as usize].as_ref();
            assert_eq!(found.map(|found| found.mtime), there.map(|it| it.2));
            let (name, contents, time) = all[*index as usize];
            assert_eq!(fs::read(root.join(name)).unwrap(), contents.as_bytes());
            assert_eq!(fs::metadata(root.join(name)).unwrap().mtime(), time);
        }
        let time = fs::metadata(root.join("sub")).unwrap().mtime();
        assert_eq!(done.directories.is_some(), time == OLD);
        let mut files: Vec<_> = done.files.iter().map(|(index, _)| *index).collect();
        files.sort_unstable();
        (files, done.directories.is_some())
    };
    let nothing: &dyn Fn(&Path) = &|_| ();
    let all: Files = &[("a", "new", NEW), ("sub/b", "b", OLD)];
    // Missing, longer, and of the same size.
    let current = ("sub/b", "b", OLD);
    assert_eq!(run(&[current], all, &[0], nothing), (vec![0], true));
    let longer = ("a", "older", OLD);
    assert_eq!(run(&[longer, current], all, &[0], nothing), (vec![0], true));
    let other = ("a", "old", OLD);
    assert_eq!(run(&[other, current], all, &[0], nothing), (vec![0], true));
    // Something is left to do.
    assert_eq!(run(&[other], all, &[0], nothing), (vec![0], false));
    assert_eq!(run(&[other], all, &[0, 1], nothing), (vec![0, 1], true));
    // As its source already, or only in its contents.
    let same = ("a", "new", NEW);
    assert_eq!(run(&[same, current], all, &[0], nothing), (vec![], true));
    let touched = ("a", "new", OLD);
    assert_eq!(run(&[touched, current], all, &[0], nothing), (vec![], true));
    // It may be better to compare the blocks of a large one that is there.
    let large = "x".repeat(MIN_HASH_BLOCK_BYTES as usize + 1);
    let large: Files = &[("a", &large, NEW), current];
    assert_eq!(
        run(&[other, current], large, &[0], nothing),
        (vec![], false)
    );
    assert_eq!(run(&[current], large, &[0], nothing), (vec![0], true));
    // The sender has to look at anything else that is in the way of any file,
    // and to make directories.
    let link: &dyn Fn(&Path) = &|root| std::os::unix::fs::symlink("sub/b", root.join("a")).unwrap();
    assert_eq!(run(&[current], all, &[0, 1], link), (vec![], false));
    let directory: &dyn Fn(&Path) = &|root| fs::create_dir(root.join("a")).unwrap();
    assert_eq!(run(&[], all, &[1], directory), (vec![], false));
    let gone: &dyn Fn(&Path) = &|root| {
        fs::remove_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub"), "").unwrap();
    };
    assert_eq!(run(&[other], &all[..1], &[0], gone), (vec![], false));
}

/// The ID of a copy that was not there before. A receiver takes the same small
/// files of the same copy in the same directory for ones that are sent again, and
/// a new directory can have the inode number of one that was removed.
fn another_copy() -> CopyId {
    static COPIES: AtomicU64 = AtomicU64::new(1);
    u128::from(COPIES.fetch_add(1, Relaxed)).to_le_bytes()
}

/// Of several sources, none may find what another one has put there. So nothing is
/// written ahead if two of their directories can be one.
#[test]
fn nothing_is_written_ahead_where_several_sources_can_meet() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = |name: &str| tree.path().join(name).as_os_str().as_bytes().to_vec();
    for name in ["a", "b", "closed"] {
        fs::create_dir(tree.path().join(name)).unwrap();
    }
    let closed = tree.path().join("closed");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o600)).unwrap();
    // One directory by two names stands for one that is mounted twice.
    for (names, several, written) in [
        (["a", "b"], true, true),
        (["a", "new"], true, true),
        (["a", "a"], true, false),
        (["a", "a"], false, true),
        (["", "a"], true, false),
        (["", "a"], false, true),
        (["a", "closed"], true, false),
    ] {
        let _ = fs::remove_file(tree.path().join("file"));
        let _ = fs::remove_dir(tree.path().join("new"));
        let new = Some(0);
        let response = FsOps::new().handle(&Request::PrepareDestination {
            root: path("").strip_suffix(b"/").unwrap().to_vec(),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: None,
            names: Some(PlannedNames {
                directories: names
                    .map(|name| match name {
                        "" => path("").strip_suffix(b"/").unwrap().to_vec(),
                        name => path(name),
                    })
                    .to_vec(),
                others: vec![path("file")],
                sources: vec![file_source(3, 1_700_000_000, 0)],
                rule: BY_TIME,
                ..Default::default()
            }),
            ahead: Some(SentAhead {
                copy_id: another_copy(),
                flags: flags::TIMES,
                files: vec![FileAhead {
                    index: 0,
                    data: b"new".to_vec(),
                    hash: content_digest(b"new"),
                    meta: Meta::default(),
                }],
                directories: (0..2)
                    .map(|index| DirectoryAhead {
                        index,
                        meta: Meta {
                            mode: 0o755,
                            ..Default::default()
                        },
                        there: None,
                        new,
                    })
                    .collect(),
                finish: false,
                several,
                prunes: None,
                new_target: false,
                removes_sources: false,
                goes_on: GoesOn {
                    missing: true,
                    directory: true,
                    other: true,
                },
            }),
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        let done = prepared.selected.unwrap().ahead;
        assert_eq!(
            done.is_some_and(|it| !it.files.is_empty()),
            written,
            "{names:?}"
        );
        assert_eq!(tree.path().join("file").exists(), written, "{names:?}");
    }
}

/// A directory that the sender would first close to others, or give to another
/// group, gets no contents before that. One that it changes in another way gets
/// that change at the end.
#[test]
fn contents_sent_ahead_wait_for_the_protection_of_their_directory() {
    let hashing = |most| HashingAhead {
        block: MIN_HASH_BLOCK_BYTES,
        most,
    };
    let long = std::time::Duration::from_secs(60);
    let left_mode = std::cell::Cell::new(0);
    // The mode of the directory that is there, if one is, what the sender will
    // make of it, and if that is all. Then what this has written and finished.
    let run = |there: Option<u32>, last: (Meta, u8), finish: bool, most, old: &str| {
        let tree = crate::test_support::tempdir().unwrap();
        let root = tree.path().join("root");
        let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
        if let Some(mode) = there {
            fs::create_dir(&root).unwrap();
            fs::write(root.join("file"), old).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
        }
        let before = fs::metadata(&root).ok();
        let response = FsOps::new().handle(&Request::PrepareDestination {
            root: bytes(&root),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: Some(NewDestinationDirectory {
                mode: 0o700,
                require_absent: false,
            }),
            names: Some(PlannedNames {
                directories: vec![bytes(&root)],
                others: vec![bytes(&root.join("file"))],
                sources: vec![file_source(3, 1_700_000_000, 0)],
                rule: BY_TIME,
                hashing: Some(hashing(most)),
                ..Default::default()
            }),
            ahead: Some(SentAhead {
                copy_id: another_copy(),
                flags: flags::TIMES,
                files: vec![FileAhead {
                    index: 0,
                    data: b"new".to_vec(),
                    hash: content_digest(b"new"),
                    meta: Meta {
                        mtime: 1_700_000_000,
                        ..Default::default()
                    },
                }],
                directories: vec![DirectoryAhead {
                    index: 0,
                    meta: last.0.clone(),
                    there: Some(last.1),
                    new: Some(last.1),
                }],
                finish,
                several: false,
                prunes: None,
                new_target: false,
                removes_sources: false,
                goes_on: GoesOn {
                    missing: true,
                    directory: true,
                    other: true,
                },
            }),
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        let done = prepared.selected.unwrap().ahead;
        let after = fs::metadata(&root).unwrap();
        left_mode.set(after.mode() & 0o777);
        // For the removal.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let written = done.as_ref().is_some_and(|done| !done.files.is_empty());
        let contents = fs::read(root.join("file")).unwrap_or_default();
        assert_eq!(contents == b"new", written);
        if let Some(before) = before {
            assert_eq!((before.mode(), before.gid()), (after.mode(), after.gid()));
        }
        let finished = done.is_some_and(|done| done.directories.is_some());
        assert_eq!(finished, after.mtime() == last.0.mtime);
        (written, finished)
    };
    let mode = |mode| {
        let meta = Meta {
            mode,
            mtime: 1_600_000_000,
            ..Default::default()
        };
        (meta, flags::MODE | flags::TIMES)
    };
    let (none, written, all) = ((false, false), (true, false), (true, true));
    for (there, last, expected) in [
        (0o755, 0o755, all),
        (0o755, 0o700, none),
        (0o750, 0o705, none),
        (0o700, 0o755, written),
        // The sender would open it first.
        (0o555, 0o555, none),
        (0o2755, 0o755, written),
        (0o755, 0o2755, written),
    ] {
        let found = run(Some(there), mode(last), true, long, "older");
        assert_eq!(found, expected, "{there:o} {last:o}");
    }
    assert_eq!(run(Some(0o755), mode(0o755), false, long, "older"), written);
    assert_eq!(run(Some(0o755), mode(0o700), false, long, "older"), none);
    // One that has just been created is only open once it has all of that.
    let times = |flags| (mode(0).0, flags | flags::TIMES);
    assert_eq!(run(None, times(0), true, long, ""), all);
    for flags in [flags::GROUP, flags::RECEIVER_MODE] {
        assert_eq!(run(None, times(flags), true, long, ""), none);
    }
    assert_eq!(run(None, mode(0o755), true, long, ""), all);
    // The sender hides what is in it only after everything else.
    assert_eq!(run(None, mode(0o600), true, long, ""), written);
    // It gets its mode and group first.
    let tree = crate::test_support::tempdir().unwrap();
    let mut both = mode(0o755);
    both.1 |= flags::GROUP | flags::REQUIRE_GROUP;
    both.0.gid = fs::metadata(tree.path()).unwrap().gid();
    assert_eq!(run(None, both.clone(), true, long, ""), all);
    assert_eq!(run(None, both.clone(), false, long, ""), written);
    if !crate::restricted::may_be_privileged() {
        both.0.gid = 3_000_000_000;
        assert_eq!(run(None, both, true, long, ""), none);
        assert_eq!(left_mode.get(), 0o700);
    }
    // Giving it a group that this process is not in fails quietly.
    let tree = crate::test_support::tempdir().unwrap();
    let mut group = times(flags::GROUP);
    group.0.gid = fs::metadata(tree.path()).unwrap().gid();
    assert_eq!(run(Some(0o755), group.clone(), true, long, "older"), all);
    group.0.gid = 3_000_000_000;
    let other = if crate::restricted::may_be_privileged() || cfg!(not(target_os = "linux")) {
        none
    } else {
        all
    };
    assert_eq!(run(Some(0o755), group.clone(), true, long, "older"), other);
    group.1 |= flags::REQUIRE_GROUP;
    assert_eq!(run(Some(0o755), group, true, long, "older"), none);
    // Another owner may see what the sender still has to protect in there.
    let mut owner = times(flags::OWNER);
    owner.0.uid = 3_000_000_000;
    let other = if is_superuser() { written } else { all };
    assert_eq!(run(Some(0o755), owner.clone(), true, long, "older"), other);
    owner.1 |= flags::REQUIRE_OWNER;
    assert_eq!(run(Some(0o755), owner, true, long, "older"), written);
    // Contents of the same size that could not be hashed in time are for the
    // sender to compare.
    assert_eq!(run(Some(0o755), times(0), true, long, "old"), all);
    let short = std::time::Duration::ZERO;
    assert_eq!(run(Some(0o755), times(0), true, short, "old"), none);
    assert_eq!(run(Some(0o755), times(0), true, short, "older"), all);
}

/// What the copy will ask about first is looked up in the directory that was
/// just prepared, as `PlanBatch` would in a request of its own.
#[test]
fn a_prepared_destination_tells_what_is_at_the_names_it_is_given() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = |name: &str| tree.path().join(name);
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    fs::create_dir_all(path("full/sub")).unwrap();
    fs::write(path("full/file"), b"file").unwrap();
    fs::create_dir(path("empty")).unwrap();
    let prepare_for = |preview: bool, root: &str, directories: &[&str], others: &[&str]| {
        let named = |names: &[&str]| names.iter().map(|name| bytes(&path(name))).collect();
        let mut ops = FsOps::new();
        let response = ops.handle(&Request::PrepareDestination {
            root: bytes(&path(root)),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: None,
            ahead: None,
            names: Some(PlannedNames {
                directories: named(directories),
                others: named(others),
                strict_metadata: false,
                preview,
                ..Default::default()
            }),
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        let found = prepared.selected?.found?;
        let kinds = |entries: Vec<Option<Entry>>| {
            let kinds = entries.into_iter().map(|entry| Some(entry?.kind));
            kinds.collect::<Vec<_>>()
        };
        Some((kinds(found.directories), found.others.map(kinds)))
    };
    let prepare = |root: &str, directories: &[&str], others: &[&str]| {
        prepare_for(false, root, directories, others)
    };
    let (directory, file) = (Some(Kind::Dir), Some(Kind::File));
    assert_eq!(
        prepare("full", &["full", "full/sub"], &["full/file", "full/none"]),
        Some((vec![directory, directory], Some(vec![file, None])))
    );
    // There is nothing in one that is missing. If something else is in its
    // place, that comes first.
    let others = ["full/file", "full/none/file"];
    assert_eq!(
        prepare("full", &["full", "full/none"], &others),
        Some((vec![directory, None], Some(vec![file, None])))
    );
    assert_eq!(
        prepare("full", &["full", "full/file"], &["full/none"]),
        Some((vec![directory, file], None))
    );
    // A preview creates none, so it asks for everything at once.
    assert_eq!(
        prepare_for(true, "full", &["full", "full/none"], &["full/file"]),
        Some((vec![directory, None, file], None))
    );
    // There is nothing in an empty one, and nothing to say about one that is
    // missing or about paths outside.
    assert_eq!(prepare("empty", &["empty"], &["empty/file"]), None);
    assert_eq!(prepare("none", &["none"], &["none/file"]), None);
    assert_eq!(prepare("full", &["full"], &["empty/file"]), None);
    assert_eq!(prepare("full", &["full"], &["full/../empty"]), None);
}

/// Files that differ from their source in size or time are hashed as a request
/// for that would hash them, up to a number.
#[test]
fn a_prepared_destination_hashes_the_small_files_that_differ() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = |name: &str| tree.path().join(name);
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let block = MIN_HASH_BLOCK_BYTES;
    let large = leases::LEASE_MIN_BYTES;
    // The size of each file, and what its source is like: longer, later, both
    // or neither. One that is copied whole for its size is not read. The last
    // one has no file here.
    let files = [
        ("same", 100, 0, 0),
        ("later", 3 * block, 0, 1),
        ("longer", 100, block, 0),
        ("empty", 0, 5, 5),
        ("large", large, 0, 1),
        ("grows large", 100, large, 1),
        ("missing", 100, 0, 1),
    ];
    let hashing = HashingAhead {
        block,
        most: std::time::Duration::from_secs(60),
    };
    let mut names = PlannedNames {
        directories: vec![bytes(tree.path())],
        hashing: Some(hashing),
        rule: BY_TIME,
        ..Default::default()
    };
    for (index, (name, size, longer, later)) in files.into_iter().enumerate() {
        fs::write(path(name), vec![index as u8; size as usize]).unwrap();
        let metadata = fs::metadata(path(name)).unwrap();
        names.others.push(bytes(&path(name)));
        names.sources.push(file_source(
            size + longer,
            metadata.mtime() + later,
            metadata.mtime_nsec() as u32,
        ));
    }
    fs::remove_file(path("missing")).unwrap();
    std::os::unix::fs::symlink("same", path("link")).unwrap();
    names.others.push(bytes(&path("link")));
    names.sources.push(LeafSource::Symlink);
    let prepare = |names: &PlannedNames| {
        let mut ops = FsOps::new();
        let response = ops.handle(&Request::PrepareDestination {
            root: bytes(tree.path()),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: None,
            names: Some(names.clone()),
            ahead: None,
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        (prepared.selected.unwrap().found.unwrap(), ops)
    };
    let (found, mut ops) = prepare(&names);
    let hashed: Vec<_> = found.hashes.iter().map(|(index, _)| *index).collect();
    assert_eq!(hashed, [1, 2]);
    let asked = ops.handle(&Request::HashExistingBatch {
        block,
        files: hashed
            .iter()
            .map(|&index| ExistingRead {
                path: names.others[index as usize].clone(),
                len: match names.sources[index as usize] {
                    LeafSource::File { size, .. } => size,
                    source => panic!("{source:?}"),
                },
                condition: TargetCondition::Any,
            })
            .collect(),
        batch: 1,
        check_only: false,
    });
    let Response::ExistingHashes(asked) = asked else {
        panic!("{asked:?}");
    };
    let asked: Vec<_> = asked.into_iter().map(Result::unwrap).collect();
    let ahead: Vec<_> = found.hashes.into_iter().map(|(_, hashes)| hashes).collect();
    assert_eq!(format!("{ahead:?}"), format!("{asked:?}"));
    assert_eq!(ahead[0].hashes.len(), 3);

    names.sources.clear();
    names.others.clear();
    let most = HASHED_AHEAD_REPLY / (HASHED_BYTES + HASH_BYTES + FOUND_BYTES);
    for index in 0..=most {
        let file = path(&format!("many-{index}"));
        fs::write(&file, b"old").unwrap();
        names.others.push(bytes(&file));
        names.sources.push(file_source(3, 0, 0));
    }
    let hashed = |names: &PlannedNames| prepare(names).0.hashes.len();
    // None of too many, as a worker would still have to ask.
    assert_eq!(hashed(&names), 0);
    names.sources[0] = LeafSource::Nothing;
    assert_eq!(hashed(&names), most);
    // Fewer of files with several blocks.
    let blocks = names.hashing.unwrap().block * 5;
    names.sources[1] = file_source(blocks, 0, 0);
    fs::write(path("many-1"), vec![b'o'; blocks as usize]).unwrap();
    assert_eq!(hashed(&names), 0);
    names.sources[1] = file_source(3, 0, 0);
    fs::write(path("many-1"), b"old").unwrap();
    assert_eq!(hashed(&names), most);
    // Fewer among more that are there.
    for index in 0..HASHED_AHEAD_REPLY / FOUND_BYTES {
        names.others.push(names.others[index % most].clone());
        names.sources.push(LeafSource::Nothing);
    }
    assert_eq!(hashed(&names), 0);
    names.sources[HASHED_AHEAD_FILES + 1..].fill(LeafSource::Nothing);
    assert_eq!(hashed(&names), HASHED_AHEAD_FILES);
    // The bytes to read are limited too.
    let size = HASHED_AHEAD_BYTES / 6;
    names.sources.fill(LeafSource::Unchanged);
    names.sources[..6].fill(file_source(size, 0, 0));
    assert_eq!(hashed(&names), 6);
    names.sources[6] = file_source(size, 0, 0);
    assert_eq!(hashed(&names), 0);
    // So is the time.
    names.sources[6] = LeafSource::Symlink;
    names.hashing.as_mut().unwrap().most = std::time::Duration::ZERO;
    assert_eq!(hashed(&names), 0);
    // These files are newer than their sources.
    names.hashing = Some(hashing);
    assert_eq!(hashed(&names), 6);
    names.rule.keeps_newer = true;
    assert_eq!(hashed(&names), 0);
    names.sources[0] = file_source(size, i64::MAX, 0);
    assert_eq!(hashed(&names), 1);
    // A copy that keeps all has no use for the hashes.
    names.rule.keeps_all = true;
    assert_eq!(hashed(&names), 0);
    // One that does not go by the time has one for those of all files.
    let there = fs::metadata(path("many-0")).unwrap();
    names.sources[0] = file_source(there.len(), there.mtime(), there.mtime_nsec() as u32);
    names.sources[1..].fill(LeafSource::Nothing);
    names.rule = BY_TIME;
    assert_eq!(hashed(&names), 0);
    names.rule.trusts_time = false;
    assert_eq!(hashed(&names), 1);
}

#[test]
fn a_destination_is_prepared_with_its_lookup_only_when_that_settles_it() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = |name: &str| tree.path().join(name);
    fs::create_dir(path("empty")).unwrap();
    fs::create_dir(path("full")).unwrap();
    fs::write(path("full/file"), b"file").unwrap();
    std::os::unix::fs::symlink("full", path("link")).unwrap();
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let prepare = |root: &Path, directory: &Path| {
        let mut ops = FsOps::new();
        let response = ops.handle(&Request::PrepareDestination {
            root: bytes(root),
            within: if root == directory {
                DestinationDirectory::Root
            } else {
                DestinationDirectory::Parent(bytes(directory))
            },
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: None,
            names: None,
            ahead: None,
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        (*prepared, ops)
    };
    let identity = |path: &Path| {
        let metadata = fs::symlink_metadata(path).unwrap();
        (metadata.dev(), metadata.ino())
    };

    // An existing directory is ready to be written into.
    for (name, empty) in [("empty", true), ("full", false)] {
        let (prepared, mut ops) = prepare(&path(name), &path(name));
        let entry = prepared.entry.unwrap();
        assert_eq!((entry.dev, entry.ino), identity(&path(name)));
        let selected = prepared.selected.unwrap();
        let selection = selected.selection.unwrap();
        assert_eq!((selection.dev, selection.ino), identity(&path(name)));
        assert_eq!(selected.filesystem.unwrap().unwrap().empty, Some(empty));
        assert!(selected.ticket.is_some());
        assert!(ops.destination_root.is_some());
        // A session has one destination.
        let again = ops.handle(&Request::PrepareDestination {
            root: bytes(&path(name)),
            within: DestinationDirectory::Root,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: None,
            names: None,
            ahead: None,
        });
        assert!(
            matches!(&again, Response::EndpointError(error)
                if error.message.contains("already has a destination")),
            "{again:?}"
        );
    }

    // A missing one is selected for creation, and nothing is registered.
    let (prepared, mut ops) = prepare(&path("new/inner"), &path("new/inner"));
    assert!(prepared.entry.is_none());
    let selected = prepared.selected.unwrap();
    assert!(selected.selection.is_none() && selected.ticket.is_none());
    assert!(selected.filesystem.unwrap().is_some());
    assert!(ops.destination_root.is_none() && !path("new").exists());
    let created = ops.handle(&Request::CreateOperatorDirectory {
        mode: 0o777,
        require_absent: true,
    });
    assert!(
        matches!(
            created,
            Response::OperatorDirectoryCreated { created: true, .. }
        ),
        "{created:?}"
    );
    assert!(path("new/inner").is_dir());

    // What to do with anything else in its place is for the sender to say.
    for name in ["link", "full/file"] {
        let (prepared, ops) = prepare(&path(name), &path(name));
        assert!(prepared.entry.is_some() && prepared.selected.is_none());
        assert!(ops.destination_root.is_none() && ops.operator_selection.is_none());
    }

    // An exact placement writes into the parent. Of a directory that has the
    // name already, it matters what that holds.
    for (name, empty) in [
        ("absent", None),
        ("link", None),
        ("full/file", None),
        ("full", Some(false)),
        ("empty", Some(true)),
    ] {
        let parent = path(name).parent().unwrap().to_path_buf();
        let (prepared, ops) = prepare(&path(name), &parent);
        assert_eq!(prepared.entry.is_some(), name != "absent");
        let selected = prepared.selected.unwrap();
        let selection = selected.selection.unwrap();
        assert_eq!((selection.dev, selection.ino), identity(&parent));
        assert_eq!(selected.filesystem.unwrap().unwrap().empty, empty, "{name}");
        assert!(
            selected.ticket.is_some() && ops.destination_root.is_some(),
            "{name}"
        );
    }

    // A step that fails leaves the sender to ask for it by itself.
    let (prepared, ops) = prepare(&path("link/new"), &path("link/new"));
    assert!(prepared.entry.is_none() && prepared.selected.is_none());
    assert!(ops.operator_selection.is_none());

    // Nothing remains of an earlier selection either.
    let mut ops = FsOps::new();
    let mut select = |request: Request| ops.handle(&request);
    let selected = select(Request::CheckOperatorDirectory {
        path: bytes(&path("full")),
        allow_missing: false,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        require_search: true,
    });
    assert!(
        matches!(selected, Response::DirectorySelection(Some(_))),
        "{selected:?}"
    );
    let prepared = select(Request::PrepareDestination {
        root: bytes(&path("link")),
        within: DestinationDirectory::Root,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        require_search: true,
        create: None,
        names: None,
        ahead: None,
    });
    assert!(
        matches!(&prepared, Response::DestinationPrepared(prepared) if prepared.selected.is_none()),
        "{prepared:?}"
    );
    assert!(ops.operator_selection.is_none());

    // So does a directory that is no longer the one that was looked up.
    let mut ops = FsOps::new();
    let full = fs::symlink_metadata(path("full")).unwrap();
    let mut entry = prepare(&path("full"), &path("full")).0.entry.unwrap();
    entry.ino = full.ino() + 1;
    let directory = bytes(&path("full"));
    let selected = ops.select_destination(
        (&directory, Some(&entry)),
        true,
        &directory,
        OperatorSymlinkPolicy::Refuse,
        true,
    );
    assert!(selected.unwrap().is_none() && ops.destination_root.is_none());
}

#[test]
fn a_session_names_the_sources_it_registered_in_their_order() {
    let tree = crate::test_support::tempdir().unwrap();
    let paths = ["one", "two", "a third"].map(|name| tree.path().join(name));
    for path in &paths {
        fs::write(path, b"file").unwrap();
    }
    for count in [1, 3] {
        let mut ops = FsOps::new();
        assert!(ops.registered_sources().unwrap().is_empty());
        let registered = ops.handle(&crate::test_support::register_source_roots(
            &paths[..count],
            0,
        ));
        let Response::SourceRootsRegistered(roots) = registered else {
            panic!("{registered:?}");
        };
        let names: Vec<_> = roots.into_iter().map(|root| root.selection).collect();
        assert_eq!(names.len(), count);
        let sources = names.into_iter().map(|name| (name, Kind::File));
        assert_eq!(
            ops.registered_sources().unwrap(),
            sources.collect::<Vec<_>>()
        );
    }
}

#[test]
fn a_missing_destination_is_created_while_it_is_prepared() {
    let tree = crate::test_support::tempdir().unwrap();
    let path = |name: &str| tree.path().join(name);
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let prepare = |root: &Path, within: DestinationDirectory, require_absent| {
        let mut ops = FsOps::new();
        let response = ops.handle(&Request::PrepareDestination {
            root: bytes(root),
            within,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: true,
            create: Some(NewDestinationDirectory {
                mode: 0o700,
                require_absent,
            }),
            names: None,
            ahead: None,
        });
        let Response::DestinationPrepared(prepared) = response else {
            panic!("{response:?}");
        };
        (*prepared, ops)
    };
    let parent = |name: &str| bytes(path(name).parent().unwrap());

    let new = path("new/inner");
    let (prepared, ops) = prepare(&new, DestinationDirectory::Root, true);
    assert!(prepared.entry.is_none());
    let selected = prepared.selected.unwrap();
    // The sender still learns that it was missing.
    assert!(selected.is_root && selected.selection.is_none() && selected.ticket.is_none());
    assert!(selected.filesystem.unwrap().is_some());
    let created = selected.created.unwrap().unwrap();
    let metadata = fs::symlink_metadata(&new).unwrap();
    assert!(created.created && metadata.mode() & 0o7777 == 0o700);
    assert_eq!(
        (created.anchor.dev, created.anchor.ino),
        (metadata.dev(), metadata.ino())
    );
    assert_eq!(
        (created.entry.dev, created.entry.ino),
        (metadata.dev(), metadata.ino())
    );
    assert!(ops.destination_root.is_some());

    // One that is there is only prepared.
    for require_absent in [false, true] {
        let (prepared, _) = prepare(&new, DestinationDirectory::Root, require_absent);
        let selected = prepared.selected.unwrap();
        assert!(prepared.entry.is_some() && selected.created.is_none());
        assert!(selected.ticket.is_some());
    }

    // An exact destination gets its missing parents, and not itself.
    let exact = DestinationDirectory::Parent(parent("other/inner/file"));
    let (prepared, _) = prepare(&path("other/inner/file"), exact, false);
    let selected = prepared.selected.unwrap();
    assert!(!selected.is_root && selected.created.unwrap().unwrap().created);
    assert!(path("other/inner").is_dir() && !path("other/inner/file").exists());

    // rsync's destination is what it finds there, or what the sources say.
    fs::write(path("file"), b"file").unwrap();
    std::os::unix::fs::symlink("new", path("link")).unwrap();
    for (name, create_root, is_root, creates) in [
        ("new", false, Some(true), false),
        ("file", true, Some(false), false),
        ("link", true, None, false),
        ("missing", false, Some(false), false),
        ("missing", true, Some(true), true),
    ] {
        let within = DestinationDirectory::ByType {
            parent: parent(name),
            create_root,
        };
        let (prepared, ops) = prepare(&path(name), within, false);
        let selected = prepared.selected;
        assert_eq!(selected.as_ref().map(|s| s.is_root), is_root, "{name}");
        assert_eq!(
            selected.is_some_and(|s| s.created.is_some()),
            creates,
            "{name}"
        );
        assert_eq!(ops.destination_root.is_some(), is_root.is_some(), "{name}");
        assert_eq!(path("missing").exists(), creates, "{name}");
    }

    // One that cannot be reached is the sender's to look at again.
    let (prepared, ops) = prepare(&path("file/below"), DestinationDirectory::Root, false);
    assert!(prepared.selected.is_none() && ops.destination_root.is_none());

    // A failure to create it comes back with the lookup.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    fs::create_dir(path("closed")).unwrap();
    fs::set_permissions(path("closed"), fs::Permissions::from_mode(0o500)).unwrap();
    let (prepared, ops) = prepare(&path("closed/new"), DestinationDirectory::Root, false);
    fs::set_permissions(path("closed"), fs::Permissions::from_mode(0o700)).unwrap();
    let error = prepared.selected.unwrap().created.unwrap().unwrap_err();
    assert_eq!(error.io_kind, Some(WireIoKind::OwnedDirectoryPermissions));
    assert!(
        error.message.contains(OWNED_DIRECTORY_PERMISSION_HINT),
        "{error:?}"
    );
    assert!(ops.destination_root.is_none());
}

/// The same for a stage that is resumed for a shorter file, whose blocks can end
/// inside the unit where it is cut.
#[test]
fn seeded_hashes_match_a_stage_that_gets_shorter() {
    for block in [100_000, MIN_HASH_BLOCK_BYTES] {
        let tree = crate::test_support::tempdir().unwrap();
        let path = tree.path().join("file");
        let old: Vec<u8> = (0..2_300_000).map(|at| (at % 251 + 1) as u8).collect();
        fs::write(&path, &old).unwrap();
        let mut ops = destination_ops(tree.path());
        for len in [old.len(), 2_200_000, 2_150_123] {
            let reply = ops.handle(&Request::SeedBasis {
                path: path_bytes(&path),
                copy_id: [7; 16],
                len: len as u64,
                final_ranges: None,
                block,
                attempt: 0,
                clone_final: false,
            });
            let Response::SeededBasis(basis) = reply else {
                panic!("{reply:?}");
            };
            let held = fs::read(partial_path(&path, &[7; 16]).unwrap()).unwrap();
            assert_eq!(held.len(), len);
            assert!(basis.hashes.len() as u64 >= len as u64 / block - 1, "{len}");
            for (at, (hash, held)) in basis
                .hashes
                .iter()
                .zip(held.chunks(block as usize))
                .enumerate()
            {
                let kept = ops.hash_policy.algorithm.hash(held);
                assert_eq!(*hash, kept, "block {at} of {block} bytes, {len} in all");
            }
        }
    }
}

/// Seeding a stage returns the hashes of what the stage holds, also when the
/// file it is seeded from grows meanwhile: after its last block was read, or
/// before.
#[cfg(debug_assertions)]
#[test]
fn seeding_from_a_growing_file_hashes_what_the_stage_keeps() {
    let unit = MIN_HASH_BLOCK_BYTES as usize;
    for (len, hashed) in [(100, 1), (2 * unit + 100, 2)] {
        let tree = crate::test_support::tempdir().unwrap();
        let path = tree.path().join("file");
        let old: Vec<u8> = (0..len).map(|at| (at % 251 + 1) as u8).collect();
        fs::write(&path, &old).unwrap();
        // Held after the first block was read and hashed.
        let (ready, resume) = (tree.path().join("ready"), tree.path().join("resume"));
        std::env::set_var("SYQ_TEST_REUSE_READY_FILE", &ready);
        std::env::set_var("SYQ_TEST_REUSE_CONTINUE_FILE", &resume);
        let mut ops = destination_ops(tree.path());
        ops.require_whole_unit_writes();
        let reply = std::thread::scope(|scope| {
            let seeding = scope.spawn(|| {
                ops.handle(&Request::SeedBasis {
                    path: path_bytes(&path),
                    copy_id: [7; 16],
                    len: len as u64,
                    final_ranges: None,
                    block: MIN_HASH_BLOCK_BYTES,
                    attempt: 0,
                    clone_final: false,
                })
            });
            while !ready.exists() {
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut growing = File::options().append(true).open(&path).unwrap();
            std::io::Write::write_all(&mut growing, b"more").unwrap();
            fs::write(&resume, b"").unwrap();
            seeding.join().unwrap()
        });
        let Response::SeededBasis(basis) = reply else {
            panic!("{reply:?}");
        };
        assert_eq!(basis.hashes.len(), hashed);
        let stage = fs::read_dir(tree.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.to_string_lossy().contains(PARTIAL_MARKER))
            .unwrap();
        let held = fs::read(stage).unwrap();
        assert_eq!(held.len(), len);
        for (hash, block) in basis.hashes.iter().zip(held.chunks(unit)) {
            assert_eq!(*hash, ops.hash_policy.algorithm.hash(block), "{len}");
        }
    }
}

/// The same for an ordinary receiver, whose stage takes blocks from another
/// copy's growing partial, or from a file that something appends to.
#[cfg(debug_assertions)]
#[test]
fn seeded_hashes_match_the_stage_when_the_donor_grows() {
    const UNIT: usize = crate::proto::MIN_HASH_BLOCK_BYTES as usize;
    // (old length, new length, what another process appends meanwhile)
    let mut wrong = Vec::new();
    for (name, old_len, len, ranges) in [
        ("grown partial", UNIT + 9, 4 * UNIT, None),
        (
            "same end, final",
            3 * UNIT + 9,
            3 * UNIT + 9,
            Some(vec![(0u64, (3 * UNIT + 9) as u64)]),
        ),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let new: Vec<u8> = (0..4 * UNIT).map(|at| (at % 251 + 1) as u8).collect();
        let path = dir.path().join("file");
        let donor = if ranges.is_none() {
            dir.path().join(".file.syq-tmp.abcdefghijklmnop")
        } else {
            path.clone()
        };
        fs::write(&donor, &new[..old_len]).unwrap();
        fs::set_permissions(&donor, fs::Permissions::from_mode(0o600)).unwrap();
        let (ready, go) = (dir.path().join("ready"), dir.path().join("go"));
        std::env::set_var("SYQ_TEST_REUSE_READY_FILE", &ready);
        std::env::set_var("SYQ_TEST_REUSE_CONTINUE_FILE", &go);
        let id = [3; 16];
        let basis = std::thread::scope(|scope| {
            scope.spawn(|| {
                // The first block has been read and hashed by now.
                while !ready.exists() {
                    std::thread::yield_now();
                }
                let mut file = File::options().append(true).open(&donor).unwrap();
                std::io::Write::write_all(&mut file, &new[old_len..]).unwrap();
                File::create(&go).unwrap();
            });
            let mut ops = destination_ops(dir.path());
            ops.seed_basis(
                PartialTarget {
                    path: b"file",
                    id: &id,
                },
                len as u64,
                if ranges.is_some() {
                    4 * UNIT as u64
                } else {
                    UNIT as u64
                },
                ranges.as_deref(),
                0,
            )
            .unwrap()
        });
        let stage = fs::read(partial_path(&path, &id).unwrap()).unwrap();
        let block = if ranges.is_some() { 4 * UNIT } else { UNIT };
        let bad = stage
            .chunks(block)
            .zip(&basis.hashes)
            .filter(|(held, hash)| content_digest(held) != **hash)
            .count();
        eprintln!(
            "{name}: {} hashes, {bad} not what the stage holds",
            basis.hashes.len()
        );
        if bad != 0 {
            wrong.push(name);
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Others wait for their end, and nobody needs what they find out. What
/// finishes a file, or many small ones, does not end early.
#[test]
fn a_connection_that_was_given_up_ends_its_long_requests() {
    let directory = crate::test_support::tempdir().unwrap();
    let block = crate::proto::MAX_HASH_BLOCK_BYTES;
    // The large one takes seconds, and no space.
    let (small, large) = (3 * block, 16 << 30);
    for (name, len) in [("small", small), ("large", large)] {
        let file = File::create(directory.path().join(name)).unwrap();
        file.set_len(len).unwrap();
    }
    let destination = || destination_ops(directory.path());
    let algorithm = destination().hash_policy.algorithm;
    let digest = crate::hashing::Digest::hash_bytes(algorithm, &vec![0; small as usize]);
    let requests = |name: &str, len| {
        let path = path_bytes(&directory.path().join(name));
        let copy_id = CopyId::default();
        [
            Request::FileHash {
                path: path.clone(),
                source: None,
            },
            Request::HashBlocks {
                off: 0,
                path: path.clone(),
                source: None,
                which: Which::Final,
                copy_id,
                block,
                len,
                attempt: 0,
            },
            Request::HashAndHold {
                off: 0,
                path: path.clone(),
                copy_id,
                block,
                len,
                condition: TargetCondition::Any,
                update: None,
            },
            Request::ValidateDigest {
                path: path.clone(),
                expected: digest.clone().into(),
            },
            Request::SeedBasis {
                path,
                copy_id,
                len,
                final_ranges: Some(vec![(0, len)]),
                block,
                attempt: 0,
                clone_final: false,
            },
        ]
    };
    for request in requests("small", small) {
        let mut ops = destination();
        let response = ops.handle(&request);
        let failed = matches!(response, Response::Err(_) | Response::EndpointError(_));
        assert!(!failed && !ops.stop().cut_short(), "{request:?}");
    }
    for request in requests("large", large) {
        let mut ops = destination();
        let stop = ops.stop();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                stop.set();
            });
            let response = ops.handle(&request);
            let ended = matches!(&response, Response::EndpointError(error)
                if error.message.contains("this connection was given up"));
            assert!(ended && stop.cut_short(), "{request:?}");
        });
    }
}
