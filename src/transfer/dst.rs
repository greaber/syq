use super::{source_changed, Worker};
use crate::dst::{run, Sim};
use crate::fsops::{lstat_entry, partial_path, path_bytes, FsOps, StageScope};
use crate::proto::{
    flags, Request, Response, ScannedDestination, TargetCondition, Which, MIN_HASH_BLOCK_BYTES,
};
use std::fs::{self, File};
use std::time::{Duration, SystemTime};

const BLOCK: u64 = MIN_HASH_BLOCK_BYTES;

#[test]
fn crash_recovery() {
    run("transfer::dst::crash_recovery", copy);
}

fn copy(sim: &mut Sim) {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    let src = path_bytes(&source);
    let dst = path_bytes(&dest);
    let mut time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let len = (5 + sim.rng.below(5)) * BLOCK + 1 + sim.rng.below(BLOCK);
    let mut bytes = vec![0; len as usize];
    for chunk in bytes.chunks_mut(8) {
        chunk.copy_from_slice(&sim.rng.next().to_le_bytes()[..chunk.len()]);
    }
    fs::write(&source, &bytes).unwrap();
    File::open(&source).unwrap().set_modified(time).unwrap();

    // First reconnect a receiver for the same copy, then start a new invocation.
    // Only the sidecar left on disk crosses a crash boundary.
    let mut copy_id = [0; 16];
    copy_id[..8].copy_from_slice(&sim.rng.next().to_le_bytes());
    for round in 0..3 {
        if round == 2 {
            copy_id[0] ^= 1;
        }
        let scope = StageScope::new();
        let mut reader = FsOps::new();
        let mut receiver = FsOps::test_destination(dir.path());
        receiver.set_stage_scope(scope.get());
        let before = lstat_entry(vec![], &source).unwrap();
        sim.event(format_args!("start attempt {round} len={}", before.size));
        let prepared = receiver.handle(&Request::Prepare {
            path: dst.clone(),
            size: before.size,
            inplace: false,
            copy_id,
            mode: 0o600,
            flags: flags::MODE,
            acl: false,
            scanned: ScannedDestination::Absent,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        });
        let Response::Prepared(prepared) = prepared else {
            panic!("{prepared:?}")
        };
        assert_eq!(prepared.has_candidates, round > 0);
        let hashes = reader.handle(&Request::HashBlocks {
            path: src.clone(),
            source: None,
            off: 0,
            which: Which::Final,
            copy_id,
            block: BLOCK,
            len: before.size,
            attempt: 0,
        });
        let Response::Hashes(hashes) = hashes else {
            panic!("{hashes:?}")
        };
        let seeded = receiver.handle(&Request::SeedBasis {
            path: dst.clone(),
            copy_id,
            len: before.size,
            final_ranges: Some(vec![]),
            block: BLOCK,
            attempt: 0,
            clone_final: false,
        });
        let Response::SeededBasis(basis) = seeded else {
            panic!("{seeded:?}")
        };
        let ranges =
            Worker::different_seeded_ranges(&hashes, &basis, &[], BLOCK, before.size).unwrap();
        let mut blocks: Vec<_> = ranges
            .into_iter()
            .flat_map(|(start, end)| (start..end).step_by(BLOCK as usize))
            .collect();
        // Check every decision to skip a block against the actual staged bytes.
        // A later crash and repair could otherwise hide an earlier bad decision.
        let sidecar = partial_path(&dest, &copy_id).unwrap();
        let staged = fs::read(&sidecar).unwrap();
        assert_eq!(staged.len(), bytes.len());
        for (i, chunk) in bytes.chunks(BLOCK as usize).enumerate() {
            let start = i * BLOCK as usize;
            if !blocks.contains(&(start as u64)) {
                assert!(
                    &staged[start..start + chunk.len()] == chunk,
                    "stale block at {start} skipped"
                );
            }
        }
        if round == 1 {
            assert!(
                blocks.len() < hashes.len(),
                "no previously written block was reused"
            );
        }
        sim.rng.shuffle(&mut blocks);
        let writes = match round {
            0 => 2 + sim.rng.below(blocks.len() as u64 - 2) as usize,
            1 => sim.rng.below(blocks.len() as u64 + 1) as usize,
            _ => blocks.len(),
        };
        sim.event(format_args!("repair {blocks:?}, cut after {writes}"));
        for &off in &blocks[..writes] {
            sim.advance_to(sim.now + 1);
            sim.event(format_args!("write {off}"));
            let len = (before.size - off).min(BLOCK) as u32;
            let response = reader.read_range(&src, None, 0, off, len).unwrap();
            let Response::Block { off, hash, data } = response else {
                panic!("{response:?}")
            };
            let written = receiver.handle(&Request::WriteRange {
                path: dst.clone(),
                inplace: false,
                copy_id,
                attempt: 0,
                off,
                hash,
                data,
            });
            assert!(matches!(written, Response::Ok), "{written:?}");
        }
        assert!(!dest.try_exists().unwrap(), "published before finalize");
        if round == 2 {
            let after = lstat_entry(vec![], &source).unwrap();
            assert!(!source_changed(&before, Some(&after)));
            sim.event("finalize");
            let result = receiver.handle(&Request::Finalize {
                expected_hash: None,
                path: dst.clone(),
                inplace: false,
                copy_id,
                meta: after.meta(),
                flags: flags::TIMES,
                scanned: ScannedDestination::Absent,
                condition: TargetCondition::Any,
                earlier_partials: prepared
                    .has_candidates
                    .then_some(crate::proto::PartialsBeside { source: (0, 0) }),
            });
            assert!(
                matches!(
                    result,
                    Response::Ok
                        | Response::Published { .. }
                        | Response::PublishedBesideEarlierPartials(_)
                ),
                "{result:?}"
            );
            assert!(
                fs::read(&dest).unwrap() == fs::read(&source).unwrap(),
                "published bytes differ"
            );
            return;
        }

        sim.event("crash");
        drop(reader);
        drop(receiver);
        drop(scope);
        if round == 0 {
            // Invalidate a block that really made it to the partial, keeping the size.
            bytes[blocks[0] as usize] ^= 0xff;
            time += Duration::from_secs(1);
            sim.event(format_args!(
                "change source at {} and advance mtime",
                blocks[0]
            ));
        } else {
            // Tear a block in the surviving partial, then grow the source without
            // changing its mtime. The short donor tail cannot stand for a full block.
            let torn = sim.rng.below(before.size / BLOCK) * BLOCK + 1 + sim.rng.below(BLOCK - 1);
            sim.event(format_args!(
                "truncate partial to {torn}, grow source at same mtime"
            ));
            File::options()
                .write(true)
                .open(&sidecar)
                .unwrap()
                .set_len(torn)
                .unwrap();
            bytes.resize(bytes.len() + (1 + sim.rng.below(BLOCK)) as usize, 0xa5);
        }
        fs::write(&source, &bytes).unwrap();
        File::open(&source).unwrap().set_modified(time).unwrap();
        assert!(source_changed(
            &before,
            Some(&lstat_entry(vec![], &source).unwrap())
        ));
    }
}
