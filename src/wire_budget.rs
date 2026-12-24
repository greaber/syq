pub(crate) use syq_proto::wire_budget::*;

const _: () = assert!(std::mem::size_of::<crate::proto::Request>() <= MESSAGE_RESERVATION);
const _: () = assert!(std::mem::size_of::<crate::proto::Response>() <= MESSAGE_RESERVATION);

#[cfg(test)]
mod proto_tests {
    use super::*;
    use serde::Deserialize;
    use std::fmt;
    use std::io;
    use std::sync::Arc;

    fn budget() -> Arc<Budget> {
        Budget::with_limit(RESERVATION_GRANULE)
    }

    fn hold(shared: &Arc<Budget>) -> Hold {
        Hold::with_budget(shared.clone())
    }

    #[test]
    fn bounded_bulk_bytes_do_not_consume_collection_allowance() {
        let shared = budget();
        use crate::proto::Response;

        let decode_block = |data: Vec<u8>| {
            let block = Response::Block {
                off: 0,
                hash: [0; 32],
                data: data.into(),
            };
            let bytes = postcard::to_stdvec(&block).unwrap();
            decode_with_hold::<Response>(&bytes, hold(&shared)).unwrap()
        };
        let empty_charge = decode_block(Vec::new()).hold.used();
        let decoded = decode_block(vec![7; 8 << 20]);
        assert!(matches!(decoded.value, Response::Block { data, .. } if data.len() == 8 << 20));
        assert_eq!(decoded.hold.used(), empty_charge);
        assert_eq!(shared.used(), MESSAGE_RESERVATION);
    }

    #[test]
    fn small_put_charges_the_path_and_leaves_file_bytes_to_the_queue_limit() {
        use crate::proto::{Meta, ScannedDestination, SmallPut, TargetCondition};

        let shared = budget();
        let mut put = SmallPut {
            path: Vec::new(),
            copy_id: [0; 16],
            data: Vec::new(),
            hash: Default::default(),
            meta: Meta::default(),
            flags: 0,
            inplace: false,
            condition: TargetCondition::Any,
            replaces: false,
            scanned: ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        };
        let decode_put = |put: &SmallPut| {
            let bytes = postcard::to_stdvec(put).unwrap();
            decode_with_hold::<SmallPut>(&bytes, hold(&shared)).unwrap()
        };
        let empty_charge = decode_put(&put).hold.used();
        put.path = b"dir/file".to_vec();
        put.data = vec![7; 2 * RESERVATION_GRANULE];
        let decoded = decode_put(&put);
        assert_eq!(decoded.value.path, put.path);
        assert_eq!(decoded.value.data, put.data);
        assert_eq!(decoded.hold.used(), empty_charge + put.path.len());
    }

    #[test]
    fn every_reply_queue_of_many_workers_fits_the_allowance() {
        // Each of 64 workers' two connections queues up to 256 replies, such
        // as a stream's pieces read from its source and their
        // acknowledgments, or a comparison's matched ranges: 32,768 queued
        // replies, each holding a few hundred bytes. Each reserves what it
        // holds, not a 64 KiB granule, which would have used up the
        // allowance at 8,192.
        use crate::proto::Response;
        let replies = [
            Response::Ok,
            Response::Block {
                off: 0,
                hash: Default::default(),
                data: vec![7; 16].into(),
            },
            Response::RangeMatched {
                off: 0,
                len: 1 << 16,
            },
        ]
        .map(|reply| postcard::to_stdvec(&reply).unwrap());
        let shared = Budget::with_limit(MEMORY_LIMIT);
        let queued = 64 * 2 * crate::transfer_tuning::COMPARE_REQUESTS;
        let held: Vec<_> = (0..queued)
            .map(|n| decode_with_hold::<Response>(&replies[n % replies.len()], hold(&shared)))
            .collect::<io::Result<_>>()
            .unwrap();
        assert_eq!(shared.used(), queued * MESSAGE_RESERVATION);
        drop(held);
        assert_eq!(shared.used(), 0);
    }

    #[test]
    fn a_reply_counted_for_more_reserves_no_more_than_a_granule() {
        // A patch's result, a file's metadata or four digests are counted
        // for more than a first reservation; they reserve no more than one
        // granule, as before.
        use crate::proto::{Response, SmallPatched};
        let shared = Budget::with_limit(MEMORY_LIMIT);
        let counted = [
            Response::PatchedBatch(vec![Ok(SmallPatched {
                kept: None,
                identity: None,
                replaced: None,
            })]),
            Response::Stats(vec![None]),
            Response::Hashes(vec![Default::default(); 4]),
        ];
        for reply in counted {
            let bytes = postcard::to_stdvec(&reply).unwrap();
            let held = decode_with_hold::<Response>(&bytes, hold(&shared)).unwrap();
            let reserved = shared.used();
            assert!(
                held.hold.used() > MESSAGE_RESERVATION && reserved <= RESERVATION_GRANULE,
                "{reply:?}: {reserved}"
            );
            drop(held);
        }
    }

    #[test]
    fn fixed_arrays_are_not_double_charged_in_collection_budget() {
        use crate::proto::Response;
        let shared = budget();
        let digest = [7u8; 32];
        let bytes = postcard::to_stdvec(&digest).unwrap();
        let held = decode_with_hold::<[u8; 32]>(&bytes, hold(&shared)).unwrap();
        assert_eq!(held.value, digest);
        assert_eq!(held.hold.used(), digest.len());

        // 4,096 digests charge 4,096 * 32 * 8 = 1 MiB (plus the Response header)
        // rather than 2 MiB from double-charging each inner u8 element.
        let tight = Budget::with_limit((1 << 20) + RESERVATION_GRANULE);
        let many = postcard::to_stdvec(&Response::Hashes(vec![[0u8; 32]; 4_096])).unwrap();
        let held = decode_with_hold::<Response>(&many, hold(&tight)).unwrap();
        assert!(matches!(held.value, Response::Hashes(ref h) if h.len() == 4_096));
        assert_eq!(
            held.hold.used(),
            std::mem::size_of::<Response>() + (4_096 + 1) * 32 * 8
        );
        drop(held);
        assert_eq!(tight.used(), 0);
    }

    #[test]
    fn single_optional_and_list_paths_exhaust_the_budget() {
        use crate::proto::{Entry, Op, Request};

        fn check<T: for<'de> Deserialize<'de> + fmt::Debug>(bytes: &[u8]) {
            let shared = budget();
            let error = decode_with_hold::<T>(bytes, hold(&shared)).unwrap_err();
            assert!(error.to_string().contains("memory budget exhausted"));
            assert_eq!(shared.used(), 0);
        }

        let long_path = vec![b'p'; RESERVATION_GRANULE];
        let op = Op::Remove {
            path: long_path.clone(),
        };
        check::<Op>(&postcard::to_stdvec(&op).unwrap());

        let entry = Entry {
            path: Vec::new(),
            kind: crate::proto::Kind::Symlink,
            size: 0,
            mtime: 0,
            mtime_nsec: 0,
            mode: 0o777,
            uid: 0,
            gid: 0,
            rdev: 0,
            dev: 0,
            ino: 0,
            nlink: 1,
            ctime: 0,
            ctime_nsec: 0,
            link: Some(long_path),
            atime: Default::default(),
            inode_metadata: None,
        };
        check::<Entry>(&postcard::to_stdvec(&entry).unwrap());

        let half = vec![b'p'; RESERVATION_GRANULE / 2];
        for paths in [vec![half.clone(), half], vec![Vec::new(); 10_000]] {
            let lookup = Request::PruneLookup { paths };
            check::<Request>(&postcard::to_stdvec(&lookup).unwrap());
        }
    }
}
