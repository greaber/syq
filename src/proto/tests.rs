#[test]
fn streaming_request_bounds_are_checked_before_starting() {
    let valid = super::ReadStreamRequest {
        path: Vec::new(),
        source: None,
        attempt: 0,
        off: 0,
        end: 1,
        block: 512,
    };
    valid.validate().unwrap();
    for (off, end, block) in [
        (0, 0, 512),
        (2, 1, 512),
        (0, u64::MAX, 512),
        (0, 1, 0),
        (0, 1, 511),
        (0, 1, (64 << 20) + 1),
    ] {
        assert!(super::ReadStreamRequest {
            off,
            end,
            block,
            ..valid.clone()
        }
        .validate()
        .is_err());
    }
    super::ReadStreamRequest {
        off: i64::MAX as u64 - 1,
        end: i64::MAX as u64,
        block: 64 << 20,
        ..valid
    }
    .validate()
    .unwrap();
}
use super::*;

fn local_preamble_len() -> usize {
    WIRE_PREAMBLE_FIXED_LEN + crate::identity::build().len()
}

fn block_message(data: Vec<u8>) -> Response {
    Response::Block {
        off: 7,
        hash: [11; 32],
        data: data.into(),
    }
}

fn block_frame(data: Vec<u8>, compress: bool) -> Vec<u8> {
    let mut frame = Vec::new();
    FrameWriter::new(&mut frame, compress)
        .write_msg(&block_message(data))
        .unwrap();
    frame
}

fn raw_frame(body: &[u8], flag: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    FrameWriter::new(&mut bytes, false)
        .write_preamble()
        .unwrap();
    bytes.extend_from_slice(&((body.len() + 1) as u32).to_le_bytes());
    bytes.push(flag);
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn selected_seed_frames_accommodate_large_comparisons() {
    // Alternating matches need one range per two blocks. A large supported
    // comparison can exceed the ordinary metadata frame limit.
    let count = (MAX_FRAME - HASH_RESPONSE_OVERHEAD as usize - 1) / 64;
    let ranges: Vec<_> = (0..count as u64)
        .map(|i| {
            (
                2 * i * MIN_HASH_BLOCK_BYTES,
                (2 * i + 1) * MIN_HASH_BLOCK_BYTES,
            )
        })
        .collect();
    let request = Request::SeedBasis {
        path: b"file".to_vec(),
        copy_id: [0; 16],
        len: 2 * count as u64 * MIN_HASH_BLOCK_BYTES,
        final_ranges: Some(ranges),
        block: MIN_HASH_BLOCK_BYTES,
        attempt: 0,
        clone_final: false,
    };
    let Request::SeedBasis { len, block, .. } = &request else {
        unreachable!()
    };
    assert!(hash_response_fits(*block, *len));
    let encoded = postcard::to_stdvec(&request).unwrap();
    assert!(encoded.len() > MAX_METADATA_FRAME && encoded.len() < MAX_FRAME);
    let mut wire = Vec::new();
    FrameWriter::new(&mut wire, false)
        .write_msg(&request)
        .unwrap();
    let decoded: Request = FrameReader::new(wire.as_slice()).read_msg().unwrap();
    assert!(
        matches!(decoded, Request::SeedBasis { final_ranges: Some(ranges), .. } if ranges.len() == count)
    );
    let response = Response::SeededBasis(SeededBasis {
        hashes: vec![[1; 32]; MAX_METADATA_FRAME / 32 + 1],
        selected_final: true,
    });
    let mut wire = Vec::new();
    FrameWriter::new(&mut wire, false)
        .write_msg(&response)
        .unwrap();
    let decoded: Response = FrameReader::new(wire.as_slice()).read_msg().unwrap();
    assert!(
        matches!(decoded, Response::SeededBasis(seed) if seed.selected_final && seed.hashes.len() == MAX_METADATA_FRAME / 32 + 1)
    );
}

#[test]
fn direct_frames_preserve_buffered_encoding() {
    // Compare consecutive direct writes with framing the same messages
    // after encoding them into a buffer.
    let mut actual = Vec::new();
    let mut expected = Vec::new();
    FrameWriter::new(&mut expected, false)
        .write_preamble()
        .unwrap();
    {
        let mut writer = FrameWriter::new(&mut actual, false);
        for size in [0, 127, 128, 16384, (1 << 20) - 40, 1 << 20, 4 << 20] {
            let response = Response::Block {
                off: 1234567,
                hash: [11; 32],
                data: vec![0xab; size].into(),
            };
            let payload = postcard::to_stdvec(&response).unwrap();
            expected.extend_from_slice(&raw_frame(&payload, 0)[local_preamble_len()..]);
            writer.write_msg(&response).unwrap();
        }
    }
    assert_eq!(actual, expected);
    let request = Request::ListDir {
        directory: b"/data".to_vec(),
        confined_root: None,
        prefix: b"al".to_vec(),
        limit: 1000,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        detailed: false,
        follow_final_symlinks: true,
    };
    let payload = postcard::to_stdvec(&request).unwrap();
    let mut actual = Vec::new();
    FrameWriter::new(&mut actual, false)
        .write_msg(&request)
        .unwrap();
    assert_eq!(
        &actual[local_preamble_len()..],
        &raw_frame(&payload, 0)[local_preamble_len()..]
    );
}

#[test]
fn raw_serialized_frames_send_the_header_with_the_body_and_respect_holds() {
    #[derive(Default)]
    struct Sink {
        bytes: Vec<u8>,
        writes: Vec<usize>,
        flushes: usize,
    }
    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.writes.push(data.len());
            self.bytes.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    let small = Response::Hashes(vec![[3; 32]; 3]);
    let large = Response::Hashes(vec![[7; 32]; (1 << 15) + 2]);
    let frame = |value| {
        let payload = postcard::to_stdvec(value).unwrap();
        raw_frame(&payload, 0)[local_preamble_len()..].to_vec()
    };
    let a = frame(&small);
    let b = frame(&large);
    assert!(b.len() > 1 << 20);
    let mut writer = FrameWriter::with_preamble_written(Sink::default(), false);
    writer.hold();
    writer.write_msg(&small).unwrap();
    writer.write_msg(&small).unwrap();
    assert!(writer.w.get_ref().bytes.is_empty());
    assert_eq!(writer.w.get_ref().flushes, 0);
    assert!(writer.release().unwrap());
    assert_eq!(writer.w.get_ref().writes, [2 * a.len()]);
    writer.write_owned(large).unwrap();
    writer.write_msg(&small).unwrap();
    let sink = writer.w.get_ref();
    assert_eq!(sink.writes, [2 * a.len(), b.len(), a.len()]);
    assert_eq!(sink.flushes, 3);
    assert_eq!(sink.bytes, [&a[..], &a, &b, &a].concat());
}

#[test]
fn a_partial_frame_cannot_be_followed_by_an_error_reply() {
    // A handler streaming results may try to report a failed write on the
    // same connection. The peer would take the reply for more frame data.
    #[derive(Default)]
    struct Sink {
        bytes: Vec<u8>,
        failed: bool,
    }

    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.bytes.is_empty() {
                self.bytes.extend_from_slice(&data[..3]);
                return Ok(3);
            }
            if !std::mem::replace(&mut self.failed, true) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.bytes.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut writer = FrameWriter::with_preamble_written(Sink::default(), false);
    let data = Response::NativeFindData(vec![7; 128]);
    let error = writer.write_msg(&data).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let error = writer.write_msg(&Response::Err("find".into())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(writer.w.get_ref().bytes.len(), 3);
    assert!(writer.release().is_err());
    assert!(writer.into_inner().is_err());
}

#[test]
fn a_short_write_of_a_serialized_frame_reports_the_transport_error() {
    let reply = Response::Hashes(vec![[1; 32]; 9]);
    let expected = raw_frame(&postcard::to_stdvec(&reply).unwrap(), 0);
    let mut buffer = [0; 11];
    {
        let mut writer = FrameWriter::with_preamble_written(&mut buffer[..], true);
        let error = writer.write_msg(&reply).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(writer.w.buffer().is_empty());
    }
    let start = local_preamble_len();
    assert_eq!(buffer, expected[start..start + buffer.len()]);
}

#[test]
fn owned_messages_frame_as_borrowed_ones_do() {
    // Freeing a message once it is encoded leaves the frames unchanged:
    // compressible and incompressible ones, compressed or not.
    let random: Vec<u8> = (0u32..1 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for compress in [false, true] {
        for data in [vec![7; 1 << 20], random.clone(), b"small".to_vec()] {
            let request = || Request::WriteRange {
                path: b"file".to_vec(),
                inplace: false,
                copy_id: [1; 16],
                attempt: 0,
                off: 0,
                hash: [2; 32],
                data: data.clone().into(),
            };
            let batch = || {
                Request::PutSmallBatch(vec![SmallPut {
                    path: b"file".to_vec(),
                    copy_id: [1; 16],
                    data: data.clone(),
                    hash: [2; 32],
                    meta: Meta {
                        mode: 0o644,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                        mtime_nsec: 0,
                        inode_metadata: None,
                    },
                    flags: 0,
                    inplace: false,
                    condition: TargetCondition::Any,
                    replaces: false,
                    scanned: crate::proto::ScannedDestination::Unknown,
                    clone_of: None,
                    expected_hash: None,
                }])
            };
            for message in [request(), batch()] {
                let (mut borrowed, mut owned) = (Vec::new(), Vec::new());
                FrameWriter::new(&mut borrowed, compress)
                    .write_msg(&message)
                    .unwrap();
                FrameWriter::new(&mut owned, compress)
                    .write_owned(message)
                    .unwrap();
                assert!(borrowed == owned, "compress={compress}");
            }
        }
    }
}

#[test]
fn ranges_of_sparse_files_keep_the_usual_codec_far_away_and_groups_of_files_do_not() {
    use crate::compression::{LZ4, ZSTD};
    let text = b"text that compresses\n".repeat(1000);
    // No span of data is large, though the file is.
    let extents = || -> Vec<SparseExtent> {
        let extent = |n: u32| SparseExtent {
            off: n << 20,
            data: text.clone(),
        };
        (0..3).map(extent).collect()
    };
    fn codec<T: Serialize + SizeHint>(message: &T) -> u8 {
        let mut frame = Vec::new();
        let mut writer = FrameWriter::with_preamble_written(&mut frame, true);
        writer.link().set_far(true);
        writer.write_msg(message).unwrap();
        drop(writer);
        frame[4]
    }
    let write = Request::WriteSparseRange {
        path: b"image".to_vec(),
        inplace: false,
        copy_id: [1; 16],
        attempt: 0,
        off: 0,
        len: 4 << 20,
        hash: [0; 32],
        extents: extents(),
    };
    let block = Response::SparseBlock {
        off: 0,
        len: 4 << 20,
        hash: [0; 32],
        extents: extents(),
    };
    assert_eq!([codec(&write), codec(&block)], [LZ4, LZ4]);
    // Changes in several files travel together, however much of each changed.
    let changes = |length: usize| {
        let file = DifferingBlocks {
            source: None,
            matching: vec![false],
            data: text.repeat(length.div_ceil(text.len())),
            hash: [0; 32],
        };
        Response::DifferingBlocks(vec![Ok(file)])
    };
    assert_eq!([codec(&changes(1)), codec(&changes(2 << 20))], [ZSTD, ZSTD]);
}

#[test]
fn a_listing_is_compressed_well_before_anybody_knows_how_far_it_goes() {
    use crate::compression::{LZ4, ZSTD};
    let entry = Entry {
        path: b"a/directory/with/a/name".to_vec(),
        kind: Kind::File,
        size: 1000,
        mtime: 1_798_000_000,
        mtime_nsec: 0,
        mode: 0o100644,
        uid: 1000,
        gid: 1000,
        rdev: 0,
        dev: 1,
        ino: 1,
        nlink: 1,
        ctime: 1_798_000_000,
        ctime_nsec: 0,
        link: None,
        atime: Default::default(),
        inode_metadata: None,
    };
    let entries = |count| vec![entry.clone(); count];
    let contents = SmallBlock {
        source: None,
        data: b"text that compresses\n".repeat(100),
        hash: [0; 32],
    };
    let rows = entries(1000).into_iter().map(|entry| (entry, None));
    // Answers to questions that come later wait until that is known.
    let answer = || Response::Stats(entries(1000).into_iter().map(Some).collect());
    let mut frames = Vec::new();
    let mut writer = FrameWriter::with_preamble_written(&mut frames, true);
    for message in [
        Response::ScanBatch(entries(1000)),
        answer(),
        Response::ScanContents(vec![(0, entry.path.clone(), contents)]),
        answer(),
        Response::TreeRows(rows.collect()),
        answer(),
        // Too little to compress.
        Response::ScanBatch(entries(1)),
    ] {
        writer.write_owned(message).unwrap();
    }
    drop(writer);
    let mut codecs = Vec::new();
    let mut left = frames.as_slice();
    while let Some((length, rest)) = left.split_first_chunk() {
        let (frame, rest) = rest.split_at(u32::from_le_bytes(*length) as usize);
        codecs.push(frame[0]);
        left = rest;
    }
    assert_eq!(codecs, [ZSTD, LZ4, ZSTD, LZ4, ZSTD, LZ4, 0]);
}

#[test]
fn compressed_range_writes_use_the_read_buffer_without_changing_the_frame() {
    let mut random = vec![0; 128 << 10];
    blake3::Hasher::new().finalize_xof().fill(&mut random);
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("source");
    let repeated = vec![7; random.len()];
    let parts: [&[u8]; 3] = [&random, &repeated, b"tail"];
    std::fs::write(&path, parts.concat()).unwrap();
    for codec in [crate::compression::LZ4, crate::compression::ZSTD] {
        let mut ops = crate::fsops::FsOps::new();
        ops.compress_ranges = true;
        let mut offset = 0;
        for (bytes, expected) in parts.into_iter().zip([0, codec, 0]) {
            let Response::Block { data, hash, .. } = ops
                .read_range(
                    path.as_os_str().as_encoded_bytes(),
                    None,
                    0,
                    offset,
                    bytes.len() as u32,
                )
                .unwrap()
            else {
                panic!("expected a dense read")
            };
            assert_eq!(&*data, bytes);
            let ptr = data.as_ptr();
            let request = Request::WriteRange {
                path: b"file".to_vec(),
                inplace: false,
                copy_id: [1; 16],
                attempt: 0,
                off: offset,
                hash,
                data,
            };
            let mut reference = Vec::new();
            let mut wire = Vec::new();
            let mut baseline = FrameWriter::with_preamble_written(&mut reference, true);
            let mut writer = FrameWriter::with_preamble_written(&mut wire, true);
            if codec == crate::compression::ZSTD {
                for w in [&mut baseline, &mut writer] {
                    w.compression
                        .observe_write(4 << 20, std::time::Duration::from_secs(1));
                }
            }
            baseline.write_msg(&request).unwrap();
            let buffer = writer.write_request(request).unwrap().unwrap();
            drop((writer, baseline));
            assert!(reference == wire);
            assert_eq!(buffer.as_ptr(), ptr);
            assert_eq!(buffer.len(), bytes.len());
            assert_eq!(wire[4], expected);
            if expected != 0 {
                assert_eq!(&buffer[..wire.len() - 5], &wire[5..]);
            }
            ops.reuse_read_buffer(buffer);
            offset += bytes.len() as u64;
        }
    }
}

#[test]
fn direct_frame_passes_large_payload_to_transport_without_copying() {
    struct ObservePayload {
        pointer: *const u8,
        length: usize,
        seen: bool,
    }
    impl Write for ObservePayload {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.as_ptr() == self.pointer && bytes.len() == self.length {
                self.seen = true;
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let data = vec![17; 4 << 20];
    let mut output = ObservePayload {
        pointer: data.as_ptr(),
        length: data.len(),
        seen: false,
    };
    FrameWriter::new(&mut output, false)
        .write_msg(&Response::Block {
            off: 0,
            hash: [0; 32],
            data: data.into(),
        })
        .unwrap();
    assert!(
        output.seen,
        "transport did not receive the original payload slice"
    );
}

#[test]
fn sparse_payloads_keep_their_encoding_at_the_direct_write_boundary() {
    fn check(message: impl Serialize + SizeHint, direct: bool) {
        assert_eq!(message.direct_payload(), direct);
        let expected = raw_frame(&postcard::to_stdvec(&message).unwrap(), 0);
        let mut frame = Vec::new();
        FrameWriter::new(&mut frame, false)
            .write_owned(message)
            .unwrap();
        assert!(frame == expected);
    }
    let mib = 1 << 20;
    for count in [1, 2, 256] {
        for large in [mib - 1, mib, mib + 1, 2 * mib] {
            let extents = (0..count)
                .map(|idx| SparseExtent {
                    off: (idx * 8192) as u32,
                    data: vec![idx as u8; if idx + 1 == count { large } else { 4096 }],
                })
                .collect::<Vec<_>>();
            let len = ((count - 1) * 8192 + large + 4096) as u32;
            check(
                Response::SparseBlock {
                    off: 8192,
                    len,
                    hash: [19; 32],
                    extents: extents.clone(),
                },
                large >= mib,
            );
            check(
                Request::WriteSparseRange {
                    path: b"out".to_vec(),
                    inplace: false,
                    copy_id: [4; 16],
                    attempt: 1,
                    off: 8192,
                    len,
                    hash: [19; 32],
                    extents,
                },
                large >= mib,
            );
        }
    }
}

#[test]
fn differing_replies_keep_their_encoding_at_the_direct_write_boundary() {
    let reply = |len| {
        Ok(DifferingBlocks {
            source: None,
            matching: vec![false],
            data: vec![7; len],
            hash: [3; 32],
        })
    };
    let mib = 1 << 20;
    for (files, direct) in [
        (vec![], false),
        (vec![reply(mib - 1)], false),
        (vec![reply(mib)], true),
        (vec![reply(mib + 1)], true),
        (vec![reply(mib), Err("file changed".into())], false),
        (vec![reply(2 * mib), reply(0)], true),
    ] {
        let response = Response::DifferingBlocks(files);
        assert_eq!(response.direct_payload(), direct);
        let expected = raw_frame(&postcard::to_stdvec(&response).unwrap(), 0);
        let mut frame = Vec::new();
        FrameWriter::new(&mut frame, false)
            .write_owned(response)
            .unwrap();
        assert!(frame == expected);
    }
}

#[test]
fn large_patches_are_written_directly_with_their_buffered_encoding() {
    // A patch batch with at least 1 MiB of data per patch passes its data to
    // the transport as it is; a smaller one is encoded into a buffer first.
    // The frames are the same either way.
    struct Observe {
        written: Vec<u8>,
        pointer: *const u8,
        seen: bool,
    }
    impl Write for Observe {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.seen |= bytes.as_ptr() == self.pointer;
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for (len, direct) in [(4 << 20, true), (1 << 20, true), ((1 << 20) - 1, false)] {
        let data = vec![9; len];
        let pointer = data.as_ptr();
        let patch = SmallPatch {
            path: b"file".to_vec(),
            copy_id: [1; 16],
            len: 32 << 20,
            block: 64 << 10,
            reuse: (0..512).map(|i| (i % 2 == 0).then_some([3; 32])).collect(),
            data,
            hash: [4; 32],
            basis: None,
            meta: Meta {
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 5,
                mtime_nsec: 6,
                inode_metadata: None,
            },
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        };
        let request = Request::PatchSmallBatch(vec![patch]);
        assert_eq!(request.direct_payload(), direct, "{len}");
        let payload = postcard::to_stdvec(&request).unwrap();
        let mut output = Observe {
            written: Vec::new(),
            pointer,
            seen: false,
        };
        FrameWriter::new(&mut output, false)
            .write_owned(request)
            .unwrap();
        assert_eq!(output.seen, direct, "{len}");
        assert!(
            output.written[local_preamble_len()..]
                == raw_frame(&payload, 0)[local_preamble_len()..]
        );
    }
}

#[test]
fn metadata_keeps_single_pass_serialization() {
    struct Metadata(std::cell::Cell<usize>);
    impl Serialize for Metadata {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.0.set(self.0.get() + 1);
            serializer.serialize_u8(0)
        }
    }
    impl SizeHint for Metadata {
        fn size_hint(&self) -> usize {
            1
        }
        fn frame_limit(&self) -> usize {
            MAX_FRAME
        }
    }
    let message = Metadata(std::cell::Cell::new(0));
    FrameWriter::new(io::sink(), false)
        .write_msg(&message)
        .unwrap();
    assert_eq!(message.0.get(), 1);
    assert!(!Response::ScanBatch(Vec::new()).direct_payload());
    assert!(!Request::PutSmallBatch(Vec::new()).direct_payload());
}

#[test]
fn frames_check_uncompressed_size_before_writing_header() {
    #[derive(Serialize)]
    struct Limited {
        #[serde(skip)]
        direct: bool,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    }
    impl SizeHint for Limited {
        fn direct_payload(&self) -> bool {
            self.direct
        }
        fn size_hint(&self) -> usize {
            self.data.len() + 2
        }
        fn frame_limit(&self) -> usize {
            1024
        }
    }
    for direct in [false, true] {
        for compress in [false, true] {
            // The encoded length is exactly the exclusive limit. Even
            // though these bytes compress well, reject before the header.
            let message = Limited {
                direct,
                data: vec![0; 1022],
            };
            assert_eq!(
                postcard::experimental::serialized_size(&message).unwrap(),
                1024
            );
            let mut bytes = Vec::new();
            let error = FrameWriter::new(&mut bytes, compress)
                .write_msg(&message)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("size limit"));
            assert_eq!(bytes.len(), local_preamble_len());
        }
    }
}

#[test]
fn direct_frame_preserves_payload_io_error() {
    struct FailPayload;
    impl Write for FailPayload {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() >= 1 << 20 {
                Err(io::Error::from_raw_os_error(libc::EPIPE))
            } else {
                Ok(bytes.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let error = FrameWriter::new(FailPayload, false)
        .write_msg(&Response::Block {
            off: 0,
            hash: [0; 32],
            data: vec![0; 2 << 20].into(),
        })
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPIPE));
}

#[test]
fn direct_frame_handles_short_writes_and_flush_errors() {
    struct ShortWriter {
        bytes: Vec<u8>,
        fail_flush: bool,
    }
    impl Write for ShortWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let n = bytes.len().min(31);
            self.bytes.extend_from_slice(&bytes[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush {
                Err(io::Error::from_raw_os_error(libc::EIO))
            } else {
                Ok(())
            }
        }
    }
    let mut output = ShortWriter {
        bytes: Vec::new(),
        fail_flush: false,
    };
    FrameWriter::new(&mut output, false)
        .write_msg(&block_message(vec![4; 2 << 20]))
        .unwrap();
    assert_eq!(output.bytes, block_frame(vec![4; 2 << 20], false));
    output.fail_flush = true;
    let error = FrameWriter::with_preamble_written(&mut output, false)
        .write_msg(&block_message(vec![4; 2 << 20]))
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EIO));
}

#[test]
fn direct_frame_bounds_a_serializer_that_changes_length() {
    struct Changing(std::cell::Cell<bool>, bool);
    impl Serialize for Changing {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let second = self.0.replace(true);
            serializer.serialize_bytes(if second == self.1 { b"long" } else { b"s" })
        }
    }
    impl SizeHint for Changing {
        fn direct_payload(&self) -> bool {
            true
        }
        fn size_hint(&self) -> usize {
            16
        }
        fn frame_limit(&self) -> usize {
            MAX_FRAME
        }
    }
    for grows in [false, true] {
        let mut bytes = Vec::new();
        let error = FrameWriter::new(&mut bytes, false)
            .write_msg(&Changing(std::cell::Cell::new(false), grows))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("length changed"));
        let offset = local_preamble_len();
        let announced = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        assert!(bytes.len() < offset + 4 + announced);
    }
}

#[test]
fn oversized_handshake_is_rejected_before_reading_its_body() {
    let mut bytes = Vec::new();
    FrameWriter::new(&mut bytes, false)
        .write_preamble()
        .unwrap();
    bytes.extend_from_slice(&((MAX_HANDSHAKE_FRAME + 1) as u32).to_le_bytes());
    let mut reader = FrameReader::new(bytes.as_slice());
    reader.set_limit(MAX_HANDSHAKE_FRAME);
    let error = reader.read_msg::<Request>().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("bad frame length"));
}

#[test]
fn compressed_handshake_cannot_expand_past_its_limit() {
    let payload = postcard::to_stdvec(&Response::Err("x".repeat(4096))).unwrap();
    let compressed = zstd::bulk::compress(&payload, 1).unwrap();
    let bytes = raw_frame(&compressed, 1);
    let mut reader = FrameReader::new(bytes.as_slice());
    reader.set_limit(1024);
    assert!(reader
        .read_msg::<Response>()
        .unwrap_err()
        .to_string()
        .contains("decompressed frame exceeds"));
}

#[test]
fn compressed_metadata_still_obeys_its_message_limit() {
    let payload = postcard::to_stdvec(&Response::Err("x".repeat(MAX_METADATA_FRAME))).unwrap();
    let compressed = zstd::bulk::compress(&payload, 1).unwrap();
    let bytes = raw_frame(&compressed, 1);
    let error = FrameReader::new(bytes.as_slice())
        .read_msg::<Response>()
        .unwrap_err();
    assert!(error.to_string().contains("message exceeds its size limit"));
}

#[test]
fn bounded_decoder_preserves_a_completion_request() {
    let request = postcard::to_stdvec(&Request::ListDir {
        directory: b"/data".to_vec(),
        confined_root: None,
        prefix: b"al".to_vec(),
        limit: 1000,
        symlink_policy: OperatorSymlinkPolicy::Refuse,
        detailed: false,
        follow_final_symlinks: true,
    })
    .unwrap();
    let decoded = crate::wire_budget::decode::<Request>(&request)
        .unwrap()
        .into_inner();
    assert_eq!(postcard::to_stdvec(&decoded).unwrap(), request);
}

#[test]
fn compression_is_per_frame_and_never_expands_the_wire_payload() {
    let data = vec![b'a'; 64 * 1024];
    let compressed = block_frame(data.clone(), true);
    assert_eq!(
        compressed[local_preamble_len() + 4],
        2,
        "compressible frame was not compressed"
    );

    let decoded = FrameReader::new(compressed.as_slice())
        .read_msg::<Response>()
        .unwrap();
    match decoded {
        Response::Block {
            off,
            hash,
            data: decoded,
        } => {
            assert_eq!((off, hash), (7, [11; 32]));
            assert_eq!(decoded, data);
        }
        other => panic!("unexpected response {other:?}"),
    }

    let disabled = block_frame(data, false);
    assert_eq!(
        disabled[local_preamble_len() + 4],
        0,
        "disabled compression changed the frame"
    );

    let mut random = vec![0u8; 64 * 1024];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for byte in &mut random {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }
    let incompressible = block_frame(random, true);
    assert_eq!(
        incompressible[local_preamble_len() + 4],
        0,
        "an expanded compressed representation was selected"
    );
}

#[test]
fn captured_old_format_handshake_is_rejected_before_postcard_decode() {
    // Captured pre-preamble frame for Request::Hello { identity: "v0.1.8",
    // compress: false, debug: false, token: [], role: Control }.
    const OLD_FORMAT_HELLO: &[u8] = &[
        0x0d, 0x00, 0x00, 0x00, // frame length
        0x00, // frame flags
        0x00, // Request::Hello
        0x06, b'v', b'0', b'.', b'1', b'.', b'8', // identity
        0x00, 0x00, // compress, debug
        0x00, // empty token
        0x00, // ConnectionRole::Control
    ];

    let error = FrameReader::new(OLD_FORMAT_HELLO)
        .read_msg::<Request>()
        .unwrap_err();
    let diagnostic = error.to_string();
    assert!(diagnostic.contains(WIRE_PREAMBLE_PROTOCOL_ERROR));
    assert!(diagnostic.contains("magic mismatch"));
    assert!(diagnostic.contains("may predate"));
}

#[test]
fn released_v040_preamble_keeps_its_build_identity_boundary() {
    // v0.4.0's fixed preamble: magic, big-endian identity length, identity.
    // Kept independent of the current encoder and current enum variants.
    const V040: &[u8] = b"SYQWIRE\0\0\x06v0.4.0";
    let result = FrameReader::new(V040).read_preamble();
    if crate::identity::build() == "v0.4.0" {
        result.unwrap();
    } else {
        let message = result.unwrap_err().to_string();
        assert!(message.contains("build identity mismatch"), "{message}");
        assert!(message.contains("remote v0.4.0"), "{message}");
    }
}

#[test]
fn released_preambles_reject_new_transfer_messages_before_decoding() {
    // Literal released preambles, independent of today's enum encodings.
    const V052: &[u8] = b"SYQWIRE\0\0\x06v0.5.2";
    const V071: &[u8] = b"SYQWIRE\0\0\x06v0.7.1";
    for (identity, preamble) in [("v0.5.2", V052), ("v0.7.1", V071)] {
        if crate::identity::build() != identity {
            let error = FrameReader::new(preamble)
                .read_msg::<Response>()
                .unwrap_err();
            assert!(
                error.to_string().contains("build identity mismatch"),
                "{error}"
            );
        }
    }
}

#[test]
fn every_malformed_build_identity_is_a_preamble_protocol_error() {
    let preamble = |length: u16, identity: &[u8]| {
        let mut input = Vec::new();
        input.extend_from_slice(WIRE_PREAMBLE_MAGIC);
        input.extend_from_slice(&length.to_be_bytes());
        input.extend_from_slice(identity);
        input
    };
    let cases = [
        (preamble(0, b""), "length 0 is invalid"),
        (
            preamble((MAX_BUILD_IDENTITY_BYTES + 1) as u16, b""),
            "length 513 is invalid",
        ),
        (preamble(4, b"ab"), "read remote syq build identity"),
        (preamble(1, &[0xff]), "not UTF-8"),
    ];

    for (input, expected) in cases {
        let error = FrameReader::new(input.as_slice())
            .read_msg::<Response>()
            .unwrap_err();
        let diagnostic = error.to_string();
        assert!(
            diagnostic.contains(WIRE_PREAMBLE_PROTOCOL_ERROR),
            "{diagnostic}"
        );
        assert!(diagnostic.contains(expected), "{diagnostic}");
    }
}

#[test]
fn build_identity_mismatch_is_reported_before_frame_decode() {
    let remote_identity = b"v0.0.0+different-build";
    let mut input = Vec::new();
    input.extend_from_slice(WIRE_PREAMBLE_MAGIC);
    input.extend_from_slice(&(remote_identity.len() as u16).to_be_bytes());
    input.extend_from_slice(remote_identity);
    input.extend_from_slice(b"not a postcard frame");

    let error = FrameReader::new(input.as_slice())
        .read_msg::<Response>()
        .unwrap_err();
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("build identity mismatch"));
    assert!(diagnostic.contains("remote v0.0.0+different-build"));
    assert!(diagnostic.contains(crate::identity::build()));
}

#[test]
fn registered_paths_reject_unsafe_wire_components() {
    let temporary = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(temporary.path()).unwrap())
        .unwrap();
    let root = ticket.root_id();
    assert_eq!(
        RegisteredPath::new(root, b"safe/non-utf8-\xff".to_vec())
            .unwrap()
            .relative,
        b"safe/non-utf8-\xff"
    );
    for relative in [
        b"/absolute".as_slice(),
        b"a//b",
        b".",
        b"a/../b",
        b"nul\0byte",
    ] {
        let invalid = RegisteredPath {
            root,
            relative: relative.to_vec(),
        };
        let encoded = postcard::to_allocvec(&invalid).unwrap();
        assert!(postcard::from_bytes::<RegisteredPath>(&encoded).is_err());
    }
}

#[test]
fn copy_local_fallback_has_a_structured_wire_response() {
    let mut frame = Vec::new();
    FrameWriter::new(&mut frame, false)
        .write_msg(&Response::CopyLocalUnsupported)
        .unwrap();
    assert!(matches!(
        FrameReader::new(frame.as_slice())
            .read_msg::<Response>()
            .unwrap(),
        Response::CopyLocalUnsupported
    ));
}

#[test]
fn frames_mix_lz4_zstd_and_raw_without_losing_boundaries() {
    let mut bytes = Vec::new();
    let inputs = [
        vec![b'a'; 128 << 10],
        vec![b'b'; 128 << 10],
        b"short".to_vec(),
        vec![b'c'; 128 << 10],
    ];
    {
        let mut writer = FrameWriter::new(&mut bytes, true);
        writer.write_msg(&block_message(inputs[0].clone())).unwrap();
        writer
            .compression
            .observe_write(4 << 20, std::time::Duration::from_secs(1));
        writer.write_msg(&block_message(inputs[1].clone())).unwrap();
        writer.write_msg(&block_message(inputs[2].clone())).unwrap();
        // The writer adds the real time of its large writes to this sample.
        // A stall of about 20 ms would bring 4 MiB below the LZ4 threshold;
        // 1 GiB keeps the sample fast unless a write stalls for seconds.
        writer
            .compression
            .observe_write(1 << 30, std::time::Duration::from_millis(1));
        writer.write_msg(&block_message(inputs[3].clone())).unwrap();
    }
    let mut reader = FrameReader::new(bytes.as_slice());
    for expected in inputs {
        let Response::Block { data, .. } = reader.read_msg().unwrap() else {
            panic!("expected block")
        };
        assert_eq!(data, expected);
    }
    let mut offset = local_preamble_len();
    let mut codecs = Vec::new();
    while offset < bytes.len() {
        let len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        codecs.push(bytes[offset + 4]);
        offset += 4 + len;
    }
    assert_eq!(codecs, vec![2, 1, 0, 2]);
}

#[test]
fn lz4_frames_enforce_handshake_and_message_limits_and_reject_corruption() {
    let payload = postcard::to_stdvec(&Response::Err("x".repeat(4096))).unwrap();
    let compressed = lz4::block::compress(&payload, None, true).unwrap();
    let bytes = raw_frame(&compressed, crate::compression::LZ4);
    let mut reader = FrameReader::new(bytes.as_slice());
    reader.set_limit(1024);
    assert!(reader
        .read_msg::<Response>()
        .unwrap_err()
        .to_string()
        .contains("decompressed frame exceeds"));

    let payload = postcard::to_stdvec(&Response::Err("x".repeat(MAX_METADATA_FRAME))).unwrap();
    let compressed = lz4::block::compress(&payload, None, true).unwrap();
    let bytes = raw_frame(&compressed, crate::compression::LZ4);
    assert!(FrameReader::new(bytes.as_slice())
        .read_msg::<Response>()
        .unwrap_err()
        .to_string()
        .contains("message exceeds its size limit"));

    for body in [
        vec![],
        vec![1, 2, 3],
        u32::MAX.to_le_bytes().to_vec(),
        compressed[..compressed.len() - 1].to_vec(),
    ] {
        let bytes = raw_frame(&body, crate::compression::LZ4);
        assert!(FrameReader::new(bytes.as_slice())
            .read_msg::<Response>()
            .is_err());
    }
    let bytes = raw_frame(&[0], 3);
    assert!(FrameReader::new(bytes.as_slice())
        .read_msg::<Response>()
        .unwrap_err()
        .to_string()
        .contains("unknown frame flags"));
}

#[test]
fn lz4_frames_cannot_declare_more_than_their_block_holds() {
    // The densest data LZ4 encodes still declares no more than its ratio.
    for len in [0, 1, 13, 64 << 10, 16 << 20] {
        let zeros = vec![0u8; len];
        let compressed =
            lz4::block::compress(&zeros, Some(lz4::block::CompressionMode::FAST(4)), true).unwrap();
        assert_eq!(
            crate::compression::decode_lz4(&compressed, MAX_FRAME)
                .unwrap()
                .len(),
            len
        );
    }
    // A one-byte block cannot declare 16 MiB; it is refused before the
    // decoded size is allocated.
    let mut body = (16u32 << 20).to_le_bytes().to_vec();
    body.push(0);
    let bytes = raw_frame(&body, crate::compression::LZ4);
    assert!(FrameReader::new(bytes.as_slice())
        .read_msg::<Response>()
        .unwrap_err()
        .to_string()
        .contains("declares more data than its block can hold"));
}

fn charge<R: Read>(reader: &mut FrameReader<R>) {
    reader.charge_expansion(crate::wire_budget::ExpansionCharge {
        budget: std::sync::Arc::new(crate::wire_budget::ExpansionBudget::with_limit(
            crate::wire_budget::EXPANSION_LIMIT,
        )),
        closed: Box::new(|| false),
    });
}

#[test]
fn charged_readers_hold_what_decompression_adds_with_each_message() {
    let data = vec![0u8; 4 << 20];
    let payload = postcard::to_stdvec(&block_message(data.clone())).unwrap();
    let lz4 = raw_frame(
        &lz4::block::compress(&payload, None, true).unwrap(),
        crate::compression::LZ4,
    );
    let zstd = raw_frame(
        &zstd::bulk::compress(&payload, 1).unwrap(),
        crate::compression::ZSTD,
    );
    for (bytes, body) in [(&lz4, lz4.len()), (&zstd, zstd.len())] {
        let body = body - local_preamble_len() - 5;
        let mut reader = FrameReader::new(bytes.as_slice());
        charge(&mut reader);
        let message = reader.read_budgeted::<Response>().unwrap();
        assert_eq!(message.hold.expansion_bytes(), Some(payload.len() - body));
        assert!(
            matches!(&message.value, Response::Block { data: received, .. } if *received == data)
        );
        // A reader that does not charge holds nothing beyond collections.
        let message = FrameReader::new(bytes.as_slice())
            .read_budgeted::<Response>()
            .unwrap();
        assert_eq!(message.hold.expansion_bytes(), None);
    }
    // Uncompressed frames add nothing to charge.
    let raw = block_frame(data, false);
    let mut reader = FrameReader::new(raw.as_slice());
    charge(&mut reader);
    let message = reader.read_budgeted::<Response>().unwrap();
    assert_eq!(message.hold.expansion_bytes(), None);
}

/// A body that is not one frame of a declared size is charged as much as
/// the limit allows while it decodes, then only what it decoded to.
#[test]
fn zstd_bodies_without_one_declared_size_keep_only_what_they_decode_to() {
    let payload = postcard::to_stdvec(&block_message(vec![0; 64 << 10])).unwrap();
    let middle = payload.len() / 2;
    let mut concatenated = zstd::bulk::compress(&payload[..middle], 1).unwrap();
    concatenated.extend(zstd::bulk::compress(&payload[middle..], 1).unwrap());
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    encoder.write_all(&payload).unwrap();
    let unknown = encoder.finish().unwrap();
    for body in [concatenated, unknown] {
        let bytes = raw_frame(&body, crate::compression::ZSTD);
        let mut reader = FrameReader::new(bytes.as_slice());
        charge(&mut reader);
        let message = reader.read_budgeted::<Response>().unwrap();
        assert_eq!(
            message.hold.expansion_bytes(),
            Some(payload.len() - body.len())
        );
        assert_eq!(postcard::to_stdvec(&message.value).unwrap(), payload);
    }
}

/// Old-format (v0.1–v0.7) zstd frames are not decoded. Their decoders size
/// a window from the frame, beyond the window limit the reader sets.
#[test]
fn legacy_zstd_frames_are_refused() {
    let payload = postcard::to_stdvec(&Response::Err("legacy".into())).unwrap();
    // A v0.7 frame: magic, a descriptor without a content size, a 128 MiB
    // window, one raw block holding the payload, and the end block.
    let mut body = 0xFD2F_B527u32.to_le_bytes().to_vec();
    body.push(0);
    body.push((27 - 10) << 3);
    let len = payload.len();
    body.extend([0x40 | (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    body.extend(&payload);
    body.extend([0xC0, 0, 0]);
    let bytes = raw_frame(&body, crate::compression::ZSTD);
    let result = FrameReader::new(bytes.as_slice()).read_msg::<Response>();
    assert!(result.is_err(), "a legacy zstd frame decoded: {result:?}");
}

#[test]
fn compressed_frames_preserve_transport_write_and_flush_failures() {
    struct Broken(bool);
    impl Write for Broken {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.0 {
                Ok(bytes.len())
            } else {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
    }
    for flush in [false, true] {
        let error = FrameWriter::with_preamble_written(Broken(flush), true)
            .write_msg(&block_message(vec![b'x'; 65536]))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
    }
}

#[test]
fn zstd_known_unknown_and_concatenated_sizes_preserve_decoding_and_limits() {
    let message = block_message(vec![b'z'; 128 << 10]);
    let payload = postcard::to_stdvec(&message).unwrap();
    let known = zstd::bulk::compress(&payload, 1).unwrap();
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    encoder.write_all(&payload).unwrap();
    let unknown = encoder.finish().unwrap();
    assert_eq!(
        zstd::zstd_safe::get_frame_content_size(&unknown).unwrap(),
        None
    );
    let middle = payload.len() / 2;
    let mut concatenated = zstd::bulk::compress(&payload[..middle], 1).unwrap();
    concatenated.extend(zstd::bulk::compress(&payload[middle..], 1).unwrap());
    for compressed in [known, unknown, concatenated] {
        let bytes = raw_frame(&compressed, crate::compression::ZSTD);
        let decoded: Response = FrameReader::new(bytes.as_slice()).read_msg().unwrap();
        assert_eq!(postcard::to_stdvec(&decoded).unwrap(), payload);
        let mut reader = FrameReader::new(bytes.as_slice());
        reader.set_limit(payload.len());
        assert!(reader
            .read_msg::<Response>()
            .unwrap_err()
            .to_string()
            .contains("decompressed frame exceeds limit"));
        let bytes = raw_frame(
            &compressed[..compressed.len() - 1],
            crate::compression::ZSTD,
        );
        assert!(FrameReader::new(bytes.as_slice())
            .read_msg::<Response>()
            .is_err());
    }
}

#[test]
fn released_v071_preamble_rejects_copy_progress_before_decoding() {
    // Literal released preamble, not regenerated with today's encoder. The
    // exact build boundary precedes any new CopyLocalProgress response.
    const V071: &[u8] = b"SYQWIRE\0\0\x06v0.7.1";
    if crate::identity::build() != "v0.7.1" {
        let error = FrameReader::new(V071).read_msg::<Response>().unwrap_err();
        assert!(
            error.to_string().contains("build identity mismatch"),
            "{error}"
        );
    }
}

/// An enrolled receiver reads its admission frame before the preamble: the
/// writer sends it once, ahead of the first frame, and never again.
#[test]
fn an_admission_goes_once_before_the_preamble() {
    let mut bytes = Vec::new();
    let mut writer = FrameWriter::with_admission(&mut bytes, false, b"ADMISSION".to_vec());
    writer.write_msg(&block_message(vec![1])).unwrap();
    writer.write_msg(&block_message(vec![2])).unwrap();
    drop(writer);
    let plain = [block_frame(vec![1], false), {
        let mut second = block_frame(vec![2], false);
        second.drain(..local_preamble_len());
        second
    }]
    .concat();
    assert_eq!(bytes, [b"ADMISSION".as_slice(), &plain].concat());
    let mut plain_writer = Vec::new();
    FrameWriter::new(&mut plain_writer, false)
        .write_preamble()
        .unwrap();
    assert!(plain_writer.starts_with(WIRE_PREAMBLE_MAGIC));
}

#[test]
fn removal_results_go_in_messages_that_hold_them() {
    let half = MAX_METADATA_FRAME / 2;
    let messages =
        |sizes: Vec<usize>| -> Vec<Vec<usize>> { native_remove_messages(sizes, |size| *size) };
    // An empty batch is still sent: it shows the receiver is alive.
    assert_eq!(messages(Vec::new()), [Vec::<usize>::new()]);
    assert_eq!(messages(vec![1, 2, 3]), [vec![1, 2, 3]]);
    // A message ends before the item that would pass half a frame.
    assert_eq!(
        messages(vec![half / 2, half / 2, 1, half]),
        [vec![half / 2, half / 2], vec![1], vec![half]]
    );
    // An item larger than that goes alone.
    assert_eq!(
        messages(vec![1, half + 1, 2]),
        [vec![1], vec![half + 1], vec![2]]
    );
}

#[test]
fn small_file_groups_end_where_their_failures_could_overfill_a_reply() {
    // Where each group of `paths` ends: by `SmallFileReplies`, and by adding
    // each path's exact budget.
    let cuts = |paths: &[Vec<u8>]| {
        let mut replies = SmallFileReplies::default();
        let (mut start, mut cuts) = (0, Vec::new());
        for (i, path) in paths.iter().enumerate() {
            if i > start
                && !replies.fits(
                    path.len(),
                    || {
                        paths[start..i]
                            .iter()
                            .map(|p| failed_small_file_hint(p))
                            .sum()
                    },
                    || failed_small_file_hint(path),
                )
            {
                cuts.push(i);
                start = i;
                replies.start();
            }
            replies.add(path.len(), || failed_small_file_hint(path));
        }
        cuts
    };
    let exact_cuts = |paths: &[Vec<u8>]| {
        let (mut start, mut bytes, mut cuts) = (0, 0usize, Vec::new());
        for (i, path) in paths.iter().enumerate() {
            let hint = failed_small_file_hint(path);
            if i > start && bytes + hint > METADATA_REPLY_BYTES {
                cuts.push(i);
                (start, bytes) = (i, 0);
            }
            bytes += hint;
        }
        cuts
    };
    let path = |len: usize, byte: u8| vec![byte; len];
    // Ordinary paths: 2,048 go together up to 544 displayed bytes each.
    assert!(cuts(&vec![path(544, b'a'); 2048]).is_empty());
    let longer = vec![path(545, b'a'); 2048];
    assert_eq!(cuts(&longer), [2045]);
    assert_eq!(cuts(&longer), exact_cuts(&longer));
    // Paths that are not UTF-8 show three bytes for each.
    assert!(cuts(&vec![path(181, 0xff); 2048]).is_empty());
    let longer = vec![path(182, 0xff); 2048];
    assert!(!cuts(&longer).is_empty());
    assert_eq!(cuts(&longer), exact_cuts(&longer));
    // Mixed lengths and encodings cut where exact budgets would.
    let mixed: Vec<Vec<u8>> = (0..6000)
        .map(|index| {
            let len = 20 + (index * 7919) % 4000;
            path(len, if index % 3 == 0 { 0xff } else { b'a' })
        })
        .collect();
    assert_eq!(cuts(&mixed), exact_cuts(&mixed));
    assert!(!cuts(&mixed).is_empty());
}

#[test]
fn comparison_scan_and_file_hash_share_a_connection() {
    let mut writer = FrameWriter::new(Vec::new(), false);
    writer
        .write_msg(&Request::Scan {
            root: b"tree".to_vec(),
            source: None,
            follow_root: false,
            ignore: vec!["*.tmp".into()],
            report_ignored: true,
        })
        .unwrap();
    writer
        .write_msg(&Request::FileHash {
            path: b"tree/file".to_vec(),
            source: None,
        })
        .unwrap();

    let wire = writer.into_inner().unwrap();
    let mut reader = FrameReader::new(wire.as_slice());
    assert!(matches!(
        reader.read_msg::<Request>().unwrap(),
        Request::Scan { root, source: None, follow_root: false, ignore, report_ignored: true }
            if root == b"tree" && ignore == ["*.tmp"]
    ));
    assert!(matches!(
        reader.read_msg::<Request>().unwrap(),
        Request::FileHash { path, source: None } if path == b"tree/file"
    ));
}

#[test]
fn extents_grow_to_whole_units_and_leave_whole_gaps() {
    const UNIT: usize = MIN_HASH_BLOCK_BYTES as usize;
    let extent = |off: usize, byte: u8, len: usize| SparseExtent {
        off: off as u32,
        data: vec![byte; len],
    };
    let units = |len: usize, extents: &[SparseExtent]| {
        let grown = whole_unit_extents(len as u64, extents);
        validate_sparse_extents(len as u32, &grown).unwrap();
        let flat = |extents: &[SparseExtent]| {
            let mut bytes = vec![0; len];
            for extent in extents {
                let start = extent.off as usize;
                bytes[start..start + extent.data.len()].copy_from_slice(&extent.data);
            }
            bytes
        };
        assert!(flat(&grown) == flat(extents));
        grown
            .iter()
            .map(|extent| (extent.off as usize, extent.off as usize + extent.data.len()))
            .collect::<Vec<_>>()
    };
    // Extents that share a unit are written with it once. The unit that the
    // range ends in is always written.
    let len = 6 * UNIT + 100;
    let given = [
        extent(1, 1, 10),
        extent(12, 2, 4000),
        extent(UNIT - 1, 3, 2),
        extent(3 * UNIT, 4, UNIT),
    ];
    assert_eq!(
        units(len, &given),
        [(0, 2 * UNIT), (3 * UNIT, 4 * UNIT), (6 * UNIT, len)]
    );
    assert_eq!(
        units(len, &[extent(5 * UNIT, 5, UNIT + 50)]),
        [(5 * UNIT, len)]
    );
    assert_eq!(units(6 * UNIT, &given[3..]), [(3 * UNIT, 4 * UNIT)]);
    assert_eq!(units(6 * UNIT, &[]), []);
    assert_eq!(units(100, &[]), [(0, 100)]);
}
