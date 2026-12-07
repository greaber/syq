use super::*;
use crate::proto::{
    is_preamble_error, FrameReader, FrameWriter, Response, WIRE_PREAMBLE_PROTOCOL_ERROR,
};
use std::os::unix::net::UnixStream;

fn hello(
    min_version: u16,
    max_version: u16,
    offered: Capabilities,
    required: Capabilities,
) -> Hello {
    Hello {
        min_version,
        max_version,
        offered,
        required,
        limits: if offered.contains(Capabilities::MULTIPLEX) {
            StreamLimits::DEFAULT
        } else {
            StreamLimits::NONE
        },
        identity: crate::identity::build().to_owned(),
    }
}

/// Both sides' handshakes at once over a socket pair, as two processes run
/// them, with what each side wrote.
fn handshake_pair(a: &Hello, b: &Hello) -> [(io::Result<Negotiated>, Vec<u8>); 2] {
    let (left, right) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        let run = |stream: UnixStream, local: &Hello| {
            let mut written = Vec::new();
            let mut reader = stream.try_clone().unwrap();
            let result = handshake(&mut reader, &mut Tee(stream, &mut written), local);
            (result, written)
        };
        let right_side = scope.spawn(move || run(right, b));
        let left_side = run(left, a);
        [left_side, right_side.join().unwrap()]
    })
}

struct Tee<'a>(UnixStream, &'a mut Vec<u8>);

impl Write for Tee<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.0.write(bytes)?;
        self.1.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn v1_preamble() -> Vec<u8> {
    let mut preamble = Vec::new();
    FrameWriter::new(&mut preamble, false)
        .write_preamble()
        .unwrap();
    preamble
}

#[test]
fn a_side_that_does_not_opt_in_sends_the_unchanged_protocol_1_preamble() {
    let encoded = Hello::local(PROTOCOL_V1).encode().unwrap();
    assert_eq!(encoded, v1_preamble());
    let identity = crate::identity::build().as_bytes();
    let mut literal = b"SYQWIRE\0".to_vec();
    literal.extend_from_slice(&(identity.len() as u16).to_be_bytes());
    literal.extend_from_slice(identity);
    assert_eq!(encoded, literal);
    // And the protocol 1 reader takes it as its own build.
    let mut stream = encoded.clone();
    let mut frame = Vec::new();
    FrameWriter::with_preamble_written(&mut frame, false)
        .write_msg(&Response::Ok)
        .unwrap();
    stream.extend_from_slice(&frame);
    assert!(matches!(
        FrameReader::new(stream.as_slice())
            .read_msg::<Response>()
            .unwrap(),
        Response::Ok
    ));
}

#[test]
fn released_protocol_1_preambles_keep_their_build_identity_gate() {
    // v0.11.0's preamble as it wrote it: magic, big-endian length, identity.
    const V0110: &[u8] = b"SYQWIRE\0\0\x07v0.11.0";
    let peer = Hello::read_from(&mut &V0110[..]).unwrap();
    assert_eq!(peer, Hello::v1("v0.11.0".into()));
    if crate::identity::build() != "v0.11.0" {
        let error = peer.check_identity().unwrap_err();
        assert!(is_preamble_error(&error), "{error}");
        let message = error.to_string();
        assert!(
            message.starts_with(WIRE_PREAMBLE_PROTOCOL_ERROR),
            "{message}"
        );
        assert!(
            message.contains("build identity mismatch (remote v0.11.0, local"),
            "{message}"
        );
    }
    // The protocol 1 reader's malformed-preamble diagnostics carry over.
    let preamble = |length: u16, identity: &[u8]| {
        let mut input = b"SYQWIRE\0".to_vec();
        input.extend_from_slice(&length.to_be_bytes());
        input.extend_from_slice(identity);
        input
    };
    for (input, expected) in [
        (preamble(0, b""), "length 0 is invalid"),
        (preamble(513, b""), "length 513 is invalid"),
        (preamble(4, b"ab"), "read remote syq build identity"),
        (preamble(1, &[0xff]), "not UTF-8"),
        (b"SYQWIR".to_vec(), "read hello from remote syq"),
        (b"NOTSYQ\0\0\0\x01x".to_vec(), "magic mismatch"),
    ] {
        let error = Hello::read_from(&mut input.as_slice()).unwrap_err();
        assert!(is_preamble_error(&error), "{error}");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn a_released_reader_refuses_a_protocol_2_hello_as_another_build() {
    // `FrameReader::read_preamble` is unchanged since v0.11.0.
    let hello = Hello::local(PROTOCOL_V2).encode().unwrap();
    let error = FrameReader::new(hello.as_slice())
        .read_msg::<Response>()
        .unwrap_err();
    assert!(is_preamble_error(&error), "{error}");
    assert!(error.to_string().contains("magic mismatch"), "{error}");
}

#[test]
fn two_opted_in_sides_negotiate_multiplexing() {
    let local = Hello::local(PROTOCOL_V2);
    let [(left, left_wrote), (right, right_wrote)] = handshake_pair(&local, &local);
    let (left, right) = (left.unwrap(), right.unwrap());
    let expected = Negotiated {
        version: PROTOCOL_V2,
        capabilities: Capabilities::MULTIPLEX,
        streams: Some(Streams {
            local: StreamLimits::DEFAULT,
            peer: StreamLimits::DEFAULT,
        }),
    };
    assert_eq!(left, expected);
    assert_eq!(right, expected);
    assert_eq!(left_wrote, local.encode().unwrap());
    assert_eq!(right_wrote, left_wrote);
    assert!(right_wrote.starts_with(b"SYQWIRE\x02"));
}

#[test]
fn an_opted_in_side_falls_back_to_protocol_1_with_a_side_that_did_not_opt_in() {
    let [(opted_in, _), (default, default_wrote)] =
        handshake_pair(&Hello::local(PROTOCOL_V2), &Hello::local(PROTOCOL_V1));
    let expected = Negotiated {
        version: PROTOCOL_V1,
        capabilities: Capabilities::NONE,
        streams: None,
    };
    assert_eq!(opted_in.unwrap(), expected);
    assert_eq!(default.unwrap(), expected);
    // The side that did not opt in wrote exactly what syq writes today.
    assert_eq!(default_wrote, v1_preamble());
}

#[test]
fn disjoint_versions_fail_on_both_sides_and_say_which_side_to_upgrade() {
    let ours = Hello::local(PROTOCOL_V2);
    let future = hello(3, 3, Capabilities::MULTIPLEX, Capabilities::NONE);
    let [(ours_result, _), (future_result, _)] = handshake_pair(&ours, &future);
    for (error, expected) in [
        (
            ours_result.unwrap_err(),
            "requires wire protocol 3 or later, but this syq supports protocols 1..=2; upgrade this syq",
        ),
        (
            future_result.unwrap_err(),
            "supports wire protocols 1..=2, but this syq requires protocol 3 or later; upgrade the remote syq",
        ),
    ] {
        // Not a preamble error: installing the same build cannot help.
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(!is_preamble_error(&error), "{error}");
        assert!(
            error.get_ref().unwrap().is::<NegotiationError>(),
            "{error}"
        );
        assert!(error.to_string().contains(expected), "{error}");
    }
    // A side that requires protocol 2 refuses a protocol 1 peer.
    let strict = hello(2, 2, Capabilities::MULTIPLEX, Capabilities::NONE);
    assert_eq!(
        negotiate(&strict, &Hello::v1(strict.identity.clone())),
        Err(NegotiationError::Disjoint {
            local: (2, 2),
            peer: (1, 1)
        })
    );
}

#[test]
fn a_missing_required_capability_fails_closed_on_both_sides() {
    let both = Capabilities::MULTIPLEX | Capabilities::SPARSE_EXTENTS;
    let requiring = hello(1, 2, both, both);
    let plain = hello(1, 2, Capabilities::MULTIPLEX, Capabilities::NONE);
    assert_eq!(
        negotiate(&requiring, &plain),
        Err(NegotiationError::PeerLacks {
            version: 2,
            missing: Capabilities::SPARSE_EXTENTS
        })
    );
    let error = negotiate(&plain, &requiring).unwrap_err();
    assert_eq!(
        error,
        NegotiationError::LocalLacks {
            version: 2,
            missing: Capabilities::SPARSE_EXTENTS
        }
    );
    assert!(error.to_string().contains("(sparse-extents)"), "{error}");
    // Protocol 1 has no capabilities, so a peer that falls back to it
    // lacks every required one.
    let required = hello(1, 2, Capabilities::MULTIPLEX, Capabilities::MULTIPLEX);
    let error = negotiate(&required, &Hello::v1(required.identity.clone())).unwrap_err();
    assert_eq!(
        error,
        NegotiationError::PeerLacks {
            version: 1,
            missing: Capabilities::MULTIPLEX
        }
    );
    assert!(
        error.to_string().contains("(multiplex) at protocol 1"),
        "{error}"
    );
    // Both sides of a real handshake refuse.
    let [(left, _), (right, _)] = handshake_pair(&requiring, &plain);
    assert!(left.unwrap_err().to_string().contains("does not offer"));
    assert!(right
        .unwrap_err()
        .to_string()
        .contains("requires wire capabilities"));
}

#[test]
fn unknown_capabilities_are_ignored_when_optional_and_refused_when_required() {
    let future_bit = Capabilities::from_bits(1 << 40);
    let ours = Hello::local(PROTOCOL_V2);
    let optional = hello(
        1,
        2,
        Capabilities::MULTIPLEX | future_bit,
        Capabilities::NONE,
    );
    let negotiated = negotiate(&ours, &optional).unwrap();
    assert_eq!(negotiated.capabilities, Capabilities::MULTIPLEX);
    let required = hello(1, 2, Capabilities::MULTIPLEX | future_bit, future_bit);
    let error = negotiate(&ours, &required).unwrap_err();
    assert_eq!(
        error,
        NegotiationError::LocalLacks {
            version: 2,
            missing: future_bit
        }
    );
    assert!(
        error.to_string().contains("unknown 0x10000000000"),
        "{error}"
    );
    // Unknown bits survive the wire, to be named.
    let encoded = required.encode().unwrap();
    assert_eq!(Hello::read_from(&mut encoded.as_slice()).unwrap(), required);
}

fn v2_bytes(body: &[u8]) -> Vec<u8> {
    let mut bytes = b"SYQWIRE\x02".to_vec();
    bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn body(
    min: u16,
    max: u16,
    offered: u64,
    required: u64,
    limits: (u16, u32),
    identity: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&min.to_le_bytes());
    body.extend_from_slice(&max.to_le_bytes());
    body.extend_from_slice(&offered.to_le_bytes());
    body.extend_from_slice(&required.to_le_bytes());
    body.extend_from_slice(&limits.0.to_le_bytes());
    body.extend_from_slice(&limits.1.to_le_bytes());
    body.extend_from_slice(&(identity.len() as u16).to_le_bytes());
    body.extend_from_slice(identity);
    body
}

#[test]
fn malformed_hellos_are_preamble_errors() {
    let id = b"v0.0.0-test";
    let good = body(1, 2, 1, 0, (4, 4096), id);
    let mut trailing = good.clone();
    trailing.push(0);
    let mut short_identity = good.clone();
    short_identity.truncate(good.len() - 1);
    let mut huge = b"SYQWIRE\x02".to_vec();
    huge.extend_from_slice(&u16::MAX.to_be_bytes());
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (v2_bytes(&trailing), "has 1 trailing bytes"),
        (v2_bytes(&short_identity), "is truncated"),
        (v2_bytes(&good[..BODY_FIXED_LEN]), "length 28 is invalid"),
        (huge, "length 65535 is invalid"),
        (v2_bytes(&good)[..20].to_vec(), "read remote syq hello"),
        (
            v2_bytes(&body(0, 2, 1, 0, (4, 4096), id)),
            "version range 0..=2",
        ),
        (
            v2_bytes(&body(2, 1, 0, 0, (0, 0), id)),
            "version range 2..=1",
        ),
        (
            v2_bytes(&body(1, 2, 1, 2, (4, 4096), id)),
            "requires capabilities it does not offer (sparse-extents)",
        ),
        (
            v2_bytes(&body(1, 1, 1, 0, (4, 4096), id)),
            "without protocol 2",
        ),
        (
            v2_bytes(&body(1, 2, 1, 0, (0, 4096), id)),
            "without room for a stream",
        ),
        (
            v2_bytes(&body(1, 2, 1, 0, (4, 0), id)),
            "without room for a stream",
        ),
        (
            v2_bytes(&[body(1, 3, 0, 0, (0, 0), b""), b"x".to_vec()].concat()),
            "identity length 0",
        ),
        (
            v2_bytes(&body(1, 2, 0, 0, (0, 0), &[b'v'; 513])),
            "identity length 513",
        ),
        (v2_bytes(&body(1, 2, 0, 0, (0, 0), &[0xff])), "not UTF-8"),
    ];
    for (input, expected) in cases {
        let error = Hello::read_from(&mut input.as_slice()).unwrap_err();
        assert!(is_preamble_error(&error), "{expected}: {error}");
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    }
    // Without multiplexing, the limits are not looked at.
    Hello::read_from(&mut v2_bytes(&body(1, 2, 0, 0, (0, 0), id)).as_slice()).unwrap();
}

#[test]
fn a_newer_peer_may_extend_its_hello() {
    let mut extended = body(
        1,
        3,
        1 | (1 << 9),
        0,
        (8, 1 << 16),
        crate::identity::build().as_bytes(),
    );
    extended.extend_from_slice(b"protocol 3 settings");
    let peer = Hello::read_from(&mut v2_bytes(&extended).as_slice()).unwrap();
    assert_eq!(peer.max_version, 3);
    peer.check_identity().unwrap();
    let negotiated = negotiate(&Hello::local(PROTOCOL_V2), &peer).unwrap();
    assert_eq!(negotiated.version, PROTOCOL_V2);
    assert_eq!(negotiated.capabilities, Capabilities::MULTIPLEX);
    assert_eq!(
        negotiated.streams.unwrap().peer,
        StreamLimits {
            max_streams: 8,
            stream_window: 1 << 16
        }
    );
}

#[test]
fn golden_protocol_2_hello_fixture() {
    // Written by hand from the layout in the module documentation, not by
    // this encoder. Do not regenerate it with the encoder.
    let fixture = include_bytes!("../../../tests/fixtures/protocol/wire-v2-hello.bin");
    let expected = Hello {
        min_version: 1,
        max_version: 2,
        offered: Capabilities::MULTIPLEX | Capabilities::STRICT_TRAILING_BYTES,
        required: Capabilities::MULTIPLEX,
        limits: StreamLimits {
            max_streams: 64,
            stream_window: 1 << 20,
        },
        identity: "v0.0.0-fixture".into(),
    };
    assert_eq!(Hello::read_from(&mut &fixture[..]).unwrap(), expected);
    assert_eq!(expected.encode().unwrap(), fixture);
    assert_eq!(&fixture[..10], b"SYQWIRE\x02\x00\x2a");
}

#[test]
fn capabilities_name_known_and_unknown_bits() {
    assert_eq!(Capabilities::NONE.to_string(), "none");
    assert_eq!(
        (Capabilities::KNOWN | Capabilities::from_bits(1 << 63)).to_string(),
        "multiplex, sparse-extents, adaptive-compress, direct-raw-frames, content-delta, strict-trailing-bytes, unknown 0x8000000000000000"
    );
    for capability in [
        Capabilities::ADAPTIVE_COMPRESS,
        Capabilities::DIRECT_RAW_FRAMES,
        Capabilities::CONTENT_DELTA,
    ] {
        assert!(Capabilities::KNOWN.contains(capability));
        assert!(!Hello::local(PROTOCOL_V2).offered.contains(capability));
    }
}

#[test]
fn stream_limits_fit_the_connection_memory_limit() {
    StreamLimits::DEFAULT.validate().unwrap();
    assert_eq!(StreamLimits::DEFAULT.buffered_bytes(), 64 << 20);
    for limits in [
        StreamLimits::NONE,
        StreamLimits {
            max_streams: 1,
            stream_window: 0,
        },
        StreamLimits {
            max_streams: u16::MAX,
            stream_window: 1 << 20,
        },
    ] {
        assert_eq!(
            limits.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// Seeded hellos: round trips, mutations that never panic, and both sides
/// agreeing on every outcome.
#[test]
fn seeded_hello_corpus_round_trips_and_negotiates_symmetrically() {
    use crate::dst::SplitMix64;
    let identity = crate::identity::build().to_owned();
    for seed in [0, 1, 42, 0xdead_beef, u64::MAX] {
        let mut rng = SplitMix64(seed);
        let random_hello = |rng: &mut SplitMix64| {
            let min_version = 1 + rng.below(3) as u16;
            let max_version = min_version + rng.below(3) as u16;
            let mut offered = Capabilities::from_bits((rng.next() & 0x3f) | (rng.below(2) << 50));
            if max_version < PROTOCOL_V2 {
                offered = Capabilities::NONE;
            }
            let required = Capabilities::from_bits(offered.bits() & rng.next() & rng.next());
            Hello {
                min_version,
                max_version,
                offered,
                required,
                limits: StreamLimits {
                    max_streams: 1 + rng.below(128) as u16,
                    stream_window: 1 + rng.below(1 << 24) as u32,
                },
                identity: identity.clone(),
            }
        };
        for _ in 0..500 {
            let a = random_hello(&mut rng);
            let b = random_hello(&mut rng);
            for side in [&a, &b] {
                let encoded = side.encode().unwrap();
                let decoded = Hello::read_from(&mut encoded.as_slice()).unwrap();
                if side.max_version == PROTOCOL_V1 {
                    assert_eq!(decoded, Hello::v1(identity.clone()));
                } else {
                    assert_eq!(&decoded, side);
                }
            }
            match (negotiate(&a, &b), negotiate(&b, &a)) {
                (Ok(ab), Ok(ba)) => {
                    assert_eq!(ab.version, ba.version);
                    assert_eq!(ab.capabilities, ba.capabilities);
                    assert!(ab.version >= a.min_version.max(b.min_version));
                    assert!(a.offered.contains(ab.capabilities));
                    assert!(ab.capabilities.contains(a.required | b.required));
                    assert_eq!(
                        ab.streams.map(|s| (s.local, s.peer)),
                        ba.streams.map(|s| (s.peer, s.local))
                    );
                }
                (Err(ab), Err(ba)) => {
                    assert_eq!(
                        matches!(ab, NegotiationError::Disjoint { .. }),
                        matches!(ba, NegotiationError::Disjoint { .. })
                    );
                }
                (ab, ba) => panic!("seed {seed}: {a:?} and {b:?} disagree: {ab:?} vs {ba:?}"),
            }
            // Corrupt a hello: decoding fails cleanly or yields a valid one.
            let mut mutated = a.encode().unwrap();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(mutated.len() as u64) as usize;
                mutated[at] = rng.next() as u8;
            }
            mutated.truncate(mutated.len() - rng.below(3) as usize);
            if let Ok(decoded) = Hello::read_from(&mut mutated.as_slice()) {
                decoded.validate().unwrap();
            }
        }
    }
}
