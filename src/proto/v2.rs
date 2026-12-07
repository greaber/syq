//! Wire protocol 2 prototype: version and capability negotiation.
//!
//! No connection uses this yet. Every connection still speaks protocol 1:
//! the exact-build preamble (`FrameWriter::write_preamble`), then replies in
//! request order. The module is compiled only for tests, so that the design
//! can be reviewed and exercised without changing what syq sends.
//!
//! A side that implements protocol 2 begins each direction with a hello in
//! place of the protocol 1 preamble:
//!
//! ```text
//! magic           8 bytes  "SYQWIRE\x02"   (protocol 1: "SYQWIRE\0")
//! body length     u16 BE                    (protocol 1: identity length)
//! body:
//!   min version     u16 LE
//!   max version     u16 LE
//!   offered         u64 LE   capability bits
//!   required        u64 LE   capability bits, a subset of offered
//!   max streams     u16 LE   requests this side accepts at once
//!   stream window   u32 LE   bytes this side buffers for one stream
//!   identity length u16 LE
//!   identity        UTF-8 build identity
//!   extensions      only from a peer whose max version exceeds ours
//! ```
//!
//! The ten-byte prefix has the protocol 1 preamble's layout, so a reader
//! takes either: a protocol 1 preamble is a hello offering protocol 1 alone
//! and no capabilities. A hello offering protocol 1 alone is written as that
//! preamble, byte for byte, so a side that does not opt in sends what it
//! sends today. A released reader sees the other magic and refuses it as it
//! refuses any peer that is not its own build.
//!
//! Both sides send their hello without waiting, as they send preambles
//! today, and each computes the same result from the two hellos, so
//! negotiating adds no round trip. Protocol 2 still requires the peer to be
//! the exact same build, as protocol 1 does.

use super::{
    preamble_error, MAX_BUILD_IDENTITY_BYTES, WIRE_PREAMBLE_FIXED_LEN, WIRE_PREAMBLE_MAGIC,
};
use std::fmt;
use std::io::{self, Read, Write};

/// Exact build identity, then replies in request order.
pub(crate) const PROTOCOL_V1: u16 = 1;
/// Negotiated capabilities; with `MULTIPLEX`, request IDs (`conn::mux`).
pub(crate) const PROTOCOL_V2: u16 = 2;
/// The highest protocol this build implements.
pub(crate) const MAX_SUPPORTED: u16 = PROTOCOL_V2;

const V2_MAGIC: &[u8; 8] = b"SYQWIRE\x02";
/// Body fields before the identity.
const BODY_FIXED_LEN: usize = 2 + 2 + 8 + 8 + 2 + 4 + 2;
/// Largest body: the fixed fields, an identity, and room for a newer
/// peer's extensions.
const MAX_BODY_LEN: usize = 1024;

/// A set of capability bits. Bits this build does not know are kept, so
/// that they can be named in errors, and never match an offer of ours.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct Capabilities(u64);

impl Capabilities {
    pub(crate) const NONE: Self = Self(0);
    /// Request IDs, replies out of order, cancellation and per-request flow
    /// control (`conn::mux`).
    pub(crate) const MULTIPLEX: Self = Self(1 << 0);
    // The rest are reserved for features this prototype does not implement:
    // this build never offers them.
    pub(crate) const SPARSE_EXTENTS: Self = Self(1 << 1);
    pub(crate) const ADAPTIVE_COMPRESS: Self = Self(1 << 2);
    pub(crate) const DIRECT_RAW_FRAMES: Self = Self(1 << 3);
    pub(crate) const CONTENT_DELTA: Self = Self(1 << 4);
    pub(crate) const STRICT_TRAILING_BYTES: Self = Self(1 << 5);

    const NAMED: [(Self, &'static str); 6] = [
        (Self::MULTIPLEX, "multiplex"),
        (Self::SPARSE_EXTENTS, "sparse-extents"),
        (Self::ADAPTIVE_COMPRESS, "adaptive-compress"),
        (Self::DIRECT_RAW_FRAMES, "direct-raw-frames"),
        (Self::CONTENT_DELTA, "content-delta"),
        (Self::STRICT_TRAILING_BYTES, "strict-trailing-bytes"),
    ];

    /// The capabilities this build knows by name.
    pub(crate) const KNOWN: Self = Self(0b11_1111);

    pub(crate) const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub(crate) const fn bits(self) -> u64 {
        self.0
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl std::ops::BitOr for Capabilities {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl std::ops::BitAnd for Capabilities {
    type Output = Self;
    fn bitand(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl fmt::Display for Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        let mut names = Self::NAMED
            .iter()
            .filter(|(capability, _)| self.contains(*capability))
            .map(|(_, name)| (*name).to_owned())
            .collect::<Vec<_>>();
        let unknown = self.difference(Self::KNOWN);
        if !unknown.is_empty() {
            names.push(format!("unknown {:#x}", unknown.0));
        }
        f.write_str(&names.join(", "))
    }
}

impl fmt::Debug for Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Capabilities({self})")
    }
}

/// What one side accepts on a multiplexed connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamLimits {
    /// Requests this side accepts at once.
    pub(crate) max_streams: u16,
    /// Bytes this side buffers for one stream: as a client, the reply data
    /// a server may send before the client grants more; as a server, the
    /// largest request.
    pub(crate) stream_window: u32,
}

impl StreamLimits {
    /// What a side that does not multiplex advertises.
    pub(crate) const NONE: Self = Self {
        max_streams: 0,
        stream_window: 0,
    };

    /// What this build would accept: at most 64 MiB of buffered replies.
    pub(crate) const DEFAULT: Self = Self {
        max_streams: 64,
        stream_window: 1 << 20,
    };

    /// The most reply data a client with these limits buffers at once.
    pub(crate) fn buffered_bytes(self) -> usize {
        usize::from(self.max_streams) * self.stream_window as usize
    }

    /// Whether this side may adopt these limits: at least one stream with
    /// room for data, and every stream's window filled at once within the
    /// memory a connection may hold in decoded messages
    /// (`wire_budget::MEMORY_LIMIT`).
    pub(crate) fn validate(self) -> io::Result<()> {
        if self.max_streams == 0 || self.stream_window == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a multiplexed connection needs at least one stream and a nonzero window",
            ));
        }
        if self.buffered_bytes() > crate::wire_budget::MEMORY_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} streams of {} bytes exceed the {} byte connection memory limit",
                    self.max_streams,
                    self.stream_window,
                    crate::wire_budget::MEMORY_LIMIT
                ),
            ));
        }
        Ok(())
    }
}

/// What one side offers: its first message in each direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hello {
    pub(crate) min_version: u16,
    pub(crate) max_version: u16,
    pub(crate) offered: Capabilities,
    /// Capabilities without which this side refuses the connection.
    pub(crate) required: Capabilities,
    /// Meaningful when `MULTIPLEX` is offered.
    pub(crate) limits: StreamLimits,
    pub(crate) identity: String,
}

impl Hello {
    /// This build's hello. Protocol 1 alone unless `max_version` opts into
    /// protocol 2, which offers `MULTIPLEX` with the default limits.
    pub(crate) fn local(max_version: u16) -> Self {
        let multiplex = max_version >= PROTOCOL_V2;
        Self {
            min_version: PROTOCOL_V1,
            max_version: max_version.min(MAX_SUPPORTED),
            offered: if multiplex {
                Capabilities::MULTIPLEX
            } else {
                Capabilities::NONE
            },
            required: Capabilities::NONE,
            limits: if multiplex {
                StreamLimits::DEFAULT
            } else {
                StreamLimits::NONE
            },
            identity: crate::identity::build().to_owned(),
        }
    }

    /// What a protocol 1 preamble offers.
    pub(crate) fn v1(identity: String) -> Self {
        Self {
            min_version: PROTOCOL_V1,
            max_version: PROTOCOL_V1,
            offered: Capabilities::NONE,
            required: Capabilities::NONE,
            limits: StreamLimits::NONE,
            identity,
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.min_version < PROTOCOL_V1 || self.min_version > self.max_version {
            return Err(format!(
                "version range {}..={} is invalid",
                self.min_version, self.max_version
            ));
        }
        if !self.offered.contains(self.required) {
            return Err(format!(
                "requires capabilities it does not offer ({})",
                self.required.difference(self.offered)
            ));
        }
        if self.max_version < PROTOCOL_V2 && !self.offered.is_empty() {
            return Err(format!(
                "offers capabilities ({}) without protocol 2",
                self.offered
            ));
        }
        if self.offered.contains(Capabilities::MULTIPLEX)
            && (self.limits.max_streams == 0 || self.limits.stream_window == 0)
        {
            return Err("offers multiplexing without room for a stream".into());
        }
        if self.identity.is_empty() || self.identity.len() > MAX_BUILD_IDENTITY_BYTES {
            return Err(format!(
                "build identity length {} is invalid",
                self.identity.len()
            ));
        }
        Ok(())
    }

    /// The bytes this hello begins a direction with. A hello offering
    /// protocol 1 alone is the protocol 1 preamble.
    pub(crate) fn encode(&self) -> io::Result<Vec<u8>> {
        self.validate()
            .map_err(|detail| preamble_error(io::ErrorKind::InvalidInput, detail))?;
        let identity = self.identity.as_bytes();
        let mut out = Vec::with_capacity(WIRE_PREAMBLE_FIXED_LEN + BODY_FIXED_LEN + identity.len());
        if self.max_version == PROTOCOL_V1 {
            out.extend_from_slice(WIRE_PREAMBLE_MAGIC);
            out.extend_from_slice(&(identity.len() as u16).to_be_bytes());
            out.extend_from_slice(identity);
            return Ok(out);
        }
        out.extend_from_slice(V2_MAGIC);
        out.extend_from_slice(&((BODY_FIXED_LEN + identity.len()) as u16).to_be_bytes());
        out.extend_from_slice(&self.min_version.to_le_bytes());
        out.extend_from_slice(&self.max_version.to_le_bytes());
        out.extend_from_slice(&self.offered.bits().to_le_bytes());
        out.extend_from_slice(&self.required.bits().to_le_bytes());
        out.extend_from_slice(&self.limits.max_streams.to_le_bytes());
        out.extend_from_slice(&self.limits.stream_window.to_le_bytes());
        out.extend_from_slice(&(identity.len() as u16).to_le_bytes());
        out.extend_from_slice(identity);
        Ok(out)
    }

    /// Read a peer's hello or protocol 1 preamble. Every failure is a
    /// preamble error (`proto::is_preamble_error`), as a failed protocol 1
    /// preamble is.
    pub(crate) fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        let mut fixed = [0u8; WIRE_PREAMBLE_FIXED_LEN];
        reader.read_exact(&mut fixed).map_err(|error| {
            preamble_error(
                error.kind(),
                format_args!(
                    "read hello from remote syq: {error}; remote may be incompatible with local build {}",
                    crate::identity::build()
                ),
            )
        })?;
        let (magic, length) = fixed.split_at(WIRE_PREAMBLE_MAGIC.len());
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let read_body = |reader: &mut dyn Read, what: &str| {
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).map_err(|error| {
                preamble_error(
                    error.kind(),
                    format_args!("read remote syq {what}: {error}"),
                )
            })?;
            Ok::<_, io::Error>(body)
        };
        if magic == WIRE_PREAMBLE_MAGIC {
            if length == 0 || length > MAX_BUILD_IDENTITY_BYTES {
                return Err(preamble_error(
                    io::ErrorKind::InvalidData,
                    format_args!("remote syq build identity length {length} is invalid"),
                ));
            }
            let identity =
                String::from_utf8(read_body(reader, "build identity")?).map_err(|error| {
                    preamble_error(
                        io::ErrorKind::InvalidData,
                        format_args!("remote syq build identity is not UTF-8: {error}"),
                    )
                })?;
            return Ok(Self::v1(identity));
        }
        if magic != V2_MAGIC {
            return Err(preamble_error(
                io::ErrorKind::InvalidData,
                format_args!(
                    "magic mismatch; remote syq may predate the build-identified preamble (local {})",
                    crate::identity::build()
                ),
            ));
        }
        if !(BODY_FIXED_LEN + 1..=MAX_BODY_LEN).contains(&length) {
            return Err(preamble_error(
                io::ErrorKind::InvalidData,
                format_args!("remote syq hello length {length} is invalid"),
            ));
        }
        Self::decode_body(&read_body(reader, "hello")?).map_err(|detail| {
            preamble_error(
                io::ErrorKind::InvalidData,
                format_args!("remote syq hello {detail}"),
            )
        })
    }

    fn decode_body(body: &[u8]) -> Result<Self, String> {
        let mut rest = body;
        let mut take = |n: usize| {
            if rest.len() < n {
                return Err(format!("is truncated at byte {}", body.len() - rest.len()));
            }
            let (field, tail) = rest.split_at(n);
            rest = tail;
            Ok(field)
        };
        let u16_at = |field: &[u8]| u16::from_le_bytes([field[0], field[1]]);
        let u64_at = |field: &[u8]| u64::from_le_bytes(field.try_into().expect("eight bytes"));
        let min_version = u16_at(take(2)?);
        let max_version = u16_at(take(2)?);
        let offered = Capabilities::from_bits(u64_at(take(8)?));
        let required = Capabilities::from_bits(u64_at(take(8)?));
        let max_streams = u16_at(take(2)?);
        let window = take(4)?;
        let stream_window = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
        let identity_len = usize::from(u16_at(take(2)?));
        let identity = String::from_utf8(take(identity_len)?.to_vec())
            .map_err(|error| format!("build identity is not UTF-8: {error}"))?;
        let hello = Self {
            min_version,
            max_version,
            offered,
            required,
            limits: StreamLimits {
                max_streams,
                stream_window,
            },
            identity,
        };
        // A newer peer may extend its hello; one of this protocol may not.
        if !rest.is_empty() && max_version <= MAX_SUPPORTED {
            return Err(format!("has {} trailing bytes", rest.len()));
        }
        hello.validate()?;
        Ok(hello)
    }

    /// Refuse a peer of another build, exactly as protocol 1 does.
    pub(crate) fn check_identity(&self) -> io::Result<()> {
        if self.identity != crate::identity::build() {
            return Err(preamble_error(
                io::ErrorKind::InvalidData,
                format_args!(
                    "build identity mismatch (remote {}, local {})",
                    self.identity,
                    crate::identity::build()
                ),
            ));
        }
        Ok(())
    }
}

/// What both sides agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub(crate) version: u16,
    pub(crate) capabilities: Capabilities,
    /// With `MULTIPLEX`: what each side accepts.
    pub(crate) streams: Option<Streams>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Streams {
    pub(crate) local: StreamLimits,
    pub(crate) peer: StreamLimits,
}

/// Why two hellos agree on nothing. Each side reaches the same outcome from
/// the same two hellos, worded from its own point of view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NegotiationError {
    /// No protocol version lies in both ranges.
    Disjoint { local: (u16, u16), peer: (u16, u16) },
    /// The peer does not offer, at `version`, what this side requires.
    PeerLacks { version: u16, missing: Capabilities },
    /// This side does not offer, at `version`, what the peer requires.
    LocalLacks { version: u16, missing: Capabilities },
}

impl fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Disjoint { local, peer } if peer.0 > local.1 => write!(
                f,
                "the remote syq requires wire protocol {} or later, but this syq supports protocols {}..={}; upgrade this syq to a release that supports protocol {}",
                peer.0, local.0, local.1, peer.0
            ),
            Self::Disjoint { local, peer } => write!(
                f,
                "the remote syq supports wire protocols {}..={}, but this syq requires protocol {} or later; upgrade the remote syq to a release that supports protocol {}",
                peer.0, peer.1, local.0, local.0
            ),
            Self::PeerLacks { version, missing } => write!(
                f,
                "the remote syq does not offer wire capabilities this syq requires ({missing}) at protocol {version}; upgrade the remote syq or stop requiring them"
            ),
            Self::LocalLacks { version, missing } => write!(
                f,
                "the remote syq requires wire capabilities this syq does not offer ({missing}) at protocol {version}; upgrade this syq or stop requiring them on the remote side"
            ),
        }
    }
}

impl std::error::Error for NegotiationError {}

/// The protocol both sides use: the highest version both implement, and the
/// capabilities both offer at it. Symmetric, so both sides agree.
pub(crate) fn negotiate(local: &Hello, peer: &Hello) -> Result<Negotiated, NegotiationError> {
    let lowest = local.min_version.max(peer.min_version);
    let version = local.max_version.min(peer.max_version);
    if version < lowest {
        return Err(NegotiationError::Disjoint {
            local: (local.min_version, local.max_version),
            peer: (peer.min_version, peer.max_version),
        });
    }
    let capabilities = if version >= PROTOCOL_V2 {
        local.offered & peer.offered
    } else {
        Capabilities::NONE
    };
    let missing = local.required.difference(capabilities);
    if !missing.is_empty() {
        return Err(NegotiationError::PeerLacks { version, missing });
    }
    let missing = peer.required.difference(capabilities);
    if !missing.is_empty() {
        return Err(NegotiationError::LocalLacks { version, missing });
    }
    Ok(Negotiated {
        version,
        capabilities,
        streams: capabilities
            .contains(Capabilities::MULTIPLEX)
            .then_some(Streams {
                local: local.limits,
                peer: peer.limits,
            }),
    })
}

/// Send `local`, read the peer's hello, refuse another build, and
/// negotiate. Both sides call this at once; neither waits for the other.
pub(crate) fn handshake(
    reader: &mut impl Read,
    writer: &mut impl Write,
    local: &Hello,
) -> io::Result<Negotiated> {
    writer.write_all(&local.encode()?)?;
    writer.flush()?;
    let peer = Hello::read_from(reader)?;
    peer.check_identity()?;
    negotiate(local, &peer).map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))
}

#[cfg(test)]
mod tests;
