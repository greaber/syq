//! File checksums. Authority commitments use their fixed algorithms.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::io::Read;
use std::str::FromStr;

// Use runtime SIMD selection where it speeds up file comparisons.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
use xxhash_rust::xxh3;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use zenhash as xxh3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum HashAlgorithm {
    #[default]
    #[serde(rename = "blake3")]
    Blake3,
    #[serde(rename = "sha256")]
    Sha256,
    #[serde(rename = "md5")]
    Md5,
    #[serde(rename = "xxh3-128")]
    #[cfg_attr(feature = "clap", value(name = "xxh3-128"))]
    Xxh3,
}

impl HashAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
            Self::Md5 => "md5",
            Self::Xxh3 => "xxh3-128",
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Self::Blake3 | Self::Sha256 => 32,
            Self::Md5 | Self::Xxh3 => 16,
        }
    }

    pub fn hasher(self) -> Hasher {
        match self {
            Self::Blake3 => Hasher::Blake3(Box::new(blake3::Hasher::new())),
            Self::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Self::Md5 => Hasher::Md5(md5::Md5::new()),
            Self::Xxh3 => Hasher::Xxh3(Box::new(xxh3::Xxh3::new())),
        }
    }

    // The helper protocol retains its fixed-width representation. Short hashes
    // have zero padding; public values use only the algorithm's actual width.
    pub fn hash(self, bytes: &[u8]) -> [u8; 32] {
        let mut result = [0; 32];
        match self {
            Self::Blake3 => result.copy_from_slice(blake3::hash(bytes).as_bytes()),
            Self::Sha256 => result.copy_from_slice(&sha2::Sha256::digest(bytes)),
            Self::Md5 => result[..16].copy_from_slice(&md5::Md5::digest(bytes)),
            Self::Xxh3 => result[..16].copy_from_slice(&xxh3::xxh3_128(bytes).to_be_bytes()),
        }
        result
    }

    /// Hash `len` logical zero bytes without allocating a buffer. Caches recent
    /// `(algorithm, len)` pairs per thread so repeated full-hole blocks cost no
    /// hashing work while producing digests identical to `hash(&vec![0; len])`.
    pub fn hash_zeros(self, len: u64) -> [u8; 32] {
        use std::cell::RefCell;
        type ZeroHashEntry = (HashAlgorithm, u64, [u8; 32]);
        thread_local! {
            static CACHE: RefCell<[Option<ZeroHashEntry>; 4]> =
                const { RefCell::new([None; 4]) };
        }
        if let Some(hit) = CACHE.with(|cache| {
            cache
                .borrow()
                .iter()
                .flatten()
                .find(|(alg, cached_len, _)| *alg == self && *cached_len == len)
                .map(|(_, _, digest)| *digest)
        }) {
            return hit;
        }
        let mut hasher = self.hasher();
        hasher.update_zeros(len);
        let digest = hasher.finalize();
        CACHE.with(|cache| {
            let mut entries = cache.borrow_mut();
            entries.rotate_right(1);
            entries[0] = Some((self, len, digest));
        });
        digest
    }

    /// Hash the logical `len`-byte buffer represented by validated `extents`,
    /// where gaps between extents are zero bytes.
    pub fn hash_sparse(self, len: u64, extents: &[crate::payload::SparseExtent]) -> [u8; 32] {
        self.hash_sparse_prefix(len, extents)
    }

    /// Hash the first `prefix_len` logical bytes represented by validated
    /// `extents` without modifying `extents`.
    pub fn hash_sparse_prefix(
        self,
        prefix_len: u64,
        extents: &[crate::payload::SparseExtent],
    ) -> [u8; 32] {
        if extents
            .first()
            .is_none_or(|first| u64::from(first.off) >= prefix_len)
        {
            return self.hash_zeros(prefix_len);
        }
        let mut hasher = self.hasher();
        let mut cursor = 0u64;
        for extent in extents {
            let start = u64::from(extent.off);
            if start >= prefix_len {
                break;
            }
            if start > cursor {
                hasher.update_zeros(start - cursor);
            }
            let take = (prefix_len - start).min(extent.data.len() as u64) as usize;
            hasher.update(&extent.data[..take]);
            cursor = start + take as u64;
        }
        if cursor < prefix_len {
            hasher.update_zeros(prefix_len - cursor);
        }
        hasher.finalize()
    }
}

impl std::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HashAlgorithm {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "blake3" => Ok(Self::Blake3),
            "sha256" => Ok(Self::Sha256),
            "md5" => Ok(Self::Md5),
            "xxh3-128" => Ok(Self::Xxh3),
            _ => {
                bail!("unknown hash algorithm {value:?}; expected blake3, sha256, md5, or xxh3-128")
            }
        }
    }
}

pub enum Hasher {
    Blake3(Box<blake3::Hasher>),
    Sha256(sha2::Sha256),
    Md5(md5::Md5),
    Xxh3(Box<xxh3::Xxh3>),
}

impl Hasher {
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Blake3(h) => {
                h.update(bytes);
            }
            Self::Sha256(h) => h.update(bytes),
            Self::Md5(h) => h.update(bytes),
            Self::Xxh3(h) => h.update(bytes),
        }
    }

    pub fn update_zeros(&mut self, mut len: u64) {
        static ZEROS: [u8; 64 * 1024] = [0u8; 64 * 1024];
        while len > 0 {
            let chunk = len.min(ZEROS.len() as u64) as usize;
            self.update(&ZEROS[..chunk]);
            len -= chunk as u64;
        }
    }

    pub fn finalize(self) -> [u8; 32] {
        let mut result = [0; 32];
        match self {
            Self::Blake3(h) => result.copy_from_slice(h.finalize().as_bytes()),
            Self::Sha256(h) => result.copy_from_slice(&h.finalize()),
            Self::Md5(h) => result[..16].copy_from_slice(&h.finalize()),
            Self::Xxh3(h) => result[..16].copy_from_slice(&h.digest128().to_be_bytes()),
        }
        result
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashPolicy {
    pub algorithm: HashAlgorithm,
    pub transfer_integrity: bool,
    #[serde(default)]
    pub transfer_hash_type: Option<HashAlgorithm>,
}

impl HashPolicy {
    pub fn payload_algorithm(self) -> HashAlgorithm {
        self.transfer_hash_type.unwrap_or(self.algorithm)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyHashing {
    pub policy: HashPolicy,
    // Preserve the spelling inside signed grants; public mappings use expected_hash.
    #[serde(rename = "expected_digest")]
    pub expected_hash: Option<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DigestInput")]
pub struct Digest {
    pub algorithm: HashAlgorithm,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DigestInput {
    algorithm: HashAlgorithm,
    value: String,
}

impl TryFrom<DigestInput> for Digest {
    type Error = anyhow::Error;

    fn try_from(input: DigestInput) -> Result<Self> {
        Self::new(input.algorithm, input.value)
    }
}

impl Digest {
    pub fn validate(&self) -> Result<()> {
        Self::new(self.algorithm, self.value.clone()).map(|_| ())
    }

    pub fn new(algorithm: HashAlgorithm, value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.len() != algorithm.output_len() * 2
            || !value.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!(
                "{algorithm} hash must contain exactly {} hexadecimal characters",
                algorithm.output_len() * 2
            );
        }
        Ok(Self {
            algorithm,
            value: value.to_ascii_lowercase(),
        })
    }

    pub fn from_hash(algorithm: HashAlgorithm, hash: &[u8; 32]) -> Self {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let hash = &hash[..algorithm.output_len()];
        let mut value = String::with_capacity(2 * hash.len());
        for byte in hash {
            value.push(DIGITS[usize::from(byte >> 4)].into());
            value.push(DIGITS[usize::from(byte & 15)].into());
        }
        Self { algorithm, value }
    }

    pub fn hash_bytes(algorithm: HashAlgorithm, bytes: &[u8]) -> Self {
        Self::from_hash(algorithm, &algorithm.hash(bytes))
    }

    pub fn verify(&self, actual: &[u8; 32]) -> Result<()> {
        let actual = Self::from_hash(self.algorithm, actual);
        if actual != *self {
            bail!(
                "expected {} hash {}, got {}",
                self.algorithm,
                self.value,
                actual.value
            );
        }
        Ok(())
    }

    /// Verify through EOF, using any nonempty scratch buffer.
    pub fn verify_reader(&self, reader: &mut impl Read, buffer: &mut [u8]) -> Result<()> {
        let mut hasher = self.algorithm.hasher();
        read_for_hash(reader, buffer, |bytes| hasher.update(bytes))
            .context("read file for expected hash")?;
        self.verify(&hasher.finalize())
    }
}

fn read_for_hash(
    reader: &mut impl Read,
    buffer: &mut [u8],
    mut update: impl FnMut(&[u8]),
) -> Result<()> {
    // An empty buffer would report EOF on a nonempty file.
    anyhow::ensure!(!buffer.is_empty(), "empty hash buffer");
    loop {
        let n = reader.read(buffer)?;
        if n == 0 {
            return Ok(());
        }
        update(&buffer[..n]);
    }
}

/// Transient receiver assertions. Public mappings and signed grants still carry
/// one Digest per path. The normal case uses the existing single-hash reader.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpectedHashes {
    Single(Digest),
    Multiple(Vec<Digest>),
}

impl ExpectedHashes {
    pub fn collect<'a>(digests: impl Iterator<Item = &'a Digest>) -> Result<Option<Self>> {
        let mut distinct: Vec<Digest> = Vec::new();
        for digest in digests {
            if let Some(previous) = distinct.iter().find(|d| d.algorithm == digest.algorithm) {
                if previous != digest {
                    bail!(
                        "conflicting expected {} hashes for one hardlink group",
                        digest.algorithm
                    );
                }
            } else {
                distinct.push(digest.clone());
            }
        }
        Ok(match distinct.len() {
            0 => None,
            1 => Some(Self::Single(distinct.pop().unwrap())),
            _ => Some(Self::Multiple(distinct)),
        })
    }

    /// Verify all digests in one pass through EOF with a nonempty buffer.
    pub fn verify_reader(&self, reader: &mut impl Read, buffer: &mut [u8]) -> Result<()> {
        let digests = match self {
            Self::Single(digest) => return digest.verify_reader(reader, buffer),
            Self::Multiple(digests) => digests,
        };
        // Four supported algorithms bound both receiver CPU and allocations.
        anyhow::ensure!(
            (2..=4).contains(&digests.len()),
            "invalid expected hash set"
        );
        for (index, digest) in digests.iter().enumerate() {
            digest.validate()?;
            anyhow::ensure!(
                digests[..index]
                    .iter()
                    .all(|d| d.algorithm != digest.algorithm),
                "duplicate expected hash algorithm"
            );
        }
        let mut hashers: Vec<_> = digests.iter().map(|d| d.algorithm.hasher()).collect();
        read_for_hash(reader, buffer, |bytes| {
            for hasher in &mut hashers {
                hasher.update(bytes);
            }
        })
        .context("read file for expected hashes")?;
        for (digest, hasher) in digests.iter().zip(hashers) {
            digest.verify(&hasher.finalize())?;
        }
        Ok(())
    }
}

impl From<Digest> for ExpectedHashes {
    fn from(digest: Digest) -> Self {
        Self::Single(digest)
    }
}

impl FromStr for Digest {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (algorithm, value) = text
            .split_once(':')
            .context("expected hash must be ALGORITHM:HEX")?;
        Self::new(algorithm.parse()?, value)
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.algorithm, self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_assertions_share_one_read_and_reject_contradictions() {
        let bytes = vec![37; 3 * 1024 * 1024 + 71];
        let digests: Vec<_> = [
            HashAlgorithm::Blake3,
            HashAlgorithm::Sha256,
            HashAlgorithm::Md5,
            HashAlgorithm::Xxh3,
        ]
        .into_iter()
        .map(|a| Digest::hash_bytes(a, &bytes))
        .collect();
        let required = ExpectedHashes::collect(digests.iter().chain(digests.iter()))
            .unwrap()
            .unwrap();
        struct Counted<'a> {
            bytes: &'a [u8],
            read: usize,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let count = self.bytes.read(buffer)?;
                self.read += count;
                Ok(count)
            }
        }
        let mut reader = Counted {
            bytes: &bytes,
            read: 0,
        };
        required.verify_reader(&mut reader, &mut [0; 4096]).unwrap();
        assert_eq!(reader.read, bytes.len());
        assert!(matches!(
            ExpectedHashes::collect([&digests[0], &digests[0]].into_iter()).unwrap(),
            Some(ExpectedHashes::Single(_))
        ));
        let different = Digest::hash_bytes(HashAlgorithm::Blake3, b"different");
        assert!(ExpectedHashes::collect([&digests[0], &different].into_iter()).is_err());
        let mut wrong = digests.clone();
        wrong[3] = Digest::hash_bytes(HashAlgorithm::Xxh3, b"different");
        assert!(ExpectedHashes::Multiple(wrong)
            .verify_reader(&mut bytes.as_slice(), &mut [0; 4096])
            .is_err());
    }

    #[test]
    fn verification_reads_to_eof_and_ignores_the_rest_of_the_buffer() {
        let contents = b"some bytes";
        let first = Digest::hash_bytes(HashAlgorithm::Sha256, contents);
        let second = Digest::hash_bytes(HashAlgorithm::Blake3, contents);
        let mut buffer = [0x5a; 7];
        for expected in [
            ExpectedHashes::Single(first.clone()),
            ExpectedHashes::Multiple(vec![first, second]),
        ] {
            let mut reader = (&contents[..1]).chain(&contents[1..]);
            expected.verify_reader(&mut reader, &mut buffer).unwrap();
            let mut longer = contents.as_slice().chain(b"!".as_slice());
            assert!(expected.verify_reader(&mut longer, &mut buffer).is_err());
            assert!(expected
                .verify_reader(&mut &contents[..9], &mut buffer)
                .is_err());
        }
    }

    #[test]
    fn verification_cannot_mistake_an_empty_buffer_or_an_error_for_eof() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("last read failed"))
            }
        }
        let empty = Digest::hash_bytes(HashAlgorithm::Blake3, b"");
        let second = Digest::hash_bytes(HashAlgorithm::Sha256, b"");
        for expected in [
            ExpectedHashes::Single(empty.clone()),
            ExpectedHashes::Multiple(vec![empty, second]),
        ] {
            expected.verify_reader(&mut &b""[..], &mut [1]).unwrap();
            assert!(expected.verify_reader(&mut &b"x"[..], &mut []).is_err());
            let failure = expected.verify_reader(&mut Broken, &mut [1]).unwrap_err();
            assert_eq!(failure.root_cause().to_string(), "last read failed");
        }
    }

    #[test]
    fn standard_vectors_and_streaming_agree() {
        for (algorithm, expected) in [
            (
                HashAlgorithm::Blake3,
                "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
            ),
            (
                HashAlgorithm::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (HashAlgorithm::Md5, "900150983cd24fb0d6963f7d28e17f72"),
            (HashAlgorithm::Xxh3, "06b05ab6733a618578af5f94892f3950"),
        ] {
            let digest = Digest::new(algorithm, expected).unwrap();
            digest.verify(&algorithm.hash(b"abc")).unwrap();
            let mut h = algorithm.hasher();
            h.update(b"a");
            h.update(b"bc");
            digest.verify(&h.finalize()).unwrap();
            assert!(digest.verify(&algorithm.hash(b"abd")).is_err());
            let encoded = postcard::to_allocvec(&digest).unwrap();
            assert_eq!(postcard::from_bytes::<Digest>(&encoded).unwrap(), digest);
        }
    }

    #[test]
    fn xxh3_retains_the_same_digest_across_block_boundaries() {
        // The released xxhash-rust implementation on input[i] = i % 251.
        // Include the short-input cases, both sides of the 240-byte
        // cutoff, full blocks, and tails.
        let data: Vec<_> = (0..=65536).map(|i| (i % 251) as u8).collect();
        for (len, value) in [
            (0, 0x99aa06d3014798d86001c324468d497fu128),
            (5, 0x9434532106a7c141c920d2347a85929b),
            (12, 0x38f92247a7f73cc57780eb31198f13ca),
            (20, 0x21773a7052c02d6ccd7648afa6f388d9),
            (48, 0xd750a7889a2e7adaf6b46e1097bd1836),
            (80, 0x7de95cdb06ac1f15ba4b0991a200273d),
            (128, 0x14792fc3af88dc6c05321a0b64d67b41),
            (240, 0x65b5be86da5540e7c92b68e16f83bbb6),
            (241, 0x1da1cb61bcb8a2a102e8cd95421c6d02),
            (1024, 0xd0ac1f7b93bf57b9e5d78bafa45b2aa5),
            (1025, 0x2882ebca04ec915ce95c42288f28186e),
            (65537, 0x0924e7a3a30e818770331d53d92bbc56),
        ] {
            let bytes = &data[..len];
            let mut expected = [0; 32];
            expected[..16].copy_from_slice(&value.to_be_bytes());
            assert_eq!(HashAlgorithm::Xxh3.hash(bytes), expected);
            for width in [1, 63, 64, 241, 1024, 4096] {
                let mut stream = HashAlgorithm::Xxh3.hasher();
                for piece in bytes.chunks(width) {
                    stream.update(piece);
                }
                assert_eq!(stream.finalize(), expected, "len={len}, width={width}");
            }
        }
    }

    #[test]
    fn malformed_expectations_fail_during_parsing() {
        for text in [
            "md5:00",
            "unknown:00",
            "md5",
            "md5:gggggggggggggggggggggggggggggggg",
        ] {
            assert!(text.parse::<Digest>().is_err());
        }
        assert!(serde_json::from_str::<Digest>(r#"{"algorithm":"md5","value":"00"}"#).is_err());
        let parsed: Digest = "md5:900150983CD24FB0D6963F7D28E17F72".parse().unwrap();
        assert_eq!(parsed.value, "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn hash_zeros_and_sparse_match_flat_hashes() {
        use crate::payload::SparseExtent;
        let lengths = [
            0usize, 1, 63, 64, 65, 4095, 4096, 65_535, 65_536, 65_537, 200_000,
        ];
        let extents = vec![
            SparseExtent {
                off: 4096,
                data: (0..7000).map(|i| (i * 17 + 3) as u8).collect(),
            },
            SparseExtent {
                off: 140_000,
                data: (0..1234).map(|i| (i * 29 + 11) as u8).collect(),
            },
        ];
        let total = 200_000usize;
        let mut flat = vec![0u8; total];
        for extent in &extents {
            let start = extent.off as usize;
            flat[start..start + extent.data.len()].copy_from_slice(&extent.data);
        }
        for algorithm in [
            HashAlgorithm::Blake3,
            HashAlgorithm::Sha256,
            HashAlgorithm::Md5,
            HashAlgorithm::Xxh3,
        ] {
            for &len in &lengths {
                let expected = algorithm.hash(&vec![0u8; len]);
                // Call twice to exercise both miss and thread-local cache hit.
                assert_eq!(
                    algorithm.hash_zeros(len as u64),
                    expected,
                    "{algorithm} {len}"
                );
                assert_eq!(
                    algorithm.hash_zeros(len as u64),
                    expected,
                    "{algorithm} {len} cached"
                );
            }
            assert_eq!(
                algorithm.hash_sparse(total as u64, &extents),
                algorithm.hash(&flat)
            );
            for prefix in [
                0, 100, 4096, 5000, 11_096, 139_999, 140_000, 140_500, 141_234, total,
            ] {
                assert_eq!(
                    algorithm.hash_sparse_prefix(prefix as u64, &extents),
                    algorithm.hash(&flat[..prefix]),
                    "{algorithm} prefix={prefix}"
                );
            }
        }
    }
}
